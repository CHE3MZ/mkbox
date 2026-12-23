//! A small socket relay for the Linux network bridge.
//!
//! The host proxy listens on loopback TCP. Inside the bubblewrap network
//! namespace, the sandboxed process reaches that proxy through a mounted Unix
//! socket. This module carries bytes between the two socket kinds so mkbox does
//! not need an external relay binary.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::FileTypeExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Which side accepts connections and which side dials out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayMode {
    /// Accept Unix socket connections and forward them to loopback TCP.
    UnixToTcp {
        /// The Unix socket path to listen on.
        unix: PathBuf,
        /// The TCP address to connect to for each accepted client.
        tcp: SocketAddr,
    },
    /// Accept TCP connections and forward them to a Unix socket.
    TcpToUnix {
        /// The TCP address to listen on.
        tcp: SocketAddr,
        /// The Unix socket path to connect to for each accepted client.
        unix: PathBuf,
    },
}

/// A relay running on a background thread.
///
/// Dropping the handle stops the accept loop and removes the Unix socket if the
/// relay created one.
#[derive(Debug)]
pub struct Relay {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    unix: Option<PathBuf>,
}

impl Relay {
    /// Start a relay and return once its listening socket is bound.
    ///
    /// # Errors
    ///
    /// Returns the underlying socket error when binding fails.
    pub fn start(mode: &RelayMode) -> io::Result<Self> {
        let listener = Listener::bind(mode)?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker_mode = mode.clone();
        let thread = thread::spawn(move || accept_loop(&listener, &worker_mode, &worker_stop));
        let unix = match mode {
            RelayMode::UnixToTcp { unix, .. } => Some(unix.clone()),
            RelayMode::TcpToUnix { .. } => None,
        };
        Ok(Self {
            stop,
            thread: Some(thread),
            unix,
        })
    }

    /// Stop the relay and remove the Unix socket it created.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Some(path) = self.unix.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Serve a relay on the current thread until the process is stopped.
///
/// # Errors
///
/// Returns the underlying socket error when binding or accepting fails.
pub fn serve(mode: &RelayMode) -> io::Result<()> {
    let listener = Listener::bind(mode)?;
    let stop = Arc::new(AtomicBool::new(false));
    accept_loop(&listener, mode, &stop);
    Ok(())
}

enum Listener {
    Unix(UnixListener),
    Tcp(TcpListener),
}

impl Listener {
    fn bind(mode: &RelayMode) -> io::Result<Self> {
        match mode {
            RelayMode::UnixToTcp { unix, .. } => {
                if std::fs::symlink_metadata(unix)
                    .is_ok_and(|metadata| metadata.file_type().is_socket())
                {
                    std::fs::remove_file(unix)?;
                }
                UnixListener::bind(unix).map(Self::Unix)
            }
            RelayMode::TcpToUnix { tcp, .. } => TcpListener::bind(tcp).map(Self::Tcp),
        }
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match self {
            Self::Unix(listener) => listener.set_nonblocking(nonblocking),
            Self::Tcp(listener) => listener.set_nonblocking(nonblocking),
        }
    }

    fn accept(&self) -> io::Result<Endpoint> {
        match self {
            Self::Unix(listener) => listener.accept().map(|(stream, _)| Endpoint::Unix(stream)),
            Self::Tcp(listener) => listener.accept().map(|(stream, _)| Endpoint::Tcp(stream)),
        }
    }
}

#[derive(Clone)]
enum Target {
    Unix(PathBuf),
    Tcp(SocketAddr),
}

impl Target {
    fn connect(&self) -> io::Result<Endpoint> {
        match self {
            Self::Unix(path) => UnixStream::connect(path).map(Endpoint::Unix),
            Self::Tcp(addr) => TcpStream::connect(*addr).map(Endpoint::Tcp),
        }
    }
}

fn target_for(mode: &RelayMode) -> Target {
    match mode {
        RelayMode::UnixToTcp { tcp, .. } => Target::Tcp(*tcp),
        RelayMode::TcpToUnix { unix, .. } => Target::Unix(unix.clone()),
    }
}

fn accept_loop(listener: &Listener, mode: &RelayMode, stop: &AtomicBool) {
    let target = target_for(mode);
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok(client) => {
                let target = target.clone();
                let _ = thread::Builder::new()
                    .name("mkbox-relay".to_owned())
                    .spawn(move || {
                        if let Ok(server) = target.connect() {
                            let _ = pump(client, server);
                        }
                    });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

enum Endpoint {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl Endpoint {
    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Unix(stream) => stream.try_clone().map(Self::Unix),
            Self::Tcp(stream) => stream.try_clone().map(Self::Tcp),
        }
    }

    fn shutdown_write(&self) {
        match self {
            Self::Unix(stream) => {
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
            Self::Tcp(stream) => {
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        }
    }
}

impl Read for Endpoint {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.read(buf),
            Self::Tcp(stream) => stream.read(buf),
        }
    }
}

impl Write for Endpoint {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.write(buf),
            Self::Tcp(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Unix(stream) => stream.flush(),
            Self::Tcp(stream) => stream.flush(),
        }
    }
}

fn pump(mut client: Endpoint, mut server: Endpoint) -> io::Result<()> {
    let mut client_writer = client.try_clone()?;
    let mut server_writer = server.try_clone()?;
    let to_server = thread::spawn(move || -> io::Result<()> {
        let result = io::copy(&mut client, &mut server_writer);
        server_writer.shutdown_write();
        result.map(|_| ())
    });
    let to_client = thread::spawn(move || -> io::Result<()> {
        let result = io::copy(&mut server, &mut client_writer);
        client_writer.shutdown_write();
        result.map(|_| ())
    });
    to_server
        .join()
        .unwrap_or_else(|_| Err(io::Error::other("relay copy thread panicked")))?;
    to_client
        .join()
        .unwrap_or_else(|_| Err(io::Error::other("relay copy thread panicked")))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::Endpoint;
    use std::net::TcpListener;
    use std::os::unix::net::{UnixListener, UnixStream};

    use super::{Relay, RelayMode};

    fn echo_until_eof(stream: &mut Endpoint, message: &[u8]) {
        let mut buf = [0u8; 16];
        let count = stream.read(&mut buf).expect("read");
        stream.write_all(&buf[..count]).expect("write");
        let mut tail = [0u8; 1];
        let _ = stream.read(&mut tail);
        assert_eq!(&buf[..count], message);
    }

    #[test]
    fn a_unix_to_tcp_relay_forwards_bytes() {
        let echo = TcpListener::bind("127.0.0.1:0").expect("echo listener");
        let addr = echo.local_addr().expect("echo address");
        let server = std::thread::spawn(move || {
            let (stream, _) = echo.accept().expect("accept");
            echo_until_eof(&mut Endpoint::Tcp(stream), b"ping");
        });
        let dir = tempfile::tempdir().expect("temp dir");
        let socket = dir.path().join("proxy.sock");
        let relay = Relay::start(&RelayMode::UnixToTcp {
            unix: socket.clone(),
            tcp: addr,
        })
        .expect("start relay");
        let mut client = UnixStream::connect(&socket).expect("connect");
        client.write_all(b"ping").expect("write");
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"ping");
        drop(client);
        server.join().expect("echo thread");
        drop(relay);
        assert!(!socket.exists());
    }

    #[test]
    fn a_tcp_to_unix_relay_forwards_bytes() {
        let dir = tempfile::tempdir().expect("temp dir");
        let socket = dir.path().join("proxy.sock");
        let echo = std::thread::spawn({
            let socket = socket.clone();
            move || {
                let listener = UnixListener::bind(&socket).expect("unix listener");
                let (stream, _) = listener.accept().expect("accept");
                echo_until_eof(&mut Endpoint::Unix(stream), b"pong");
            }
        });
        let tcp = TcpListener::bind("127.0.0.1:0").expect("tcp listener");
        let addr = tcp.local_addr().expect("tcp address");
        drop(tcp);
        let relay = Relay::start(&RelayMode::TcpToUnix {
            tcp: addr,
            unix: socket,
        })
        .expect("start relay");
        let mut client = std::net::TcpStream::connect(addr).expect("connect");
        client.write_all(b"pong").expect("write");
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"pong");
        drop(client);
        echo.join().expect("echo thread");
        drop(relay);
    }

    #[test]
    fn a_relay_carries_multiple_connections() {
        let echo = TcpListener::bind("127.0.0.1:0").expect("echo listener");
        let addr = echo.local_addr().expect("echo address");
        let server = std::thread::spawn(move || {
            for message in [b"one".as_slice(), b"two", b"three"] {
                let (stream, _) = echo.accept().expect("accept");
                echo_until_eof(&mut Endpoint::Tcp(stream), message);
            }
        });
        let dir = tempfile::tempdir().expect("temp dir");
        let socket = dir.path().join("proxy.sock");
        let relay = Relay::start(&RelayMode::UnixToTcp {
            unix: socket.clone(),
            tcp: addr,
        })
        .expect("start relay");
        for message in [b"one".as_slice(), b"two", b"three"] {
            let mut client = UnixStream::connect(&socket).expect("connect");
            client.write_all(message).expect("write");
            let mut buf = vec![0u8; message.len()];
            client.read_exact(&mut buf).expect("read");
            assert_eq!(buf, message);
            drop(client);
        }
        server.join().expect("echo thread");
        drop(relay);
    }
}
