//! A network destination the sandbox refused.

/// A connection a sandbox refused, reported back to the host.
///
/// The host can map it to the command that ran, because each sandboxed process
/// carries its own list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// The host that was refused.
    pub host: String,
    /// The port that was refused.
    pub port: u16,
    /// Why it was refused: `denied` by a rule, or `not-allowed` by default.
    pub reason: String,
    /// The command id this belongs to, when the caller set one.
    pub id: Option<String>,
}
