//! The Windows Filtering Platform fence for the elevated tier.
//!
//! The fence is a pair of persistent filters at each IPv4 and IPv6 connect
//! layer, under a private sublayer. A permit lets the sandbox account reach the
//! loopback proxy port range; a block at a lower weight stops every other
//! connection the account makes. The sandbox can reach the host proxy and
//! nothing else.
//!
//! Installing filters needs an administrator, so the setup script runs this.
//! The filters are persistent and keyed by fixed GUIDs, which makes install and
//! uninstall idempotent without enumerating the engine.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_RANGE, FWP_RANGE_TYPE,
    FWP_RANGE0, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT16, FWP_UINT64, FWP_V4_ADDR_AND_MASK,
    FWP_V4_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_ACTION0_0,
    FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0,
    FWPM_FILTER0_0, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0,
    FwpmFilterAdd0, FwpmFilterDeleteByKey0, FwpmFilterGetByKey0, FwpmFreeMemory0, FwpmSubLayerAdd0,
    FwpmSubLayerDeleteByKey0, FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{GetSecurityDescriptorLength, PSECURITY_DESCRIPTOR};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_DWORD,
    RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegGetValueW, RegOpenKeyExW,
    RegSetValueExW,
};
use windows_sys::core::GUID;

/// The proxy port range the permit opens by default.
pub const DEFAULT_PROXY_PORT_RANGE: (u16, u16) = (60080, 60089);

/// The sublayer the fence owns.
const SUBLAYER: GUID = GUID::from_u128(0x6d3f_8e6a_1b2c_4d5e_9f70_1122_3344_5566);
/// The permit and block keys, one pair per connect layer.
const FILTER_KEYS: [GUID; 4] = [
    GUID::from_u128(0x6d3f_8e6a_1b2c_4d5e_9f70_0000_0000_0001),
    GUID::from_u128(0x6d3f_8e6a_1b2c_4d5e_9f70_0000_0000_0002),
    GUID::from_u128(0x6d3f_8e6a_1b2c_4d5e_9f70_0000_0000_0003),
    GUID::from_u128(0x6d3f_8e6a_1b2c_4d5e_9f70_0000_0000_0004),
];

/// Filter weights. The permit sits above the block so the proxy stays reachable.
const W_PERMIT: u64 = 0x0F80_0000_0000_0000;
const W_BLOCK: u64 = 0x0F40_0000_0000_0000;

const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const FWP_E_IN_USE: u32 = 0x8032_000A;

/// The number of filters the fence installs.
#[must_use]
pub fn filter_count() -> usize {
    FILTER_KEYS.len()
}

/// The SDDL that matches the sandbox account in a user-ID condition.
///
/// The check is an `AccessCheck` with `CC` rights, so the account SID must be
/// allowed. The two all-packages SIDs let an `AppContainer` token pass too.
#[must_use]
pub fn sddl_sandbox_user(sid: &str) -> String {
    format!("O:LSG:LSD:(A;;CC;;;{sid})(A;;CC;;;S-1-15-2-1)(A;;CC;;;S-1-15-2-2)")
}

/// Check that a port range is ordered.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] when the low port is above the high
/// port.
pub fn validate_port_range(range: (u16, u16)) -> io::Result<()> {
    if range.0 > range.1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the proxy port range is reversed",
        ));
    }
    Ok(())
}

/// Install the fence for `sid` under the default sublayer.
///
/// Replaces any earlier fence, so a changed account or port range takes effect.
/// The fixed keys make the call safe to repeat. Requires an administrator.
///
/// # Errors
///
/// Returns the WFP error when the engine or a filter cannot be opened or added,
/// and the same error as [`validate_port_range`] for a reversed range.
pub fn install(sid: &str, port_range: (u16, u16), allow_loopback: bool) -> io::Result<()> {
    validate_port_range(port_range)?;
    let descriptor = security_descriptor(sid)?;
    let engine = Engine::open()?;
    // Drop any earlier fence first, in its own transaction, so the new filters
    // go into a clean sublayer.
    transact(&engine, uninstall_in)?;
    transact(&engine, |engine| {
        install_in(engine, &descriptor, port_range, allow_loopback)
    })?;
    record_range(port_range)?;
    Ok(())
}

/// The proxy port range the installed fence was created for.
///
/// `--setup` records this when it installs the fence, so a run can refuse a
/// configuration whose range the fence does not permit.
#[must_use]
pub fn installed_range() -> Option<(u16, u16)> {
    let subkey = wide(RANGE_SUBKEY);
    let name = wide(RANGE_VALUE);
    let mut size = 0u32;
    // SAFETY: the Win32 API receives valid handles, buffers, and null-terminated strings.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut size,
        )
    };
    if status != ERROR_SUCCESS || size < 4 {
        return None;
    }
    let mut buffer = vec![0u16; (size as usize / 2) + 1];
    let mut size = u32::try_from(buffer.len() * 2).unwrap_or(u32::MAX);
    // SAFETY: the Win32 API receives valid handles, buffers, and null-terminated strings.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &raw mut size,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let length = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    let text = String::from_utf16_lossy(&buffer[..length]);
    let (low, high) = text.split_once('-')?;
    Some((low.parse().ok()?, high.parse().ok()?))
}

const RANGE_SUBKEY: &str = "SOFTWARE\\mkbox";
const RANGE_VALUE: &str = "ProxyPortRange";
const VERSION_VALUE: &str = "SetupVersion";

/// Whether the recorded setup version matches this build.
#[must_use]
pub fn setup_version_matches() -> bool {
    let name = wide(VERSION_VALUE);
    let mut value = 0u32;
    let mut size = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(u32::MAX);
    // SAFETY: the registry path, value name, and size pointer are valid.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(RANGE_SUBKEY).as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            std::ptr::from_mut(&mut value).cast(),
            &raw mut size,
        )
    };
    status == ERROR_SUCCESS && value == crate::setup_error::SETUP_VERSION
}

fn record_range(range: (u16, u16)) -> io::Result<()> {
    let subkey = wide(RANGE_SUBKEY);
    let name = wide(RANGE_VALUE);
    let text = wide(&format!("{}-{}", range.0, range.1));
    let mut key: HKEY = ptr::null_mut();
    let mut disposition = 0u32;
    // SAFETY: the key path is null-terminated and the handle out-pointer is valid.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            ptr::null_mut(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            ptr::null(),
            &raw mut key,
            &raw mut disposition,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    // SAFETY: the key handle is valid and the value bytes and length are valid.
    let bytes = unsafe { std::slice::from_raw_parts(text.as_ptr().cast::<u8>(), text.len() * 2) };
    // SAFETY: the key handle is valid and the value bytes and length are valid.
    let status = unsafe {
        RegSetValueExW(
            key,
            name.as_ptr(),
            0,
            REG_SZ,
            bytes.as_ptr(),
            u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        )
    };
    // SAFETY: the key handle was returned by a registry API and is owned by this code.
    unsafe { RegCloseKey(key) };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    Ok(())
}

fn clear_range() {
    let subkey = wide(RANGE_SUBKEY);
    let name = wide(RANGE_VALUE);
    let mut key: HKEY = ptr::null_mut();
    // Open without creating, so uninstalling an absent fence leaves no key.
    // SAFETY: the key path is null-terminated and the handle out-pointer is valid.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &raw mut key,
        )
    };
    if status == ERROR_SUCCESS {
        // SAFETY: the key handle was returned by a registry API and is owned by this code.
        unsafe {
            RegDeleteValueW(key, name.as_ptr());
            RegCloseKey(key);
        }
    }
}

/// Install the fence for the provisioned sandbox account.
///
/// # Errors
///
/// Returns the error from reading the account, resolving its SID, or
/// [`install`].
pub fn install_for_account(port_range: (u16, u16), allow_loopback: bool) -> io::Result<()> {
    let credentials = crate::credentials::read()?;
    let sid = crate::acl::Sid::from_account(&credentials.user)?;
    install(&sid.to_string()?, port_range, allow_loopback)
}

/// Remove the fence and its sublayer.
///
/// # Errors
///
/// Returns the WFP error when the engine cannot be opened or a filter cannot be
/// removed.
pub fn uninstall() -> io::Result<usize> {
    let engine = Engine::open()?;
    let removed = transact(&engine, uninstall_in)?;
    clear_range();
    Ok(removed)
}

/// Whether the block filter is present.
///
/// # Errors
///
/// Returns the WFP error when the engine cannot be opened or the lookup fails
/// for a reason other than a missing filter.
pub fn is_installed() -> io::Result<bool> {
    let engine = Engine::open()?;
    let mut filter: *mut FWPM_FILTER0 = ptr::null_mut();
    let key = FILTER_KEYS[1];
    // SAFETY: the engine handle and key pointer are valid; returned memory is freed.
    let rc = unsafe { FwpmFilterGetByKey0(engine.0, &raw const key, &raw mut filter) };
    if rc == 0 {
        // SAFETY: the engine handle and key pointer are valid; returned memory is freed.
        unsafe { FwpmFreeMemory0((&raw mut filter).cast()) };
        return Ok(true);
    }
    if rc == FWP_E_FILTER_NOT_FOUND {
        return Ok(false);
    }
    Err(wfp_error("FwpmFilterGetByKey0", rc))
}

struct Engine(HANDLE);

impl Engine {
    fn open() -> io::Result<Self> {
        let mut engine: HANDLE = ptr::null_mut();
        // SAFETY: the session and auth identity pointers are null and the engine out-pointer is valid.
        let rc = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                0xFFFF_FFFF,
                ptr::null(),
                ptr::null(),
                &raw mut engine,
            )
        };
        if rc != 0 {
            return Err(wfp_error("FwpmEngineOpen0", rc));
        }
        Ok(Self(engine))
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the engine handle was returned by FwpmEngineOpen0.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn transact<T>(engine: &Engine, run: impl FnOnce(&HANDLE) -> io::Result<T>) -> io::Result<T> {
    // SAFETY: the engine handle is valid and the flags are zero.
    let rc = unsafe { FwpmTransactionBegin0(engine.0, 0) };
    check(rc, "FwpmTransactionBegin0")?;
    match run(&engine.0) {
        Ok(value) => {
            // SAFETY: the engine handle is valid and a transaction is active.
            let rc = unsafe { FwpmTransactionCommit0(engine.0) };
            check(rc, "FwpmTransactionCommit0")?;
            Ok(value)
        }
        Err(error) => {
            // SAFETY: the engine handle is valid and a transaction is active.
            unsafe { FwpmTransactionAbort0(engine.0) };
            Err(error)
        }
    }
}

fn install_in(
    engine: &HANDLE,
    descriptor: &OwnedSd,
    port_range: (u16, u16),
    allow_loopback: bool,
) -> io::Result<()> {
    add_sublayer(engine)?;

    let mut user = FWP_BYTE_BLOB {
        size: descriptor.len,
        data: descriptor.ptr.cast::<u8>(),
    };
    let mut v4_loopback = FWP_V4_ADDR_AND_MASK {
        addr: 0x7F00_0000,
        mask: 0xFF00_0000,
    };
    let mut v6_loopback = FWP_BYTE_ARRAY16 {
        byteArray16: [0; 16],
    };
    v6_loopback.byteArray16[15] = 1;
    let mut ports = FWP_RANGE0 {
        valueLow: fwp_u16(port_range.0),
        valueHigh: fwp_u16(port_range.1),
    };

    for (index, layer) in [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    ]
    .into_iter()
    .enumerate()
    {
        let v4 = index == 0;
        let mut permit = permit_conditions(
            v4,
            &mut v4_loopback,
            &mut v6_loopback,
            &mut ports,
            allow_loopback,
        );
        add_filter(engine, FILTER_KEYS[index * 2], layer, true, &mut permit)?;

        let mut block = [condition(
            FWPM_CONDITION_ALE_USER_ID,
            FWP_MATCH_EQUAL,
            FWP_CONDITION_VALUE0 {
                r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { sd: &raw mut user },
            },
        )];
        add_filter(engine, FILTER_KEYS[index * 2 + 1], layer, false, &mut block)?;
    }
    Ok(())
}

fn uninstall_in(engine: &HANDLE) -> io::Result<usize> {
    let mut removed = 0;
    for key in FILTER_KEYS {
        // SAFETY: the engine handle and key pointer are valid.
        let rc = unsafe { FwpmFilterDeleteByKey0(*engine, &raw const key) };
        if rc == 0 {
            removed += 1;
        } else if rc != FWP_E_FILTER_NOT_FOUND {
            return Err(wfp_error("FwpmFilterDeleteByKey0", rc));
        }
    }
    let sublayer = SUBLAYER;
    // SAFETY: the Win32 API receives valid handles, buffers, and null-terminated strings.
    let rc = unsafe { FwpmSubLayerDeleteByKey0(*engine, &raw const sublayer) };
    if rc != 0 && rc != FWP_E_SUBLAYER_NOT_FOUND && rc != FWP_E_IN_USE {
        return Err(wfp_error("FwpmSubLayerDeleteByKey0", rc));
    }
    Ok(removed)
}

fn add_sublayer(engine: &HANDLE) -> io::Result<()> {
    let mut name = wide("mkbox");
    let mut description = wide("mkbox egress fence");
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER,
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: description.as_mut_ptr(),
        },
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        providerKey: ptr::null_mut(),
        providerData: FWP_BYTE_BLOB {
            size: 0,
            data: ptr::null_mut(),
        },
        weight: 0x8000,
    };
    // SAFETY: the Win32 API receives valid handles, buffers, and null-terminated strings.
    let rc = unsafe { FwpmSubLayerAdd0(*engine, &raw const sublayer, ptr::null_mut()) };
    if rc != 0 && rc != FWP_E_ALREADY_EXISTS {
        return Err(wfp_error("FwpmSubLayerAdd0", rc));
    }
    Ok(())
}

fn add_filter(
    engine: &HANDLE,
    key: GUID,
    layer: GUID,
    permit: bool,
    conditions: &mut [FWPM_FILTER_CONDITION0],
) -> io::Result<()> {
    let mut weight = if permit { W_PERMIT } else { W_BLOCK };
    let mut name = wide("mkbox");
    let mut description = wide("mkbox egress fence filter");
    let filter = FWPM_FILTER0 {
        filterKey: key,
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: description.as_mut_ptr(),
        },
        flags: FWPM_FILTER_FLAG_PERSISTENT,
        providerKey: ptr::null_mut(),
        providerData: FWP_BYTE_BLOB {
            size: 0,
            data: ptr::null_mut(),
        },
        layerKey: layer,
        subLayerKey: SUBLAYER,
        weight: fwp_u64(&mut weight),
        numFilterConditions: u32::try_from(conditions.len()).unwrap_or(u32::MAX),
        filterCondition: conditions.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: if permit {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            },
            Anonymous: FWPM_ACTION0_0 {
                filterType: GUID::from_u128(0),
            },
        },
        Anonymous: FWPM_FILTER0_0 { rawContext: 0 },
        reserved: ptr::null_mut(),
        filterId: 0,
        effectiveWeight: FWP_VALUE0::default(),
    };
    let rc =
        // SAFETY: the engine handle, transaction, and filter descriptor are valid.
        unsafe { FwpmFilterAdd0(*engine, &raw const filter, ptr::null_mut(), ptr::null_mut()) };
    if rc != 0 && rc != FWP_E_ALREADY_EXISTS {
        return Err(wfp_error("FwpmFilterAdd0", rc));
    }
    Ok(())
}

fn permit_conditions(
    v4: bool,
    v4_loopback: &mut FWP_V4_ADDR_AND_MASK,
    v6_loopback: &mut FWP_BYTE_ARRAY16,
    ports: &mut FWP_RANGE0,
    allow_loopback: bool,
) -> Vec<FWPM_FILTER_CONDITION0> {
    let mut conditions = Vec::with_capacity(2);
    conditions.push(if v4 {
        condition(
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_MATCH_EQUAL,
            FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: v4_loopback,
                },
            },
        )
    } else {
        condition(
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_MATCH_EQUAL,
            FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_ARRAY16_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteArray16: v6_loopback,
                },
            },
        )
    });
    if !allow_loopback {
        conditions.push(condition(
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_MATCH_RANGE,
            FWP_CONDITION_VALUE0 {
                r#type: FWP_RANGE_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { rangeValue: ports },
            },
        ));
    }
    conditions
}

fn condition(field: GUID, match_type: i32, value: FWP_CONDITION_VALUE0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: value,
    }
}

fn fwp_u16(value: u16) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_UINT16,
        Anonymous: FWP_VALUE0_0 { uint16: value },
    }
}

fn fwp_u64(slot: &mut u64) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_UINT64,
        Anonymous: FWP_VALUE0_0 { uint64: slot },
    }
}

struct OwnedSd {
    ptr: PSECURITY_DESCRIPTOR,
    len: u32,
}

impl Drop for OwnedSd {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a Win32 LocalAlloc family function.
        unsafe { LocalFree(self.ptr as HLOCAL) };
    }
}

fn security_descriptor(sid: &str) -> io::Result<OwnedSd> {
    let sddl = wide(&sddl_sandbox_user(sid));
    let mut ptr: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the Win32 API receives valid handles, buffers, and null-terminated strings.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &raw mut ptr,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the Win32 API receives valid handles, buffers, and null-terminated strings.
    let len = unsafe { GetSecurityDescriptorLength(ptr) };
    Ok(OwnedSd { ptr, len })
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn check(code: u32, call: &str) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(wfp_error(call, code))
    }
}

fn wfp_error(call: &str, code: u32) -> io::Error {
    io::Error::other(format!("{call} failed: 0x{code:08x}"))
}

#[cfg(test)]
mod tests {
    use super::{filter_count, sddl_sandbox_user, validate_port_range};

    #[test]
    fn the_sddl_names_the_sandbox_user() {
        let sddl = sddl_sandbox_user("S-1-5-21-9");
        assert!(sddl.contains("(A;;CC;;;S-1-5-21-9)"));
        assert!(sddl.contains("S-1-15-2-1"));
    }

    #[test]
    fn the_fence_has_a_permit_and_block_per_layer() {
        assert_eq!(filter_count(), 4);
    }

    #[test]
    #[ignore = "installs WFP filters; run elevated"]
    fn the_fence_installs_and_uninstalls() {
        let range = super::DEFAULT_PROXY_PORT_RANGE;
        super::install_for_account(range, false).expect("install the fence");
        assert!(super::is_installed().expect("query the fence"));
        assert_eq!(super::installed_range(), Some(range));
        let removed = super::uninstall().expect("remove the fence");
        assert!(removed >= 1);
        assert_eq!(super::installed_range(), None);
    }

    #[test]
    fn a_reversed_port_range_is_rejected() {
        assert!(validate_port_range((60080, 60089)).is_ok());
        let error = validate_port_range((60089, 60080)).expect_err("reversed");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }
}
