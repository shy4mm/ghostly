use crate::ghost::error::GhostError;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

/// Registry key (HKCU-relative) used by the Windows payload vault.
pub const VAULT_SUBKEY: &str = r"Software\GhostCluely\Vault";
pub const MAX_NAME_LEN: usize = 128;
pub const MAX_BLOB_BYTES: usize = 16 * 1024 * 1024;

fn validate_name(name: &str) -> Result<(), GhostError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(GhostError::Vault(
            "vault name must be 1..=128 characters".to_string(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(GhostError::Vault(
            "vault name may only contain ASCII letters, digits, '.', '_' and '-'".to_string(),
        ));
    }
    Ok(())
}

pub fn encode_blob(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

pub fn decode_blob(text: &str) -> Result<Vec<u8>, GhostError> {
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = BASE64
        .decode(cleaned.as_bytes())
        .map_err(|e| GhostError::Vault(format!("invalid base64 payload: {e}")))?;
    if decoded.len() > MAX_BLOB_BYTES {
        return Err(GhostError::Vault(format!(
            "payload is {} bytes; limit is {MAX_BLOB_BYTES}",
            decoded.len()
        )));
    }
    Ok(decoded)
}

/// Human readable name of the active vault backend.
pub fn backend_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "Windows Registry (HKCU)"
    } else {
        "local file fallback"
    }
}

/// Stores a blob as a Base64 value in the registry (Windows) or a file (fallback).
/// Returns a description of where the value was written.
pub fn store_blob(name: &str, bytes: &[u8]) -> Result<String, GhostError> {
    validate_name(name)?;
    if bytes.is_empty() {
        return Err(GhostError::Vault("cannot store an empty blob".to_string()));
    }
    if bytes.len() > MAX_BLOB_BYTES {
        return Err(GhostError::Vault(format!(
            "blob is {} bytes; limit is {MAX_BLOB_BYTES}",
            bytes.len()
        )));
    }
    let encoded = encode_blob(bytes);
    platform::store(name, encoded.as_bytes())
}

/// Loads a blob from the active vault backend.
pub fn load_blob(name: &str) -> Result<Vec<u8>, GhostError> {
    validate_name(name)?;
    let encoded = platform::load(name)?;
    let text = String::from_utf8(encoded)
        .map_err(|_| GhostError::Vault("vault entry is not valid UTF-8".to_string()))?;
    decode_blob(text.trim_end_matches('\0'))
}

/// Removes a blob from the active vault backend (missing entries are ignored).
pub fn delete_blob(name: &str) -> Result<(), GhostError> {
    validate_name(name)?;
    platform::delete(name)
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use std::ffi::c_void;

    type Hkey = isize;
    const HKEY_CURRENT_USER: Hkey = 0x8000_0001u32 as isize;
    const KEY_SET_VALUE: u32 = 0x0002;
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const KEY_WRITE: u32 = 0x20006;
    const KEY_READ: u32 = 0x20019;
    const REG_OPTION_NON_VOLATILE: u32 = 0;
    const REG_SZ: u32 = 1;
    const ERROR_SUCCESS: i32 = 0;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_MORE_DATA: i32 = 234;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegCreateKeyExW(
            hkey: Hkey,
            sub_key: *const u16,
            reserved: u32,
            class: *mut u16,
            options: u32,
            sam_desired: u32,
            security_attributes: *mut c_void,
            result: *mut Hkey,
            disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            hkey: Hkey,
            sub_key: *const u16,
            options: u32,
            sam_desired: u32,
            result: *mut Hkey,
        ) -> i32;
        fn RegSetValueExW(
            hkey: Hkey,
            value_name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            data_len: u32,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: Hkey,
            value_name: *const u16,
            reserved: *mut u32,
            value_type: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
        fn RegDeleteValueW(hkey: Hkey, value_name: *const u16) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_vault(create: bool) -> Result<Hkey, GhostError> {
        let subkey = wide(VAULT_SUBKEY);
        let mut handle: Hkey = 0;
        let status = unsafe {
            if create {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    subkey.as_ptr(),
                    0,
                    std::ptr::null_mut(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_WRITE,
                    std::ptr::null_mut(),
                    &mut handle,
                    std::ptr::null_mut(),
                )
            } else {
                RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut handle)
            }
        };
        if status != ERROR_SUCCESS {
            return Err(GhostError::Vault(format!(
                "unable to open HKCU\\{VAULT_SUBKEY} (Win32 error {status})"
            )));
        }
        Ok(handle)
    }

    pub fn store(name: &str, encoded: &[u8]) -> Result<String, GhostError> {
        let handle = open_vault(true)?;
        let value_name = wide(name);
        let mut data = encoded.to_vec();
        data.push(0);
        let status = unsafe {
            RegSetValueExW(
                handle,
                value_name.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        unsafe {
            let _ = RegCloseKey(handle);
        }
        if status != ERROR_SUCCESS {
            return Err(GhostError::Vault(format!(
                "RegSetValueExW failed with Win32 error {status}"
            )));
        }
        Ok(format!("registry: HKCU\\{VAULT_SUBKEY}\\{name}"))
    }

    pub fn load(name: &str) -> Result<Vec<u8>, GhostError> {
        let handle = open_vault(false)?;
        let value_name = wide(name);
        let mut data_len: u32 = 0;
        let mut status = unsafe {
            RegQueryValueExW(
                handle,
                value_name.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut data_len,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            unsafe {
                let _ = RegCloseKey(handle);
            }
            return Err(GhostError::Vault(format!("vault entry `{name}` not found")));
        }
        if status != ERROR_SUCCESS && status != ERROR_MORE_DATA {
            unsafe {
                let _ = RegCloseKey(handle);
            }
            return Err(GhostError::Vault(format!(
                "RegQueryValueExW size query failed with Win32 error {status}"
            )));
        }
        if data_len > MAX_BLOB_BYTES as u32 {
            unsafe {
                let _ = RegCloseKey(handle);
            }
            return Err(GhostError::Vault(
                "vault entry exceeds size limit".to_string(),
            ));
        }
        let mut buffer = vec![0u8; data_len as usize];
        status = unsafe {
            RegQueryValueExW(
                handle,
                value_name.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                buffer.as_mut_ptr(),
                &mut data_len,
            )
        };
        unsafe {
            let _ = RegCloseKey(handle);
        }
        if status != ERROR_SUCCESS {
            return Err(GhostError::Vault(format!(
                "RegQueryValueExW read failed with Win32 error {status}"
            )));
        }
        buffer.truncate(data_len as usize);
        Ok(buffer)
    }

    pub fn delete(name: &str) -> Result<(), GhostError> {
        let subkey = wide(VAULT_SUBKEY);
        let mut handle: Hkey = 0;
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_SET_VALUE | KEY_QUERY_VALUE,
                &mut handle,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if status != ERROR_SUCCESS {
            return Err(GhostError::Vault(format!(
                "unable to open vault key (Win32 error {status})"
            )));
        }
        let value_name = wide(name);
        let status = unsafe { RegDeleteValueW(handle, value_name.as_ptr()) };
        unsafe {
            let _ = RegCloseKey(handle);
        }
        if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(GhostError::Vault(format!(
                "RegDeleteValueW failed with Win32 error {status}"
            )))
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod platform {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn vault_dir() -> PathBuf {
        std::env::temp_dir().join("ghostcluely-vault")
    }

    fn entry_path(name: &str) -> PathBuf {
        vault_dir().join(format!("{name}.b64"))
    }

    pub fn store(name: &str, encoded: &[u8]) -> Result<String, GhostError> {
        fs::create_dir_all(vault_dir())?;
        let path = entry_path(name);
        fs::write(&path, encoded)?;
        Ok(format!("file: {}", path.display()))
    }

    pub fn load(name: &str) -> Result<Vec<u8>, GhostError> {
        let path = entry_path(name);
        fs::read(&path)
            .map_err(|e| GhostError::Vault(format!("unable to read vault entry `{name}`: {e}")))
    }

    pub fn delete(name: &str) -> Result<(), GhostError> {
        let path = entry_path(name);
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(GhostError::Vault(format!(
                "unable to delete vault entry `{name}`: {e}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trip_and_limits() {
        let data = b"GhostCluely payload \x00\x01\x02";
        let encoded = encode_blob(data);
        assert_eq!(decode_blob(&encoded).unwrap(), data);
        assert!(decode_blob("not base64!!!").is_err());
        assert!(decode_blob(&"A".repeat((MAX_BLOB_BYTES + 4) * 2)).is_err());
    }

    #[test]
    fn names_are_validated() {
        assert!(validate_name("payload_1.bin").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("../escape").is_err());
        assert!(validate_name(&"a".repeat(MAX_NAME_LEN + 1)).is_err());
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn file_vault_round_trip() {
        let name = format!("ghost_test_{}", std::process::id());
        let blob = vec![1u8, 2, 3, 4, 5, 250];
        let where_at = store_blob(&name, &blob).unwrap();
        assert!(where_at.starts_with("file:"));
        assert_eq!(load_blob(&name).unwrap(), blob);
        delete_blob(&name).unwrap();
        assert!(load_blob(&name).is_err());
    }
}
