use crate::ghost::error::GhostError;
use std::path::{Path, PathBuf};

/// Service name registered with the Windows Service Control Manager.
pub const SERVICE_NAME: &str = "GhostCluely";
/// Filename of the WDK-built kernel driver.
pub const DRIVER_FILE_NAME: &str = "GhostCluely.sys";
/// Device interface exposed by the driver.
pub const DEVICE_PATH: &str = r"\\.\GhostCluely";
/// `CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
pub const IOCTL_GHOST_HIDE_PROCESS: u32 = 0x0022_2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverStatus {
    pub supported: bool,
    pub installed: bool,
    pub running: bool,
    pub device_present: bool,
    pub detail: String,
}

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// Destination path used when installing the compiled driver.
pub fn installed_driver_path() -> PathBuf {
    system_root()
        .join("System32")
        .join("drivers")
        .join(DRIVER_FILE_NAME)
}

#[cfg(target_os = "windows")]
pub fn driver_status() -> DriverStatus {
    platform::status()
}

#[cfg(not(target_os = "windows"))]
pub fn driver_status() -> DriverStatus {
    DriverStatus {
        supported: false,
        installed: false,
        running: false,
        device_present: false,
        detail: "kernel driver management requires Windows".to_string(),
    }
}

#[cfg(target_os = "windows")]
pub fn install_driver(driver_path: &Path) -> Result<DriverStatus, GhostError> {
    platform::install(driver_path)
}

#[cfg(not(target_os = "windows"))]
pub fn install_driver(driver_path: &Path) -> Result<DriverStatus, GhostError> {
    let _ = driver_path;
    Err(GhostError::unsupported(
        "kernel driver installation requires Windows",
    ))
}

#[cfg(target_os = "windows")]
pub fn start_driver() -> Result<DriverStatus, GhostError> {
    platform::start()
}

#[cfg(not(target_os = "windows"))]
pub fn start_driver() -> Result<DriverStatus, GhostError> {
    Err(GhostError::unsupported(
        "kernel driver start requires Windows",
    ))
}

#[cfg(target_os = "windows")]
pub fn stop_driver() -> Result<DriverStatus, GhostError> {
    platform::stop()
}

#[cfg(not(target_os = "windows"))]
pub fn stop_driver() -> Result<DriverStatus, GhostError> {
    Err(GhostError::unsupported(
        "kernel driver stop requires Windows",
    ))
}

#[cfg(target_os = "windows")]
pub fn uninstall_driver() -> Result<DriverStatus, GhostError> {
    platform::uninstall()
}

#[cfg(not(target_os = "windows"))]
pub fn uninstall_driver() -> Result<DriverStatus, GhostError> {
    Err(GhostError::unsupported(
        "kernel driver removal requires Windows",
    ))
}

#[cfg(target_os = "windows")]
pub fn hide_process(pid: u32) -> Result<(), GhostError> {
    platform::hide_process(pid)
}

#[cfg(not(target_os = "windows"))]
pub fn hide_process(pid: u32) -> Result<(), GhostError> {
    let _ = pid;
    Err(GhostError::unsupported(
        "DKOM process hiding requires Windows",
    ))
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use std::ffi::c_void;
    use std::process::Command;

    type Handle = isize;
    const INVALID_HANDLE_VALUE: Handle = -1;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: Handle,
        ) -> Handle;
        fn DeviceIoControl(
            device: Handle,
            control_code: u32,
            in_buffer: *const c_void,
            in_size: u32,
            out_buffer: *mut c_void,
            out_size: u32,
            bytes_returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn sc(args: &[&str]) -> Result<String, GhostError> {
        let output = Command::new("sc.exe")
            .args(args)
            .output()
            .map_err(|e| GhostError::os(format!("failed launching sc.exe: {e}")))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.success() {
            Ok(format!("{stdout}{stderr}"))
        } else {
            Err(GhostError::os(format!(
                "sc.exe {} failed (exit {:?}): {}{}",
                args.join(" "),
                output.status.code(),
                stdout.trim(),
                stderr.trim()
            )))
        }
    }

    fn open_device() -> Handle {
        let path = wide(DEVICE_PATH);
        unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                0,
            )
        }
    }

    fn service_running() -> bool {
        match Command::new("sc.exe")
            .args(["query", SERVICE_NAME])
            .output()
        {
            Ok(output) if output.status.success() => {
                let text = String::from_utf8_lossy(&output.stdout);
                text.lines()
                    .any(|line| line.trim_start().starts_with("STATE") && line.contains("RUNNING"))
                    || text.to_ascii_uppercase().contains("RUNNING")
            }
            _ => false,
        }
    }

    pub fn status() -> DriverStatus {
        let path = super::installed_driver_path();
        let installed = path.is_file();
        let running = service_running();
        let handle = open_device();
        let device_present = handle != INVALID_HANDLE_VALUE && handle != 0;
        if device_present {
            unsafe {
                let _ = CloseHandle(handle);
            }
        }
        let detail = format!(
            "driver file {}: {}; service {}; device {}",
            path.display(),
            if installed { "present" } else { "missing" },
            if running {
                "RUNNING"
            } else {
                "stopped/uninstalled"
            },
            if device_present {
                "open"
            } else {
                "unavailable"
            }
        );
        DriverStatus {
            supported: true,
            installed,
            running,
            device_present,
            detail,
        }
    }

    fn refresh_after(
        sc_result: Result<String, GhostError>,
        already_ok: fn() -> bool,
    ) -> Result<DriverStatus, GhostError> {
        match sc_result {
            Ok(_) => Ok(status()),
            Err(_) if already_ok() => Ok(status()),
            Err(err) => Err(err),
        }
    }

    pub fn install(driver_source: &Path) -> Result<DriverStatus, GhostError> {
        if !driver_source.is_file() {
            return Err(GhostError::Vault(format!(
                "driver image not found at {}",
                driver_source.display()
            )));
        }
        let destination = super::installed_driver_path();
        std::fs::copy(driver_source, &destination).map_err(|e| {
            GhostError::os(format!(
                "copying {} to {} failed (administrator required?): {e}",
                driver_source.display(),
                destination.display()
            ))
        })?;
        let dest_string = destination.to_string_lossy().to_string();
        let create = sc(&[
            "create",
            SERVICE_NAME,
            "type=",
            "kernel",
            "binPath=",
            &dest_string,
            "start=",
            "demand",
        ]);
        if create.is_err() {
            // Service may already exist; update its binary path instead.
            sc(&["config", SERVICE_NAME, "binPath=", &dest_string]).map_err(|_| {
                create
                    .err()
                    .unwrap_or_else(|| GhostError::os("sc.exe create failed".to_string()))
            })?;
        }
        Ok(status())
    }

    pub fn start() -> Result<DriverStatus, GhostError> {
        let result = sc(&["start", SERVICE_NAME]);
        refresh_after(result, service_running)
    }

    pub fn stop() -> Result<DriverStatus, GhostError> {
        let result = sc(&["stop", SERVICE_NAME]);
        match result {
            Ok(_) => Ok(status()),
            Err(err) => {
                if !service_running() {
                    Ok(status())
                } else {
                    Err(err)
                }
            }
        }
    }

    pub fn uninstall() -> Result<DriverStatus, GhostError> {
        let _ = sc(&["stop", SERVICE_NAME]);
        match sc(&["delete", SERVICE_NAME]) {
            Ok(_) => {}
            Err(err) => {
                let install_path = super::installed_driver_path();
                let exists = install_path.is_file();
                if exists || service_running() {
                    return Err(err);
                }
            }
        }
        let install_path = super::installed_driver_path();
        match std::fs::remove_file(&install_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(GhostError::os(format!(
                    "removing {} failed: {e}",
                    install_path.display()
                )));
            }
        }
        Ok(status())
    }

    pub fn hide_process(pid: u32) -> Result<(), GhostError> {
        if pid == 0 || pid == 4 {
            return Err(GhostError::invalid(
                "refusing to hide the idle or System process",
            ));
        }
        let handle = open_device();
        if handle == INVALID_HANDLE_VALUE || handle == 0 {
            return Err(GhostError::os(format!(
                "unable to open {DEVICE_PATH}; is the GhostCluely driver loaded?"
            )));
        }
        let input = pid;
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                super::IOCTL_GHOST_HIDE_PROCESS,
                &input as *const u32 as *const c_void,
                std::mem::size_of::<u32>() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        unsafe {
            let _ = CloseHandle(handle);
        }
        if ok == 0 {
            return Err(GhostError::os(
                "DeviceIoControl(IOCTL_GHOST_HIDE_PROCESS) failed".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_code_matches_driver_definition() {
        // CTL_CODE(0x22, 0x800, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0)
        assert_eq!(IOCTL_GHOST_HIDE_PROCESS, (0x22 << 16) | (0x800 << 2));
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn driver_management_is_unsupported_off_windows() {
        assert!(!driver_status().supported);
        assert!(install_driver(Path::new("/tmp/GhostCluely.sys")).is_err());
        assert!(hide_process(1234).is_err());
    }
}
