use crate::ghost::error::GhostError;
use crate::ghost::pe::{self, ImportLibrary, PeInfo};

/// Summary of what a manual mapping of a PE image will require.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapPlan {
    pub is_pe32_plus: bool,
    pub image_base: u64,
    pub image_size: u32,
    pub entry_rva: u32,
    pub section_count: usize,
    pub relocation_count: usize,
    pub import_library_count: usize,
    pub import_symbol_count: usize,
}

/// A PE image mapped into virtual layout with relocations already applied.
#[derive(Debug, Clone)]
pub struct PreparedImage {
    pub info: PeInfo,
    pub image: Vec<u8>,
    pub relocations: Vec<pe::Relocation>,
    pub imports: Vec<ImportLibrary>,
    pub new_base: u64,
}

/// Handle to a reflectively loaded module (owned manual mapping).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedModule {
    pub base: usize,
    pub entry: usize,
    pub size: usize,
    pub image_base: u64,
}

fn pe_err(err: pe::PeError) -> GhostError {
    GhostError::Pe(err.to_string())
}

/// Computes the manual-mapping plan for a PE file without allocating memory.
pub fn plan_map(file_bytes: &[u8]) -> Result<MapPlan, GhostError> {
    let info = PeInfo::parse(file_bytes).map_err(pe_err)?;
    let relocations = info.parse_relocations(file_bytes).map_err(pe_err)?;
    let imports = info.parse_imports(file_bytes).map_err(pe_err)?;
    Ok(MapPlan {
        is_pe32_plus: info.is_pe32_plus,
        image_base: info.image_base,
        image_size: info.size_of_image,
        entry_rva: info.address_of_entry_point,
        section_count: info.sections.len(),
        relocation_count: relocations.len(),
        import_library_count: imports.len(),
        import_symbol_count: imports.iter().map(|lib| lib.symbols.len()).sum(),
    })
}

/// Expands a PE file into virtual layout and applies base relocations for `new_base`.
pub fn prepare_image(file_bytes: &[u8], new_base: u64) -> Result<PreparedImage, GhostError> {
    let info = PeInfo::parse(file_bytes).map_err(pe_err)?;
    let relocations = info.parse_relocations(file_bytes).map_err(pe_err)?;
    let imports = info.parse_imports(file_bytes).map_err(pe_err)?;
    let mut image = info.map_to_image(file_bytes).map_err(pe_err)?;
    let delta = new_base.wrapping_sub(info.image_base) as i64;
    pe::apply_relocations_in_place(&mut image, &relocations, delta).map_err(pe_err)?;
    Ok(PreparedImage {
        info,
        image,
        relocations,
        imports,
        new_base,
    })
}

/// Manually maps a PE image from memory into executable memory and invokes its entry point.
#[cfg(target_os = "windows")]
pub fn reflective_load(file_bytes: &[u8]) -> Result<LoadedModule, GhostError> {
    platform::reflective_load(file_bytes)
}

#[cfg(not(target_os = "windows"))]
pub fn reflective_load(file_bytes: &[u8]) -> Result<LoadedModule, GhostError> {
    let _ = file_bytes;
    Err(GhostError::unsupported(
        "reflective PE loading is only available on Windows",
    ))
}

/// Calls `DllMain(DLL_PROCESS_DETACH)` and releases a manually mapped module.
#[cfg(target_os = "windows")]
pub fn unload_module(module: &LoadedModule) -> Result<(), GhostError> {
    platform::unload_module(module)
}

#[cfg(not(target_os = "windows"))]
pub fn unload_module(module: &LoadedModule) -> Result<(), GhostError> {
    let _ = module;
    Err(GhostError::unsupported(
        "reflective PE unloading is only available on Windows",
    ))
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use std::ffi::c_void;

    type Handle = isize;

    const MEM_COMMIT: u32 = 0x0000_1000;
    const MEM_RESERVE: u32 = 0x0000_2000;
    const MEM_RELEASE: u32 = 0x0000_8000;
    const PAGE_READONLY: u32 = 0x02;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    const DLL_PROCESS_ATTACH: u32 = 1;
    const DLL_PROCESS_DETACH: u32 = 0;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(
            address: *mut c_void,
            size: usize,
            alloc_type: u32,
            protect: u32,
        ) -> *mut c_void;
        fn VirtualFree(address: *mut c_void, size: usize, free_type: u32) -> i32;
        fn VirtualProtect(
            address: *mut c_void,
            size: usize,
            new_protect: u32,
            old_protect: *mut u32,
        ) -> i32;
        fn LoadLibraryA(name: *const u8) -> Handle;
        fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
        fn GetLastError() -> u32;
    }

    pub(crate) fn section_protection(section: &pe::Section) -> u32 {
        if section.is_executable() {
            if section.is_writable() {
                PAGE_EXECUTE_READWRITE
            } else {
                PAGE_EXECUTE_READ
            }
        } else if section.is_writable() {
            PAGE_READWRITE
        } else {
            PAGE_READONLY
        }
    }

    /// Resolves every import in `imports` and writes the absolute address into the IAT.
    pub(crate) fn resolve_imports(
        image: &mut [u8],
        imports: &[ImportLibrary],
    ) -> Result<(), GhostError> {
        for library in imports {
            let mut dll_name = library.dll_name.as_bytes().to_vec();
            dll_name.push(0);
            let module = unsafe { LoadLibraryA(dll_name.as_ptr()) };
            if module == 0 {
                let err = unsafe { GetLastError() };
                return Err(GhostError::os(format!(
                    "LoadLibraryA({}) failed (Win32 error {err})",
                    library.dll_name
                )));
            }
            for symbol in &library.symbols {
                let address = match (&symbol.name, symbol.ordinal) {
                    (Some(name), _) => {
                        let mut name_bytes = name.as_bytes().to_vec();
                        name_bytes.push(0);
                        unsafe { GetProcAddress(module, name_bytes.as_ptr()) }
                    }
                    (None, Some(ordinal)) => unsafe {
                        GetProcAddress(module, ordinal as usize as *const u8)
                    },
                    (None, None) => {
                        return Err(GhostError::Pe(
                            "import symbol has neither name nor ordinal".to_string(),
                        ));
                    }
                };
                if address.is_null() {
                    return Err(GhostError::os(format!(
                        "GetProcAddress failed for {}!{}",
                        library.dll_name,
                        symbol
                            .name
                            .clone()
                            .unwrap_or_else(|| format!("#{}", symbol.ordinal.unwrap_or(0)))
                    )));
                }
                let at = symbol.iat_rva as usize;
                let end = at
                    .checked_add(8)
                    .ok_or_else(|| GhostError::Pe("IAT offset overflow".to_string()))?;
                if end > image.len() {
                    return Err(GhostError::Pe(format!(
                        "IAT write out of bounds at RVA 0x{:x}",
                        symbol.iat_rva
                    )));
                }
                image[at..end].copy_from_slice(&(address as usize as u64).to_le_bytes());
            }
        }
        Ok(())
    }

    pub fn reflective_load(file_bytes: &[u8]) -> Result<LoadedModule, GhostError> {
        let info = PeInfo::parse(file_bytes).map_err(pe_err)?;
        if !info.is_x64() {
            return Err(GhostError::Unsupported(format!(
                "reflective loader supports x64 PE32+ images only (machine 0x{:04x})",
                info.machine
            )));
        }
        let size = info.size_of_image as usize;
        if size == 0 {
            return Err(GhostError::Pe("SizeOfImage is zero".to_string()));
        }
        let base = unsafe {
            VirtualAlloc(
                std::ptr::null_mut(),
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        if base.is_null() {
            let err = unsafe { GetLastError() };
            return Err(GhostError::os(format!(
                "VirtualAlloc({size}) failed (Win32 error {err})"
            )));
        }
        let release = |base: *mut c_void| unsafe {
            let _ = VirtualFree(base, 0, MEM_RELEASE);
        };

        let new_base = base as usize as u64;
        let mut prepared = match prepare_image(file_bytes, new_base) {
            Ok(prepared) => prepared,
            Err(err) => {
                release(base);
                return Err(err);
            }
        };
        if let Err(err) = resolve_imports(&mut prepared.image, &prepared.imports) {
            release(base);
            return Err(err);
        }
        unsafe {
            std::ptr::copy_nonoverlapping(
                prepared.image.as_ptr(),
                base as *mut u8,
                prepared.image.len(),
            );
        }

        for section in &info.sections {
            let va = section.virtual_address as usize;
            if va >= size {
                continue;
            }
            let len = section.virtual_size.max(section.size_of_raw_data) as usize;
            if len == 0 {
                continue;
            }
            let region = len.min(size - va);
            let mut old = 0u32;
            unsafe {
                let _ = VirtualProtect(
                    (base as *mut u8).add(va) as *mut c_void,
                    region,
                    section_protection(section),
                    &mut old,
                );
            }
        }
        let headers = (info.size_of_headers as usize).min(size).max(1);
        let mut old = 0u32;
        unsafe {
            let _ = VirtualProtect(base, headers, PAGE_READONLY, &mut old);
        }

        let entry_rva = info.address_of_entry_point as usize;
        let entry = base as usize + entry_rva;
        if entry_rva != 0 {
            let entry_fn: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) -> i32 =
                unsafe { std::mem::transmute(entry as *const c_void) };
            let ok = unsafe { entry_fn(base, DLL_PROCESS_ATTACH, std::ptr::null_mut()) };
            if ok == 0 {
                release(base);
                return Err(GhostError::os(
                    "DllMain returned FALSE for DLL_PROCESS_ATTACH".to_string(),
                ));
            }
        }
        Ok(LoadedModule {
            base: base as usize,
            entry,
            size,
            image_base: new_base,
        })
    }

    pub fn unload_module(module: &LoadedModule) -> Result<(), GhostError> {
        if module.base == 0 {
            return Ok(());
        }
        if module.entry != 0 {
            let entry_fn: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) -> i32 =
                unsafe { std::mem::transmute(module.entry as *const c_void) };
            unsafe {
                let _ = entry_fn(
                    module.base as *mut c_void,
                    DLL_PROCESS_DETACH,
                    std::ptr::null_mut(),
                );
            }
        }
        let ok = unsafe { VirtualFree(module.base as *mut c_void, 0, MEM_RELEASE) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(GhostError::os(format!(
                "VirtualFree failed (Win32 error {err})"
            )));
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
pub(crate) use platform::resolve_imports;
#[cfg(target_os = "windows")]
pub(crate) use platform::section_protection;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ghost::pe::read_u64;
    use crate::ghost::pe::test_pe::minimal_pe64;

    #[test]
    fn plan_map_reports_sections_relocations_and_imports() {
        let bytes = minimal_pe64(0x1_4000_0000, 0x1000);
        let plan = plan_map(&bytes).unwrap();
        assert!(plan.is_pe32_plus);
        assert_eq!(plan.image_base, 0x1_4000_0000);
        assert_eq!(plan.image_size, 0x2000);
        assert_eq!(plan.entry_rva, 0x1000);
        assert_eq!(plan.section_count, 1);
        assert_eq!(plan.relocation_count, 1);
        assert_eq!(plan.import_library_count, 1);
        assert_eq!(plan.import_symbol_count, 1);
    }

    #[test]
    fn prepare_image_relocates_to_requested_base() {
        let bytes = minimal_pe64(0x1_4000_0000, 0x1000);
        let new_base = 0x1_6000_0000u64;
        let prepared = prepare_image(&bytes, new_base).unwrap();
        assert_eq!(prepared.new_base, new_base);
        assert_eq!(prepared.image.len(), 0x2000);
        assert_eq!(read_u64(&prepared.image, 0x1010).unwrap(), new_base);
        assert_eq!(prepared.imports.len(), 1);
    }

    #[test]
    fn plan_map_rejects_garbage() {
        assert!(plan_map(b"not a PE file").is_err());
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn reflective_load_is_unsupported_off_windows() {
        let bytes = minimal_pe64(0x1_4000_0000, 0x1000);
        assert!(matches!(
            reflective_load(&bytes),
            Err(GhostError::Unsupported(_))
        ));
    }
}
