use std::fmt;

pub const DOS_MAGIC: u16 = 0x5A4D;
pub const NT_SIGNATURE: [u8; 4] = *b"PE\0\0";
pub const OPTIONAL_MAGIC_PE32: u16 = 0x010B;
pub const OPTIONAL_MAGIC_PE32_PLUS: u16 = 0x020B;
pub const MACHINE_AMD64: u16 = 0x8664;
pub const MACHINE_I386: u16 = 0x014C;

pub const DIR_EXPORT: usize = 0;
pub const DIR_IMPORT: usize = 1;
pub const DIR_BASERELOC: usize = 5;
pub const DIR_TLS: usize = 9;

pub const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
pub const IMAGE_REL_BASED_HIGH: u16 = 1;
pub const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
pub const IMAGE_REL_BASED_DIR64: u16 = 10;

pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeError {
    TooSmall(&'static str, usize),
    BadDosMagic(u16),
    BadNtSignature([u8; 4]),
    BadOptionalMagic(u16),
    UnsupportedMachine(u16),
    OutOfBounds(&'static str, usize),
    InvalidDosHeader,
    InvalidRelocation(u32),
    UnsupportedRelocation(u16),
    InvalidImport(&'static str),
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooSmall(what, len) => write!(f, "{what} is truncated ({len} bytes)"),
            Self::BadDosMagic(m) => write!(f, "bad DOS magic 0x{m:04x}"),
            Self::BadNtSignature(s) => write!(f, "bad NT signature {s:02x?}"),
            Self::BadOptionalMagic(m) => write!(f, "bad optional header magic 0x{m:04x}"),
            Self::UnsupportedMachine(m) => write!(f, "unsupported machine 0x{m:04x}"),
            Self::OutOfBounds(what, off) => write!(f, "{what} out of bounds at offset {off}"),
            Self::InvalidDosHeader => write!(f, "invalid DOS header (e_lfanew)"),
            Self::InvalidRelocation(size) => write!(f, "invalid base relocation block size {size}"),
            Self::UnsupportedRelocation(kind) => write!(f, "unsupported relocation kind {kind}"),
            Self::InvalidImport(what) => write!(f, "invalid import table: {what}"),
        }
    }
}

impl std::error::Error for PeError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

impl Section {
    pub fn is_executable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
    }

    pub fn is_writable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_WRITE != 0
    }

    pub fn is_readable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_READ != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeInfo {
    pub machine: u16,
    pub optional_magic: u16,
    pub is_pe32_plus: bool,
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub address_of_entry_point: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub number_of_sections: u16,
    pub sections: Vec<Section>,
    pub data_directories: Vec<DataDirectory>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relocation {
    pub rva: u32,
    pub kind: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportSymbol {
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    pub iat_rva: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportLibrary {
    pub dll_name: String,
    pub symbols: Vec<ImportSymbol>,
}

fn read_exact<const N: usize>(
    bytes: &[u8],
    off: usize,
    what: &'static str,
) -> Result<[u8; N], PeError> {
    let end = off.checked_add(N).ok_or(PeError::OutOfBounds(what, off))?;
    if end > bytes.len() {
        return Err(PeError::OutOfBounds(what, off));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[off..end]);
    Ok(out)
}

pub fn read_u16(bytes: &[u8], off: usize) -> Result<u16, PeError> {
    Ok(u16::from_le_bytes(read_exact(bytes, off, "u16")?))
}

pub fn read_u32(bytes: &[u8], off: usize) -> Result<u32, PeError> {
    Ok(u32::from_le_bytes(read_exact(bytes, off, "u32")?))
}

pub fn read_u64(bytes: &[u8], off: usize) -> Result<u64, PeError> {
    Ok(u64::from_le_bytes(read_exact(bytes, off, "u64")?))
}

pub fn write_u16(bytes: &mut [u8], off: usize, value: u16) -> Result<(), PeError> {
    let end = off
        .checked_add(2)
        .ok_or(PeError::OutOfBounds("write u16", off))?;
    if end > bytes.len() {
        return Err(PeError::OutOfBounds("write u16", off));
    }
    bytes[off..end].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

pub fn write_u32(bytes: &mut [u8], off: usize, value: u32) -> Result<(), PeError> {
    let end = off
        .checked_add(4)
        .ok_or(PeError::OutOfBounds("write u32", off))?;
    if end > bytes.len() {
        return Err(PeError::OutOfBounds("write u32", off));
    }
    bytes[off..end].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

pub fn write_u64(bytes: &mut [u8], off: usize, value: u64) -> Result<(), PeError> {
    let end = off
        .checked_add(8)
        .ok_or(PeError::OutOfBounds("write u64", off))?;
    if end > bytes.len() {
        return Err(PeError::OutOfBounds("write u64", off));
    }
    bytes[off..end].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn read_cstr(bytes: &[u8], off: usize) -> Result<String, PeError> {
    if off >= bytes.len() {
        return Err(PeError::OutOfBounds("cstring", off));
    }
    let tail = &bytes[off..];
    let len = tail
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(tail.len().min(4096));
    Ok(String::from_utf8_lossy(&tail[..len]).into_owned())
}

fn section_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

impl PeInfo {
    /// Parses the DOS, NT, optional and section headers of a PE32/PE32+ image.
    pub fn parse(bytes: &[u8]) -> Result<Self, PeError> {
        if bytes.len() < 64 {
            return Err(PeError::TooSmall("DOS header", bytes.len()));
        }
        let dos_magic = read_u16(bytes, 0)?;
        if dos_magic != DOS_MAGIC {
            return Err(PeError::BadDosMagic(dos_magic));
        }
        let e_lfanew = read_u32(bytes, 0x3C)? as usize;
        if e_lfanew < 0x40 || e_lfanew > bytes.len().saturating_sub(24) {
            return Err(PeError::InvalidDosHeader);
        }
        let nt = e_lfanew;
        let sig = read_exact::<4>(bytes, nt, "NT signature")?;
        if sig != NT_SIGNATURE {
            return Err(PeError::BadNtSignature(sig));
        }
        let coff = nt + 4;
        let machine = read_u16(bytes, coff)?;
        let number_of_sections = read_u16(bytes, coff + 2)?;
        let size_of_optional_header = read_u16(bytes, coff + 16)? as usize;
        let opt = coff + 20;
        let opt_end = opt
            .checked_add(size_of_optional_header)
            .ok_or(PeError::OutOfBounds("optional header", opt))?;
        if opt_end > bytes.len() {
            return Err(PeError::OutOfBounds("optional header", opt));
        }
        let optional_magic = read_u16(bytes, opt)?;
        let is_pe32_plus = match optional_magic {
            OPTIONAL_MAGIC_PE32 => false,
            OPTIONAL_MAGIC_PE32_PLUS => true,
            other => return Err(PeError::BadOptionalMagic(other)),
        };
        let minimum_optional = if is_pe32_plus { 112 } else { 96 };
        if size_of_optional_header < minimum_optional {
            return Err(PeError::TooSmall(
                "optional header",
                size_of_optional_header,
            ));
        }
        let image_base = if is_pe32_plus {
            read_u64(bytes, opt + 24)?
        } else {
            u64::from(read_u32(bytes, opt + 28)?)
        };
        let address_of_entry_point = read_u32(bytes, opt + 16)?;
        let size_of_image = read_u32(bytes, opt + 56)?;
        let size_of_headers = read_u32(bytes, opt + 60)?;
        let subsystem = read_u16(bytes, opt + 68)?;
        let dll_characteristics = read_u16(bytes, opt + 70)?;
        let (num_dirs_off, dirs_off) = if is_pe32_plus { (108, 112) } else { (92, 96) };
        let declared_dirs = read_u32(bytes, opt + num_dirs_off)? as usize;
        let max_dirs = (size_of_optional_header - dirs_off) / 8;
        let dir_count = declared_dirs.min(max_dirs).min(16);
        let mut data_directories = Vec::with_capacity(dir_count);
        for i in 0..dir_count {
            let at = opt + dirs_off + i * 8;
            data_directories.push(DataDirectory {
                virtual_address: read_u32(bytes, at)?,
                size: read_u32(bytes, at + 4)?,
            });
        }

        let section_table = opt_end;
        let section_bytes = (number_of_sections as usize)
            .checked_mul(40)
            .ok_or(PeError::OutOfBounds("section table", section_table))?;
        let section_end = section_table
            .checked_add(section_bytes)
            .ok_or(PeError::OutOfBounds("section table", section_table))?;
        if section_end > bytes.len() {
            return Err(PeError::OutOfBounds("section table", section_table));
        }
        let mut sections = Vec::with_capacity(number_of_sections as usize);
        for i in 0..number_of_sections as usize {
            let at = section_table + i * 40;
            sections.push(Section {
                name: section_name(&bytes[at..at + 8]),
                virtual_size: read_u32(bytes, at + 8)?,
                virtual_address: read_u32(bytes, at + 12)?,
                size_of_raw_data: read_u32(bytes, at + 16)?,
                pointer_to_raw_data: read_u32(bytes, at + 20)?,
                characteristics: read_u32(bytes, at + 36)?,
            });
        }

        Ok(Self {
            machine,
            optional_magic,
            is_pe32_plus,
            image_base,
            size_of_image,
            size_of_headers,
            address_of_entry_point,
            subsystem,
            dll_characteristics,
            number_of_sections,
            sections,
            data_directories,
        })
    }

    pub fn is_x64(&self) -> bool {
        self.machine == MACHINE_AMD64 && self.is_pe32_plus
    }

    pub fn data_directory(&self, index: usize) -> DataDirectory {
        self.data_directories
            .get(index)
            .copied()
            .unwrap_or_default()
    }

    /// Translates an RVA to a raw file offset using the section table.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        let rva = rva as usize;
        if rva < self.size_of_headers as usize {
            return Some(rva);
        }
        for section in &self.sections {
            let va = section.virtual_address as usize;
            let span = section.virtual_size.max(section.size_of_raw_data) as usize;
            if (va..va.saturating_add(span)).contains(&rva) {
                let delta = rva - va;
                if delta < section.size_of_raw_data as usize {
                    return (section.pointer_to_raw_data as usize).checked_add(delta);
                }
                return None;
            }
        }
        None
    }

    /// Parses the base relocation directory into absolute RVAs.
    pub fn parse_relocations(&self, bytes: &[u8]) -> Result<Vec<Relocation>, PeError> {
        let dir = self.data_directory(DIR_BASERELOC);
        if dir.virtual_address == 0 || dir.size == 0 {
            return Ok(Vec::new());
        }
        let mut off = self
            .rva_to_offset(dir.virtual_address)
            .ok_or(PeError::OutOfBounds(
                "base relocation directory",
                dir.virtual_address as usize,
            ))?;
        let mut consumed: u32 = 0;
        let mut relocations = Vec::new();
        while consumed.saturating_add(8) <= dir.size {
            let block_rva = read_u32(bytes, off)?;
            let block_size = read_u32(bytes, off + 4)?;
            if block_size < 8 || consumed.saturating_add(block_size) > dir.size {
                return Err(PeError::InvalidRelocation(block_size));
            }
            let entries = (block_size - 8) / 2;
            for i in 0..entries {
                let entry = read_u16(bytes, off + 8 + i as usize * 2)?;
                let kind = entry >> 12;
                let offset = u32::from(entry & 0x0FFF);
                if kind == IMAGE_REL_BASED_ABSOLUTE {
                    continue;
                }
                let rva = block_rva
                    .checked_add(offset)
                    .ok_or(PeError::InvalidRelocation(block_size))?;
                relocations.push(Relocation { rva, kind });
            }
            off += block_size as usize;
            consumed = consumed.saturating_add(block_size);
        }
        Ok(relocations)
    }

    /// Parses the import directory, both ILT (names) and IAT RVAs.
    pub fn parse_imports(&self, bytes: &[u8]) -> Result<Vec<ImportLibrary>, PeError> {
        let dir = self.data_directory(DIR_IMPORT);
        if dir.virtual_address == 0 || dir.size == 0 {
            return Ok(Vec::new());
        }
        let mut desc_off = self
            .rva_to_offset(dir.virtual_address)
            .ok_or(PeError::InvalidImport("descriptor outside image"))?;
        let entry_size: usize = if self.is_pe32_plus { 8 } else { 4 };
        let mut libraries = Vec::new();
        for _ in 0..4096 {
            let original_first_thunk = read_u32(bytes, desc_off)?;
            let name_rva = read_u32(bytes, desc_off + 12)?;
            let first_thunk = read_u32(bytes, desc_off + 16)?;
            if original_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                break;
            }
            let name_off = self
                .rva_to_offset(name_rva)
                .ok_or(PeError::InvalidImport("library name outside image"))?;
            let dll_name = read_cstr(bytes, name_off)?;
            let thunk_rva = if original_first_thunk != 0 {
                original_first_thunk
            } else {
                first_thunk
            };
            let mut thunk_off = self
                .rva_to_offset(thunk_rva)
                .ok_or(PeError::InvalidImport("thunk table outside image"))?;
            let mut symbols = Vec::new();
            for index in 0..65_536u32 {
                let (name, ordinal) = if self.is_pe32_plus {
                    let value = read_u64(bytes, thunk_off)?;
                    if value == 0 {
                        break;
                    }
                    if value & (1u64 << 63) != 0 {
                        (None, Some((value & 0xFFFF) as u16))
                    } else {
                        let name_rva = (value & 0x7FFF_FFFF) as u32;
                        let off = self
                            .rva_to_offset(name_rva)
                            .ok_or(PeError::InvalidImport("import name outside image"))?;
                        let name = read_cstr(
                            bytes,
                            off.checked_add(2)
                                .ok_or(PeError::InvalidImport("hint/name overflow"))?,
                        )?;
                        (Some(name), None)
                    }
                } else {
                    let value = read_u32(bytes, thunk_off)?;
                    if value == 0 {
                        break;
                    }
                    if value & 0x8000_0000 != 0 {
                        (None, Some((value & 0xFFFF) as u16))
                    } else {
                        let off = self
                            .rva_to_offset(value & 0x7FFF_FFFF)
                            .ok_or(PeError::InvalidImport("import name outside image"))?;
                        let name = read_cstr(
                            bytes,
                            off.checked_add(2)
                                .ok_or(PeError::InvalidImport("hint/name overflow"))?,
                        )?;
                        (Some(name), None)
                    }
                };
                let iat_rva = index
                    .checked_mul(entry_size as u32)
                    .and_then(|step| first_thunk.checked_add(step))
                    .ok_or(PeError::InvalidImport("IAT RVA overflow"))?;
                symbols.push(ImportSymbol {
                    name,
                    ordinal,
                    iat_rva,
                });
                thunk_off = thunk_off
                    .checked_add(entry_size)
                    .ok_or(PeError::InvalidImport("thunk offset overflow"))?;
            }
            libraries.push(ImportLibrary { dll_name, symbols });
            desc_off = desc_off
                .checked_add(20)
                .ok_or(PeError::InvalidImport("descriptor offset overflow"))?;
        }
        Ok(libraries)
    }

    /// Expands a file-layout PE image into a virtual-layout image buffer of `SizeOfImage`.
    pub fn map_to_image(&self, bytes: &[u8]) -> Result<Vec<u8>, PeError> {
        let size = self.size_of_image as usize;
        if size == 0 {
            return Err(PeError::OutOfBounds("SizeOfImage", 0));
        }
        let headers = self.size_of_headers as usize;
        if headers > size || headers > bytes.len() {
            return Err(PeError::OutOfBounds("SizeOfHeaders", headers));
        }
        let mut image = vec![0u8; size];
        image[..headers].copy_from_slice(&bytes[..headers]);
        for section in &self.sections {
            let raw_len = section.size_of_raw_data as usize;
            if raw_len == 0 {
                continue;
            }
            let raw_start = section.pointer_to_raw_data as usize;
            let raw_end = raw_start
                .checked_add(raw_len)
                .ok_or(PeError::OutOfBounds("section raw data", raw_start))?;
            if raw_end > bytes.len() {
                return Err(PeError::OutOfBounds("section raw data", raw_start));
            }
            let dst_start = section.virtual_address as usize;
            if dst_start >= size {
                return Err(PeError::OutOfBounds("section virtual address", dst_start));
            }
            let virtual_len = if section.virtual_size == 0 {
                raw_len
            } else {
                section.virtual_size as usize
            };
            let copy_len = raw_len.min(virtual_len).min(size - dst_start);
            image[dst_start..dst_start + copy_len]
                .copy_from_slice(&bytes[raw_start..raw_start + copy_len]);
        }
        Ok(image)
    }
}

/// Applies base relocations to a virtual-layout image with `delta = new_base - image_base`.
pub fn apply_relocations_in_place(
    image: &mut [u8],
    relocations: &[Relocation],
    delta: i64,
) -> Result<(), PeError> {
    for relocation in relocations {
        let at = relocation.rva as usize;
        match relocation.kind {
            IMAGE_REL_BASED_ABSOLUTE => {}
            IMAGE_REL_BASED_HIGH => {
                let current = read_u16(image, at)?;
                let adjust = ((delta >> 16) & 0xFFFF) as u16;
                write_u16(image, at, current.wrapping_add(adjust))?;
            }
            IMAGE_REL_BASED_HIGHLOW => {
                let current = read_u32(image, at)?;
                let next = (i64::from(current)).wrapping_add(delta) as u32;
                write_u32(image, at, next)?;
            }
            IMAGE_REL_BASED_DIR64 => {
                let current = read_u64(image, at)?;
                let next = current.wrapping_add(delta as u64);
                write_u64(image, at, next)?;
            }
            other => return Err(PeError::UnsupportedRelocation(other)),
        }
    }
    Ok(())
}

#[cfg(test)]
pub mod test_pe {
    /// Builds a minimal PE32+ image with one `.text` section (RVA 0x1000),
    /// one DIR64 relocation at RVA 0x1010 and one KERNEL32!ExitProcess import.
    pub fn minimal_pe64(image_base: u64, entry_rva: u32) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

        let nt = 0x80usize;
        b[nt..nt + 4].copy_from_slice(b"PE\0\0");
        let coff = nt + 4;
        b[coff..coff + 2].copy_from_slice(&super::MACHINE_AMD64.to_le_bytes());
        b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        b[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        b[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes());

        let opt = coff + 20;
        b[opt..opt + 2].copy_from_slice(&super::OPTIONAL_MAGIC_PE32_PLUS.to_le_bytes());
        b[opt + 16..opt + 20].copy_from_slice(&entry_rva.to_le_bytes());
        b[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
        b[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        b[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        b[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        b[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        b[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let dirs = opt + 112;
        b[dirs + 8..dirs + 12].copy_from_slice(&0x1060u32.to_le_bytes());
        b[dirs + 12..dirs + 16].copy_from_slice(&40u32.to_le_bytes());
        b[dirs + 5 * 8..dirs + 5 * 8 + 4].copy_from_slice(&0x1040u32.to_le_bytes());
        b[dirs + 5 * 8 + 4..dirs + 5 * 8 + 8].copy_from_slice(&12u32.to_le_bytes());

        let section_table = opt + 240;
        b[section_table..section_table + 5].copy_from_slice(b".text");
        b[section_table + 8..section_table + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        b[section_table + 12..section_table + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        b[section_table + 16..section_table + 20].copy_from_slice(&0x200u32.to_le_bytes());
        b[section_table + 20..section_table + 24].copy_from_slice(&0x200u32.to_le_bytes());
        b[section_table + 36..section_table + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

        let raw = 0x200usize;
        b[raw] = 0xC3;
        b[raw + 0x10..raw + 0x18].copy_from_slice(&image_base.to_le_bytes());

        let reloc_block = raw + 0x40;
        b[reloc_block..reloc_block + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        b[reloc_block + 4..reloc_block + 8].copy_from_slice(&12u32.to_le_bytes());
        let dir64_entry = (super::IMAGE_REL_BASED_DIR64 << 12) | 0x10;
        b[reloc_block + 8..reloc_block + 10].copy_from_slice(&dir64_entry.to_le_bytes());

        let descriptor = raw + 0x60;
        b[descriptor..descriptor + 4].copy_from_slice(&0x1090u32.to_le_bytes());
        b[descriptor + 12..descriptor + 16].copy_from_slice(&0x10C0u32.to_le_bytes());
        b[descriptor + 16..descriptor + 20].copy_from_slice(&0x10A0u32.to_le_bytes());

        let ilt = raw + 0x90;
        b[ilt..ilt + 8].copy_from_slice(&0x10E0u64.to_le_bytes());
        let dll_name = b"KERNEL32.dll\0";
        b[raw + 0xC0..raw + 0xC0 + dll_name.len()].copy_from_slice(dll_name);
        let hint_name = raw + 0xE0;
        b[hint_name + 2..hint_name + 2 + 12].copy_from_slice(b"ExitProcess\0");
        b
    }
}

#[cfg(test)]
mod tests {
    use super::test_pe::minimal_pe64;
    use super::*;

    #[test]
    fn parses_pe64_headers() {
        let bytes = minimal_pe64(0x1_4000_0000, 0x1000);
        let info = PeInfo::parse(&bytes).expect("valid PE");
        assert!(info.is_pe32_plus);
        assert!(info.is_x64());
        assert_eq!(info.machine, MACHINE_AMD64);
        assert_eq!(info.image_base, 0x1_4000_0000);
        assert_eq!(info.size_of_image, 0x2000);
        assert_eq!(info.address_of_entry_point, 0x1000);
        assert_eq!(info.sections.len(), 1);
        assert_eq!(info.sections[0].name, ".text");
        assert!(info.sections[0].is_executable());
        assert_eq!(info.rva_to_offset(0x1000), Some(0x200));
        assert_eq!(info.rva_to_offset(0x10A0), Some(0x2A0));
        assert_eq!(info.rva_to_offset(0x1900), None);
    }

    #[test]
    fn parses_relocations_and_imports() {
        let bytes = minimal_pe64(0x1_4000_0000, 0x1000);
        let info = PeInfo::parse(&bytes).unwrap();
        let relocs = info.parse_relocations(&bytes).unwrap();
        assert_eq!(
            relocs,
            vec![Relocation {
                rva: 0x1010,
                kind: IMAGE_REL_BASED_DIR64
            }]
        );
        let imports = info.parse_imports(&bytes).unwrap();
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].dll_name, "KERNEL32.dll");
        assert_eq!(imports[0].symbols.len(), 1);
        assert_eq!(imports[0].symbols[0].name.as_deref(), Some("ExitProcess"));
        assert_eq!(imports[0].symbols[0].ordinal, None);
        assert_eq!(imports[0].symbols[0].iat_rva, 0x10A0);
    }

    #[test]
    fn maps_sections_and_applies_relocations() {
        let bytes = minimal_pe64(0x1_4000_0000, 0x1000);
        let info = PeInfo::parse(&bytes).unwrap();
        let relocs = info.parse_relocations(&bytes).unwrap();
        let mut image = info.map_to_image(&bytes).unwrap();
        assert_eq!(image.len(), 0x2000);
        assert_eq!(image[0], b'M');
        assert_eq!(image[0x1000], 0xC3);
        assert_eq!(read_u64(&image, 0x1010).unwrap(), 0x1_4000_0000);

        let new_base = 0x1_5000_0000u64;
        let delta = new_base.wrapping_sub(info.image_base) as i64;
        apply_relocations_in_place(&mut image, &relocs, delta).unwrap();
        assert_eq!(read_u64(&image, 0x1010).unwrap(), new_base);
    }

    #[test]
    fn rejects_malformed_images() {
        assert!(matches!(
            PeInfo::parse(&[0u8; 8]),
            Err(PeError::TooSmall(_, _))
        ));
        let mut bytes = minimal_pe64(0x1_4000_0000, 0x1000);
        bytes[0] = b'X';
        assert!(matches!(
            PeInfo::parse(&bytes),
            Err(PeError::BadDosMagic(_))
        ));
        let mut bytes = minimal_pe64(0x1_4000_0000, 0x1000);
        bytes[0x80] = b'X';
        assert!(matches!(
            PeInfo::parse(&bytes),
            Err(PeError::BadNtSignature(_))
        ));
        let mut bytes = minimal_pe64(0x1_4000_0000, 0x1000);
        bytes.truncate(0x300);
        let info = PeInfo::parse(&bytes).unwrap();
        assert!(matches!(
            info.map_to_image(&bytes),
            Err(PeError::OutOfBounds("section raw data", _))
        ));
    }
}
