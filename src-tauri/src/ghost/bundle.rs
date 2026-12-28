use crate::ghost::error::GhostError;
use crate::ghost::poly::keystream_xorshift;

/// Embedded default configuration compiled directly into the binary (`.rodata`).
pub const EMBEDDED_DEFAULT_CONFIG: &[u8] = include_bytes!("assets/default-config.json");

const BUNDLE_MAGIC: &[u8; 8] = b"GHSTBND1";
const HEADER_LEN: usize = 8 + 8 + 4 + 8;
const MAX_RESOURCES: usize = 1024;
const MAX_RESOURCE_NAME: usize = 256;
const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xCBF2_9CE4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

fn encode_inner(resources: &[(Vec<u8>, Vec<u8>)]) -> Result<Vec<u8>, GhostError> {
    if resources.len() > MAX_RESOURCES {
        return Err(GhostError::invalid(format!(
            "bundle may hold at most {MAX_RESOURCES} resources"
        )));
    }
    let mut inner = Vec::new();
    inner.extend_from_slice(&(resources.len() as u32).to_le_bytes());
    for (name, data) in resources {
        if name.is_empty() || name.len() > MAX_RESOURCE_NAME {
            return Err(GhostError::invalid("resource names must be 1..=256 bytes"));
        }
        inner.extend_from_slice(&(name.len() as u16).to_le_bytes());
        inner.extend_from_slice(name);
        inner.extend_from_slice(&(data.len() as u32).to_le_bytes());
        inner.extend_from_slice(data);
    }
    if inner.len() > MAX_BUNDLE_BYTES {
        return Err(GhostError::invalid("bundle exceeds size limit"));
    }
    Ok(inner)
}

fn decode_inner(inner: &[u8]) -> Result<Vec<(String, Vec<u8>)>, GhostError> {
    let mut cursor = 0usize;
    let take = |cursor: &mut usize, count: usize| -> Result<&[u8], GhostError> {
        let end = cursor
            .checked_add(count)
            .ok_or_else(|| GhostError::invalid("bundle offset overflow"))?;
        if end > inner.len() {
            return Err(GhostError::invalid("truncated bundle payload"));
        }
        let slice = &inner[*cursor..end];
        *cursor = end;
        Ok(slice)
    };
    let count = u32::from_le_bytes(
        take(&mut cursor, 4)?
            .try_into()
            .map_err(|_| GhostError::invalid("bad resource count"))?,
    ) as usize;
    if count > MAX_RESOURCES {
        return Err(GhostError::invalid("bundle resource count out of range"));
    }
    let mut resources = Vec::with_capacity(count);
    for _ in 0..count {
        let name_len = u16::from_le_bytes(
            take(&mut cursor, 2)?
                .try_into()
                .map_err(|_| GhostError::invalid("bad resource name length"))?,
        ) as usize;
        if name_len == 0 || name_len > MAX_RESOURCE_NAME {
            return Err(GhostError::invalid("resource name length out of range"));
        }
        let name = String::from_utf8(take(&mut cursor, name_len)?.to_vec())
            .map_err(|_| GhostError::invalid("resource name is not UTF-8"))?;
        let data_len = u32::from_le_bytes(
            take(&mut cursor, 4)?
                .try_into()
                .map_err(|_| GhostError::invalid("bad resource data length"))?,
        ) as usize;
        if data_len > MAX_BUNDLE_BYTES {
            return Err(GhostError::invalid("resource data length out of range"));
        }
        let data = take(&mut cursor, data_len)?.to_vec();
        resources.push((name, data));
    }
    if cursor != inner.len() {
        return Err(GhostError::invalid("trailing bytes after bundle resources"));
    }
    Ok(resources)
}

/// Packs named resources into an encrypted, integrity-checked binary bundle.
pub fn pack_bundle(resources: &[(&str, &[u8])], seed: u64) -> Result<Vec<u8>, GhostError> {
    let owned: Vec<(Vec<u8>, Vec<u8>)> = resources
        .iter()
        .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
        .collect();
    let inner = encode_inner(&owned)?;
    let checksum = fnv1a64(&inner);
    let mut encrypted = inner.clone();
    keystream_xorshift(seed, &mut encrypted);
    let mut out = Vec::with_capacity(HEADER_LEN + encrypted.len());
    out.extend_from_slice(BUNDLE_MAGIC);
    out.extend_from_slice(&seed.to_le_bytes());
    out.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&encrypted);
    Ok(out)
}

/// Decrypts and validates a bundle produced by [`pack_bundle`].
pub fn unpack_bundle(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, GhostError> {
    if bytes.len() < HEADER_LEN {
        return Err(GhostError::invalid("bundle is truncated"));
    }
    if &bytes[..8] != BUNDLE_MAGIC {
        return Err(GhostError::invalid("bundle magic mismatch"));
    }
    let seed = u64::from_le_bytes(
        bytes[8..16]
            .try_into()
            .map_err(|_| GhostError::invalid("bad bundle seed"))?,
    );
    let plain_len = u32::from_le_bytes(
        bytes[16..20]
            .try_into()
            .map_err(|_| GhostError::invalid("bad bundle length"))?,
    ) as usize;
    let checksum = u64::from_le_bytes(
        bytes[20..28]
            .try_into()
            .map_err(|_| GhostError::invalid("bad bundle checksum"))?,
    );
    if plain_len > MAX_BUNDLE_BYTES {
        return Err(GhostError::invalid("bundle length exceeds limit"));
    }
    let encrypted = &bytes[HEADER_LEN..];
    if encrypted.len() != plain_len {
        return Err(GhostError::invalid("bundle length does not match header"));
    }
    let mut inner = encrypted.to_vec();
    keystream_xorshift(seed, &mut inner);
    if fnv1a64(&inner) != checksum {
        return Err(GhostError::invalid(
            "bundle checksum mismatch (wrong key or tampered payload)",
        ));
    }
    decode_inner(&inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_round_trip_and_tamper_detection() {
        let bundle = pack_bundle(
            &[
                ("config.json", EMBEDDED_DEFAULT_CONFIG),
                ("shellcode.bin", &[0xDE, 0xAD, 0xBE, 0xEF]),
            ],
            0x1122_3344_5566_7788,
        )
        .unwrap();
        let unpacked = unpack_bundle(&bundle).unwrap();
        assert_eq!(unpacked.len(), 2);
        assert_eq!(unpacked[0].0, "config.json");
        assert_eq!(unpacked[0].1, EMBEDDED_DEFAULT_CONFIG);
        assert_eq!(unpacked[1].1, vec![0xDE, 0xAD, 0xBE, 0xEF]);

        let mut tampered = bundle.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(unpack_bundle(&tampered).is_err());

        let mut wrong_key = bundle.clone();
        wrong_key[8] ^= 0xFF;
        assert!(unpack_bundle(&wrong_key).is_err());
    }

    #[test]
    fn embedded_default_config_is_present() {
        let text = std::str::from_utf8(EMBEDDED_DEFAULT_CONFIG).unwrap();
        assert!(text.contains("defaultHost"));
    }
}
