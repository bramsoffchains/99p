//! Plaintext framing before AEAD, SPEC §6.1: header, optional raw DEFLATE, 1 KiB padding.

use zeroize::{Zeroize, Zeroizing};

use crate::codec;
use crate::error::{Error, Result};
use crate::model::Vault;
use crate::secret::SecretBytes;

pub const SCHEMA_V: u16 = 1;
const INFLATE_CAP: usize = 1 << 20;

/// `ct_len` for a stored body of `body_len` bytes.
pub fn ct_len_for(body_len: usize) -> usize {
    (12 + body_len + 16).div_ceil(1024) * 1024
}

/// Frames `body`, compressing it when that helps, and pads to `ct_len − 16`.
/// With `pad = false` (exports) no padding is added.
pub fn pack(body: &[u8], pad: bool) -> Result<Vec<u8>> {
    if body.len() > INFLATE_CAP {
        return Err(Error::Capacity { needed: body.len(), available: INFLATE_CAP });
    }
    let mut z = miniz_oxide::deflate::compress_to_vec(body, 10);
    let (method, stored): (u8, &[u8]) = if z.len() < body.len() {
        (1, &z)
    } else {
        (0, body)
    };
    let total = if pad {
        ct_len_for(stored.len()) - 16
    } else {
        12 + stored.len()
    };
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&SCHEMA_V.to_le_bytes());
    out.push(method);
    out.push(0);
    out.extend_from_slice(&(stored.len() as u32).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(stored);
    out.resize(total, 0);
    z.zeroize();
    Ok(out)
}

/// Uses the same framing and decoder for new saves and encrypted exports.
pub(crate) fn pack_vault(vault: &Vault, pad: bool) -> Result<Zeroizing<Vec<u8>>> {
    let body = Zeroizing::new(codec::encode_vault(vault));
    let packed = Zeroizing::new(pack(&body, pad)?);
    let (_, decoded) = unpack(&packed)?;
    codec::decode_vault(decoded.as_slice())?;
    Ok(packed)
}

/// Returns `(schema_v, body)`. A newer `schema_v` is reported to the caller,
/// which opens the vault read-only.
pub fn unpack(pt: &[u8]) -> Result<(u16, SecretBytes)> {
    if pt.len() < 12 || pt[3] != 0 {
        return Err(Error::Format("payload header"));
    }
    let schema = u16::from_le_bytes([pt[0], pt[1]]);
    let body_len = u32::from_le_bytes(pt[4..8].try_into().unwrap()) as usize;
    let raw_len = u32::from_le_bytes(pt[8..12].try_into().unwrap()) as usize;
    let stored = pt
        .get(12..12 + body_len)
        .ok_or(Error::Format("payload body length"))?;
    if raw_len > INFLATE_CAP {
        return Err(Error::Format("payload too large"));
    }
    let body = match pt[2] {
        0 if body_len == raw_len => SecretBytes::new(stored),
        0 => return Err(Error::Format("uncompressed payload length")),
        1 => {
            let mut v = miniz_oxide::inflate::decompress_to_vec_with_limit(stored, raw_len)
                .map_err(|_| Error::Format("inflate"))?;
            let ok = v.len() == raw_len;
            let s = SecretBytes::new(&v);
            v.zeroize();
            if !ok {
                return Err(Error::Format("inflated length"));
            }
            s
        }
        _ => return Err(Error::Unsupported("compression method")),
    };
    Ok((schema, body))
}
