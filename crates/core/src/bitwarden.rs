//! Offline login import from Bitwarden JSON exports (SPEC §13.3).

use std::collections::HashSet;

use aes::Aes256;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::interop::{Import, b64_decode, parse_totp};
use crate::json::{self, Value};
use crate::model::{Entry, EntryKind, Field, FieldKind};
use crate::{SecretBytes, crypto, host};

pub const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;
const FORMAT: Error = Error::Format("invalid Bitwarden JSON export");
const KDF_LIMITS: Error = Error::Unsupported("Bitwarden export KDF parameters outside supported bounds");

/// The password is the exact UTF-8 export password. Plain JSON needs none.
pub fn import(data: &[u8], password: &[u8]) -> Result<Import> {
    if data.len() > MAX_EXPORT_BYTES {
        return Err(Error::Invalid("Bitwarden JSON files must be at most 16 MiB"));
    }
    let doc = parse(data)?;
    match doc.get("encrypted") {
        Some(Value::Bool(true)) => open_encrypted(&doc, password),
        None | Some(Value::Bool(false)) => import_logins(&doc),
        _ => Err(FORMAT),
    }
}

fn parse(data: &[u8]) -> Result<Value> {
    let text = std::str::from_utf8(data).map_err(|_| FORMAT)?;
    json::parse(text.trim_start_matches('\u{feff}'))
}

fn string<'a>(parent: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match parent.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        _ => Err(FORMAT),
    }
}

fn array<'a>(parent: &'a Value, key: &str) -> Result<&'a [Value]> {
    match parent.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(values)) => Ok(values),
        _ => Err(FORMAT),
    }
}

fn open_encrypted(doc: &Value, password: &[u8]) -> Result<Import> {
    match doc.get("passwordProtected") {
        Some(Value::Bool(true)) => {}
        None | Some(Value::Bool(false)) => {
            return Err(Error::Unsupported("Bitwarden account-restricted export. Re-export as Password protected or plain JSON"));
        }
        _ => return Err(FORMAT),
    }
    if password.is_empty() {
        return Err(Error::Invalid("enter the Bitwarden export password"));
    }
    let salt = string(doc, "salt")?.filter(|s| !s.is_empty() && s.len() <= 128).ok_or(FORMAT)?;
    let check = string(doc, "encKeyValidation_DO_NOT_EDIT")?
        .filter(|s| !s.is_empty() && s.len() <= 512).ok_or(FORMAT)?;
    let data = string(doc, "data")?.filter(|s| !s.is_empty()).ok_or(FORMAT)?;
    let master = derive_key(doc, password, salt.as_bytes())?;
    let stretch = Hkdf::<Sha256>::from_prk(master.as_slice()).map_err(|_| FORMAT)?;
    let mut enc_key = SecretBytes::zeroed(32);
    let mut mac_key = SecretBytes::zeroed(32);
    stretch.expand(b"enc", enc_key.as_mut_slice()).map_err(|_| FORMAT)?;
    stretch.expand(b"mac", mac_key.as_mut_slice()).map_err(|_| FORMAT)?;
    open_string(check, enc_key.as_slice(), mac_key.as_slice(), |_| Ok(()))?;
    open_string(data, enc_key.as_slice(), mac_key.as_slice(), |plain| {
        let doc = parse(plain)?;
        match doc.get("encrypted") {
            None | Some(Value::Bool(false)) => import_logins(&doc),
            _ => Err(FORMAT),
        }
    })
}

fn derive_key(doc: &Value, password: &[u8], salt: &[u8]) -> Result<SecretBytes> {
    let param = |name| doc.get(name).and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok()).ok_or(KDF_LIMITS);
    let rounds = param("kdfIterations")?;
    // The KDF uses the UTF-8 text of the salt as stored in the file.
    match param("kdfType")? {
        0 if (5_000..=2_000_000).contains(&rounds) => {
            let mut key = SecretBytes::zeroed(32);
            pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, rounds, key.as_mut_slice());
            Ok(key)
        }
        1 if (2..=10).contains(&rounds) => {
            let memory = param("kdfMemory")?;
            let lanes = param("kdfParallelism")?;
            if !(16..=1024).contains(&memory) || !(1..=16).contains(&lanes) {
                return Err(KDF_LIMITS);
            }
            let params = argon2::Params::new(memory * 1024, rounds, lanes, Some(32))
                .map_err(|_| KDF_LIMITS)?;
            crypto::argon2id_key(password, &crypto::sha256(&[salt]), params)
        }
        _ => Err(KDF_LIMITS),
    }
}

fn open_string<T>(
    encoded: &str, enc_key: &[u8], mac_key: &[u8], read: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<T> {
    let encoded = encoded.strip_prefix("2.").ok_or(Error::Unsupported("Bitwarden export cipher"))?;
    let mut parts = encoded.split('|');
    let iv = b64_decode(parts.next().ok_or(FORMAT)?)?;
    let mut data = Zeroizing::new(b64_decode(parts.next().ok_or(FORMAT)?)?);
    let tag = b64_decode(parts.next().ok_or(FORMAT)?)?;
    if parts.next().is_some() || iv.len() != 16 || tag.len() != 32 || data.is_empty() || data.len() % 16 != 0 {
        return Err(FORMAT);
    }
    // Authenticate IV and ciphertext before trying to decrypt or unpad.
    let mut mac = Hmac::<Sha256>::new_from_slice(mac_key).map_err(|_| FORMAT)?;
    mac.update(&iv);
    mac.update(&data);
    mac.verify_slice(&tag).map_err(|_| Error::Decrypt)?;
    let plain = cbc::Decryptor::<Aes256>::new_from_slices(enc_key, &iv).map_err(|_| FORMAT)?
        .decrypt_padded::<Pkcs7>(&mut data).map_err(|_| Error::Decrypt)?;
    read(plain)
}

fn import_logins(doc: &Value) -> Result<Import> {
    let Some(Value::Array(items)) = doc.get("items") else { return Err(FORMAT) };
    let mut out = Import::default();
    let mut seen = HashSet::new();
    for (i, item) in items.iter().enumerate() {
        let order = i + 1;
        if item.get("type").and_then(Value::as_u64) != Some(1) {
            out.skipped.push((order, "not a Bitwarden login"));
        } else if item.get("deletedDate").is_some_and(|v| !matches!(v, Value::Null)) {
            out.skipped.push((order, "login is in the Bitwarden trash"));
        } else {
            match login(item) {
                Ok(Some(e)) if seen.insert(e.id) => out.entries.push(e),
                Ok(Some(_)) => out.skipped.push((order, "duplicate Bitwarden item ID")),
                Ok(None) => out.skipped.push((order, "passkey-only login")),
                Err(Error::Format(_)) => out.skipped.push((order, "malformed Bitwarden login")),
                Err(e) => return Err(e),
            }
        }
    }
    Ok(out)
}

fn login(item: &Value) -> Result<Option<Entry>> {
    let Some(login @ Value::Object(_)) = item.get("login") else { return Err(FORMAT) };
    let name = string(item, "name")?.filter(|s| !s.trim().is_empty()).ok_or(FORMAT)?;
    let username = string(login, "username")?.filter(|s| !s.is_empty());
    let password = string(login, "password")?.filter(|s| !s.is_empty());
    let otp = string(login, "totp")?.filter(|s| !s.is_empty());
    if password.is_none() && otp.is_none() && !array(login, "fido2Credentials")?.is_empty() {
        return Ok(None);
    }
    let mut entry = Entry {
        id: item_id(string(item, "id")?)?, kind: EntryKind::Login, name: name.into(),
        hosts: vec![], fields: vec![], created_at: 0, updated_at: 0, deleted: false, extra: vec![],
    };
    for (kind, value) in [(FieldKind::Username, username), (FieldKind::Password, password),
                           (FieldKind::Note, string(item, "notes")?.filter(|s| !s.is_empty()))] {
        if let Some(value) = value {
            entry.fields.push(Field::new(kind, value.as_bytes()));
        }
    }
    if let Some(otp) = otp {
        entry.fields.push(match parse_totp(otp) {
            Ok(value) => Field { kind: FieldKind::Totp, label: None, value },
            Err(_) => custom(FieldKind::CustomSecret, "One-time password", otp),
        });
    }
    for u in array(login, "uris")? {
        if let Some(uri) = string(u, "uri")?.filter(|s| !s.trim().is_empty()) {
            if let Some(host) = autofill_host(uri, u.get("match")) {
                if !entry.hosts.contains(&host) {
                    entry.hosts.push(host);
                }
            } else {
                entry.fields.push(custom(FieldKind::CustomSecret, "Bitwarden URI", uri));
            }
        }
    }
    for f in array(item, "fields")? {
        let kind = match f.get("type").and_then(Value::as_u64) {
            Some(0 | 2) => FieldKind::CustomText,
            Some(1) => FieldKind::CustomSecret,
            _ => continue,
        };
        if let Some(value) = string(f, "value")? {
            let name = string(f, "name")?.filter(|s| !s.is_empty()).unwrap_or("Bitwarden field");
            entry.fields.push(custom(kind, name, value));
        }
    }
    Ok(Some(entry))
}

fn item_id(id: Option<&str>) -> Result<u64> {
    let Some(id) = id else { return crypto::random_u64() };
    let mut uuid: [u8; 36] = id.as_bytes().try_into().map_err(|_| FORMAT)?;
    if !uuid.iter().enumerate().all(|(i, b)| {
        if matches!(i, 8 | 13 | 18 | 23) { *b == b'-' } else { b.is_ascii_hexdigit() }
    }) {
        return Err(FORMAT);
    }
    uuid.make_ascii_lowercase();
    let digest = crypto::sha256(&[b"99p/v1/bitwarden/item-id", &uuid]);
    Ok(u64::from_le_bytes(digest[..8].try_into().unwrap()))
}

fn autofill_host(uri: &str, mode: Option<&Value>) -> Option<String> {
    // Exact URL, Starts with, Regex and Never cannot be represented by a host.
    if !matches!(mode, None | Some(Value::Null)) && !matches!(mode.and_then(Value::as_u64), Some(0 | 1)) {
        return None;
    }
    let uri = uri.trim();
    let (scheme, rest) = uri.split_once("://").unwrap_or(("https", uri));
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let bare = !authority.contains('@')
        && if authority.starts_with('[') { authority.ends_with(']') } else { !authority.contains(':') };
    bare.then(|| host::normalize(uri).ok()).flatten()
        .filter(|h| h.contains('.') || h.starts_with('[') || h == "localhost")
}

fn custom(kind: FieldKind, name: &str, value: &str) -> Field {
    Field { kind, label: Some(name.into()), value: value.as_bytes().to_vec() }
}
