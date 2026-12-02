//! Offline login import from Bitwarden JSON exports (SPEC §13.3).

use std::collections::HashSet;

use crate::error::{Error, Result};
use crate::interop::{Import, parse_totp};
use crate::json::{self, Value};
use crate::model::{Entry, EntryKind, Field, FieldKind};
use crate::{crypto, host};

pub const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;
const FORMAT: Error = Error::Format("invalid Bitwarden JSON export");

/// Parses an unencrypted Bitwarden JSON export.
pub fn import(data: &[u8]) -> Result<Import> {
    if data.len() > MAX_EXPORT_BYTES {
        return Err(Error::Invalid("Bitwarden JSON files must be at most 16 MiB"));
    }
    let doc = parse(data)?;
    match doc.get("encrypted") {
        Some(Value::Bool(true)) => Err(Error::Unsupported("export plain JSON from Bitwarden for this import")),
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
