mod common;

use common::{PASS, opts, random_string, unlock};
use p99_core::{Error, Session, bitwarden, container, mock::MockYubiKey, model::FieldKind};
use std::fmt::Write;

// Synthetic vectors produced independently with Python hashlib, hmac and
// cryptography. The password has a decomposed accent and trailing space.
const PASS_EXPORT: &str = "demo export cafe\u{301} ";
const PBKDF2: &[u8] = include_bytes!("fixtures/bitwarden-pbkdf2.json");
const ARGON2ID: &[u8] = include_bytes!("fixtures/bitwarden-argon2id.json");

#[test]
fn opens_both_export_kdfs_and_rejects_bad_passwords_and_macs() {
    for data in [PBKDF2, ARGON2ID] {
        let r = bitwarden::import(data, PASS_EXPORT.as_bytes()).unwrap();
        assert!(r.skipped.is_empty());
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].hosts, ["example.com"]);
        assert_eq!(r.entries[0].fields[1].value, b"synthetic password");
        assert!(matches!(bitwarden::import(data, b"wrong"), Err(Error::Decrypt)));
        assert!(matches!(bitwarden::import(data, b""), Err(Error::Invalid(_))));
    }
    let mut corrupt = PBKDF2.to_vec();
    let tag = corrupt.iter().rposition(|&b| b == b'|').unwrap() + 1;
    corrupt[tag] = if corrupt[tag] == b'A' { b'B' } else { b'A' };
    assert!(matches!(bitwarden::import(&corrupt, PASS_EXPORT.as_bytes()), Err(Error::Decrypt)));
}

#[test]
fn rejects_account_restricted_exports_and_excessive_kdf_cost() {
    let restricted = br#"{"encrypted":true,"passwordProtected":false,"items":[]}"#;
    assert!(matches!(bitwarden::import(restricted, b"anything"), Err(Error::Unsupported(_))));
    let excessive = std::str::from_utf8(ARGON2ID).unwrap()
        .replace("\"kdfMemory\": 16", "\"kdfMemory\": 4294967295");
    assert!(matches!(bitwarden::import(excessive.as_bytes(), PASS_EXPORT.as_bytes()), Err(Error::Unsupported(_))));
    assert!(bitwarden::import(br#"{"encrypted":false,"items":{}}"#, b"").is_err());
}

#[test]
fn imports_login_fields_without_broadening_explicit_uri_rules() {
    let data = br#"{
        "encrypted": false, "folders": [], "items": [
            {"type":1,"id":"2dd6b619-d736-451a-8144-4641f9740d93","name":"Example",
             "notes":"Synthetic note","login":{"username":"alice","password":"  synthetic  ",
               "totp":"JBSWY3DPEHPK3PXP","uris":[
                 {"match":null,"uri":"https://Example.com/login"},
                 {"match":1,"uri":"https://example.com/"},
                 {"match":0,"uri":"https://account.example.net:443/"},
                 {"match":3,"uri":"https://exact.example.com/account"},
                 {"match":5,"uri":"https://never.example.com"},
                 {"match":2,"uri":"https://prefix.example.com:8443/login/"},
                 {"match":4,"uri":"^https://regex\\.example\\.com$"},
                 {"match":1,"uri":"https://Port.Example.com:8443/"},
                 {"match":null,"uri":"https://port.example.com:8443/#/signin"},
                 {"uri":"https://port.example.com:9443/"},
                 {"match":1,"uri":"http://port.example.com:8080/"},
                 {"match":1,"uri":"https://port.example.com:65536/"},
                 {"match":null,"uri":"androidapp://com.example.test"}
               ]},"fields":[{"name":"Code","type":1,"value":"synthetic code"}]},
            {"type":1,"id":"2DD6B619-D736-451A-8144-4641F9740D93","name":"Duplicate","login":{}},
            {"type":1,"name":"Passkey","login":{"fido2Credentials":[{}]}},
            {"type":1,"name":"Trashed","deletedDate":"2026-01-01","login":{}},
            {"type":2,"name":"Note"},
            {"type":1,"name":"Malformed","login":{"password":5}}
        ]
    }"#;
    let r = bitwarden::import(data, b"").unwrap();
    assert_eq!(r.entries.len(), 1);
    assert_eq!(r.skipped.iter().map(|s| s.0).collect::<Vec<_>>(), [2, 3, 4, 5, 6]);
    let e = &r.entries[0];
    assert_eq!(e.hosts, ["example.com", "account.example.net"]);
    assert_eq!(e.fields[1].value, b"  synthetic  ");
    assert_eq!(e.fields[2].kind, FieldKind::Note);
    assert_eq!(e.fields[3].kind, FieldKind::Totp);
    let websites = |e: &p99_core::model::Entry| e.fields.iter()
        .filter(|f| f.kind == FieldKind::WebsiteOrigin)
        .map(|f| String::from_utf8(f.value.clone()).unwrap()).collect::<Vec<_>>();
    assert_eq!(websites(e), ["https://port.example.com:8443", "https://port.example.com:9443"]);
    assert_eq!(e.fields.iter().filter(|f| f.label.as_deref() == Some("Bitwarden URI")
        && f.kind == FieldKind::CustomSecret).count(), 7);
    let encrypted = bitwarden::import(PBKDF2, PASS_EXPORT.as_bytes()).unwrap();
    assert_eq!(e.id, encrypted.entries[0].id);

    // Re-import a previously imported item and reopen the vault from the card.
    let mut session = Session::provision(MockYubiKey::new(8111), PASS, &opts()).unwrap();
    session.upsert_many(encrypted.entries).unwrap();
    session.upsert_many(r.entries).unwrap();
    let session = unlock(session.into_card());
    let entries = session.entries().unwrap().collect::<Vec<_>>();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].hosts, ["example.com", "account.example.net"]);
    assert_eq!(websites(entries[0]), ["https://port.example.com:8443", "https://port.example.com:9443"]);
}

#[test]
fn saves_and_reimports_eight_hundred_bitwarden_logins_in_single_bank_mode() {
    let mut data = String::from(r#"{"encrypted":false,"items":["#);
    for i in 0..800 {
        if i != 0 { data.push(','); }
        write!(data, r#"{{"type":1,"id":"00000000-0000-4000-8000-{i:012x}","name":"Example {i}",
            "login":{{"username":"alice","password":"{}","uris":[{{"uri":"https://site{i}.example.com/"}}]}}}}"#,
            random_string(20)).unwrap();
    }
    data.push_str("]}");
    let entries = bitwarden::import(data.as_bytes(), b"").unwrap().entries;
    let mut session = Session::provision(MockYubiKey::new(8110), PASS, &opts()).unwrap();
    let capacity = session.capacity().unwrap();
    assert!(matches!(session.upsert_many(entries.clone()), Err(Error::Capacity { .. })));
    assert_eq!(session.capacity().unwrap(), capacity);
    assert_eq!(session.entries().unwrap().count(), 0);
    session.set_single_bank(true).unwrap();
    session.upsert_many(entries).unwrap();
    assert!(session.capacity().unwrap().used > container::max_ct_len(false));
    let mut session = unlock(session.into_card());
    assert_eq!(session.entries().unwrap().count(), 800);
    session.upsert_many(bitwarden::import(data.as_bytes(), b"").unwrap().entries).unwrap();
    assert_eq!(unlock(session.into_card()).entries().unwrap().count(), 800);
}
