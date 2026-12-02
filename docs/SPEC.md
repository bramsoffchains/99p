# 99passwords: format and crypto spec (v1)

> "I got 99passwords, but a breach ain't one."

Status: **draft v1**, for review before the core is implemented. Normative
words (MUST, SHOULD) are used loosely but on purpose. All integers are
little-endian unless stated. `||` is concatenation. "Card" means a YubiKey 5
running the PIV application.

Contents: 1 Principles · 2 Layout on the card · 3 Manifest · 4 Bank image ·
5 Keys and crypto · 6 Payload and schema · 7 PIV APDU profile · 8 Provisioning
and management key · 9 Save, load, tearing, clones · 10 Favicon cache ·
11 FFI · 12 Browser bridge · 13 Export / import · 14 Threat model ·
15 Open questions to verify on hardware

---

## 1. Principles

- The vault exists only on YubiKeys (and in optional user-initiated `.99p`
  exports). Nothing else persists on disk except: the encrypted favicon cache
  (§10), the Chrome native-messaging host manifest (no secrets, §12.1; on
  Windows also its per-user registry key), and app preferences that contain
  no vault data (window position, chosen reader, auto-lock and generator
  options).
- The Rust core is offline by construction: no async runtime, no HTTP, no TLS,
  no sockets (the socket lives in the app and the bridge, not the core), no
  proc-macros, no C build scripts. `scripts/check.sh` rejects these crates.
- Dependencies (pinned, all pure Rust, one version of each RustCrypto trait crate):
  `chacha20poly1305 0.11`, `p256 0.14` (arithmetic, ecdh), `hkdf 0.13`,
  `hmac 0.13`, `sha2 0.11`, `sha1 0.11` (TOTP only), `aes 0.9` / `des 0.9` (management-key auth only),
  `zeroize 1.9` (no derive), `getrandom 0.4`, `miniz_oxide 0.9`.
  RustCrypto `argon2 0.6.0` implements the memory-hard passphrase derivation
  for new vaults (§5.1). The core has no proc-macro dependencies.
- FFI is a hand-written plain C ABI (§11), not UniFFI: UniFFI pulls in
  `syn`/proc-macros, a scaffolding generator and a runtime, which conflicts
  with the minimal, auditable goal. The surface the app needs is small (~20
  functions).

## 2. Layout on the card

Yubico documents that PUT DATA stores any tag in `0x5F0000..=0x5FFFFF`
(except Discovery, Printed and BITGT), that each object holds at most
**3,052 bytes**, and that all certificates and data objects share **51,200
bytes** of NVM, including the attestation certificate and any certificates the
user already has.

| Object | Purpose |
|---|---|
| `0x5FC200` | Manifest, 88 bytes (§3) |
| `0x5FC210`..`0x5FC217` | Bank A, chunks 0..7 |
| `0x5FC220`..`0x5FC227` | Bank B, chunks 0..7 |
| Slot `0x82` | P-256 vault key, PIN policy ALWAYS, touch policy ALWAYS |
| PIN | 8 characters derived from the passphrase (§5.1), 1–255 attempts per key (default 255) |
| PUK | blocked at provisioning: there is no way to reset the PIN |

- `OBJ_MAX = 3052` is the maximum bytes stored per object (the value inside
  tag `53`). Verify on hardware in phase 3 (§15); keep it a constant.
- Objects use exactly the size of their content, so a small vault uses little
  NVM even with two banks.
- **A/B mode** (default): bank capacity 8 × 3052 = 24,416 bytes of image.
  After the 216-byte header and 1 KiB padding the ciphertext can be at most
  23 KiB (23,552 bytes), which is 23,536 bytes of compressed plaintext.
- **Single-bank mode** (core setting and manifest flag): one bank spans
  `0x5FC210..17` then `0x5FC220..27`, 16 chunks, 48,832 bytes, so up to 47 KiB
  of ciphertext. Writes overwrite the live bank and can leave it unreadable
  if interrupted. Select a mode during desktop setup or change it under
  **Settings → Vault storage** after unlocking. Use a verified backup
  for a vault configured with single-bank storage.
- Measured (core `benchmark` test): 500 logins with 20-character random
  passwords, one in five with TOTP, need about 26 KB of ciphertext when their
  timestamps differ, so an A/B bank holds roughly 450 such entries. A bulk
  import (shared timestamps) of 500 still fits A/B in this benchmark.
  Capacity varies with the data and available PIV storage.
- Measured (core `capacity` test, saving one item at a time until full):

  | Content | A/B | Single-bank |
  |---|---|---|
  | Logins, 1 in 5 with TOTP | 438 | 918 |
  | Logins, all with TOTP | 323 | 676 |
  | Mixed: per 20 items, 16 logins, 2 notes, 1 card, 1 API key | 376 | 795 |
  | Notes only (~300 characters each) | 227 | 480 |
  | Mixed, key already holding 4.5 KB of other certificates | 360 | 759 |

- If a write runs out of NVM partway (`6A84`) and may have overlapped the
  committed image, the core tries to restore the original bytes before
  returning the error. The same card transaction covers both operations.
- The UI capacity indicator uses the binary sizes of the padded ciphertext
  and the layout's ciphertext limit. Additional PIV certificates or objects
  may consume storage before that limit is reached. A raw body over 1 MiB,
  a ciphertext over the layout limit, or a card reporting NVM full (`6A84`)
  yields `Error::Capacity`.

Capacity errors distinguish the bank-image size cap, the 1 MiB uncompressed
body limit and physical PIV storage exhaustion. The desktop apps report the
required and available size when the error includes those values.

## 3. Manifest (`0x5FC200`, 88 bytes)

The manifest is a **hint**, not a single point of failure. Each bank is
self-describing, so a torn or missing manifest is recovered by scanning (§9.3).
At 88 bytes it fits in one short APDU without command chaining.

| Off | Len | Field |
|---|---|---|
| 0 | 4 | magic `"99PM"` |
| 4 | 1 | `manifest_v` = 1 |
| 5 | 1 | flags: bit0 = single-bank mode; others 0 |
| 6 | 1 | `active_bank`: 0 = A, 1 = B (always 0 in single-bank mode) |
| 7 | 1 | reserved, 0 |
| 8 | 16 | `vault_uuid` (random at creation, same on all clones) |
| 24 | 8 | `revision` (u64) of the active bank |
| 32 | 4 | `image_len` (u32) of the active bank |
| 36 | 1 | `chunk_count` |
| 37 | 3 | reserved, 0 |
| 40 | 32 | `image_digest`, copied from the active bank header |
| 72 | 16 | `check` = SHA-256(`"99p/v1/manifest"` \|\| bytes[0..72])[0..16] |

A manifest is valid iff the length is 88, the magic matches, `manifest_v` is 1
and `check` verifies.

## 4. Bank image

`image = header (216 bytes) || ciphertext (ct_len bytes)`. It is split into
`ceil(image_len / OBJ_MAX)` chunks; chunk *i* is stored verbatim as the value
of object `bank_base + i`. There is no per-chunk header: integrity comes from
`image_digest` and the AEAD tags.

### 4.1 Header

| Off | Len | Field |
|---|---|---|
| 0 | 4 | magic `"99PV"` |
| 4 | 2 | `container_v` = 1 (u16) |
| 6 | 1 | flags: bit0 = single-bank mode |
| 7 | 1 | PIV `slot` of the vault key (0x82) |
| 8 | 16 | `vault_uuid` |
| 24 | 8 | `revision` (u64) |
| 32 | 1 | `kdf_id`: 2 = legacy HKDF-SHA256, 3 = Argon2id (§5.1) |
| 33 | 11 | reserved, 0 (were Argon2 parameters under `kdf_id` 1) |
| 44 | 16 | `salt` |
| 60 | 8 | `card_fpr` = SHA-256(card pubkey, SEC1 uncompressed)[0..8] |
| 68 | 4 | `card_serial` (u32) |
| 72 | 33 | `eph_pub`: ephemeral P-256 public key, SEC1 compressed |
| 105 | 12 | `wrap_nonce` |
| 117 | 12 | `payload_nonce` |
| 129 | 3 | reserved, 0 |
| 132 | 4 | `ct_len` (u32), a multiple of 1024 |
| **136** | 48 | `wrapped_dek` (32-byte DEK + 16-byte tag) |
| **184** | 32 | `image_digest` = SHA-256(header[0..184] \|\| ciphertext) |

- `AAD_wrap = header[0..136]`. `AAD_payload = header[0..184]`, which covers
  `wrapped_dek`. The revision, salt, KDF id and layout flags are
  therefore authenticated, so an older bank relabelled with a higher revision
  does not decrypt.
- A decoder MUST reject: unknown magic, `container_v` > 1 (read-only "newer
  version" error), unknown `kdf_id`,
  `ct_len` = 0, not a multiple of 1024 or larger than the bank allows, and
  non-zero reserved bytes.

## 5. Keys and crypto

### 5.1 Inputs

- `Q_card`: P-256 public key of slot 0x82, generated on-chip, never exportable.
- `pass`: master passphrase as UTF-8. The app NFC-normalises it before it
  crosses the FFI (`precomposedStringWithCanonicalMapping`); the core does not
  normalise.
- The 16-byte salt is random per vault. New provisioning uses `kdf_id = 3`.
  Derive the 32-byte `P` with Argon2id v1.3, 65,536 KiB of memory, three
  passes and four lanes. These parameters are fixed by ID 3. A file or card
  cannot supply its own resource limits. The working memory is wiped on
  return. `P` uses the same page-locking and zeroisation as other secrets.
- Existing `kdf_id = 2` vaults and exports continue to derive
  `P = HKDF-SHA256(salt = salt, ikm = pass, info = "99p/v1/pass")`. Saves,
  clones and exports retain the vault's current KDF ID and salt. Use the
  recovery workflow in §13.1 to migrate a legacy vault or rotate a passphrase.
- `PIN = map(HKDF-SHA256(salt = "99p/v1/pin", ikm = P, info = "")[0..8])`,
  each byte `b` becoming `ALPHABET[b & 63]` with
  `ALPHABET = A–Z a–z 0–9 - _` (48 bits). The card's PIV PIN is 6 to 8
  bytes, so the passphrase itself cannot be the PIN; deriving it lets a
  passphrase of any length work. The PIN is one-way from `P`, so seeing it
  (for example in an APDU trace) does not reveal `P`. It is never shown.

### 5.2 Per save (software only, no touch)

```
DEK          = random(32)                      # rotates every save
e            = random non-zero scalar; E = e·G  # rotates every save
Z            = x-coordinate(e · Q_card)         # 32 bytes, computed in software
KEK          = HKDF-SHA256(salt = "99p/v1/kek",
                           ikm  = Z || P,
                           info = vault_uuid || card_fpr || E(33, compressed) || revision(u64))
wrapped_dek  = ChaCha20-Poly1305(KEK, wrap_nonce, DEK, AAD_wrap)
ciphertext   = ChaCha20-Poly1305(DEK, payload_nonce, plaintext, AAD_payload)
```

Nonces come from the OS CSPRNG. Both keys are fresh every save, so a nonce is
never reused under a key. `e`, `Z` and `KEK` are wiped once the image is
built.

**Saving never needs a touch or the PIN.** It only needs `Q_card` (stored in `known_keys`
and readable from slot metadata), `P` (kept in locked RAM while unlocked) and
the management key (in the vault) for PUT DATA. Only unlock uses the card's
private key.

### 5.3 Unlock (PIN, then hardware ECDH with one touch)

1. Read the active bank (§9.3) without touching the card or using the PIN.
2. `P`, then `PIN` (§5.1).
3. VERIFY `PIN`. A wrong passphrase is refused here, before any touch, and
   costs one of the 1–255 attempts per key (default 255) (`Error::WrongPin { tries_left }`; the app
   shows the count after 10 wrong ones). At 0 the PIN is blocked (`Error::PinBlocked`) for good:
   the PUK is blocked too, so the vault on this card is lost.
4. `Z = GENERAL AUTHENTICATE ECDH(slot 0x82, E)`, right after the VERIFY
   (PIN policy ALWAYS). The card blinks; the user touches.
5. Derive `KEK`, open `wrapped_dek`, then open the ciphertext. Any failure
   gives `Error::Decrypt` (wrong passphrase, wrong card and tampering look the
   same).
6. Keep `DEK`-independent state in locked RAM: `P`, the decoded `Vault`, and
   per-card management keys. Do not keep `Z` or `DEK`.

### 5.4 Locked RAM

Secrets live in `SecretBytes` (mlock'd, `VirtualLock`ed on Windows, zeroized on drop). Model strings are
zeroized on drop. macOS has no `mlockall`, so heap copies made by the system
allocator cannot all be page-locked. The app SHOULD set `RLIMIT_CORE = 0`, and
macOS encrypts swap. The session is wiped on: explicit lock, idle timeout
(`settings.idle_lock_secs`), screen lock or sleep, and **card removal** (PC/SC
watcher, §7.5). On Windows, the same events are suspend, workstation lock and
console or remote disconnect. Locking an unlocked session also sends VERIFY with P1 = `0xFF`
(`00 20 FF 80`, no data) to clear the card's PIN-verified status, best effort.

## 6. Payload and schema

### 6.1 Plaintext (before AEAD), `ct_len − 16` bytes

| Off | Len | Field |
|---|---|---|
| 0 | 2 | `schema_v` = 1 (u16) |
| 2 | 1 | compression: 0 = none, 1 = raw DEFLATE (RFC 1951, `miniz_oxide` level 10) |
| 3 | 1 | reserved, 0 |
| 4 | 4 | `body_len` (u32), stored body length |
| 8 | 4 | `raw_len` (u32), uncompressed length; save, export and load cap it at 1 MiB |
| 12 | body_len | body |
| … | | zero padding to `ct_len − 16` |

`ct_len = 1024 · ceil((12 + body_len + 16) / 1024)`. Padding hides the entry
count and the size of edits to within 1 KiB. The encoder refuses over-limit bodies before compression. Saves and encrypted
exports also decode the framed payload before committing it. A reader with `schema_v` newer
than it supports opens the vault **read-only**.

### 6.2 TLV encoding

`item = tag: u8 || len: LEB128 || value[len]`. Integers are LEB128 varints,
strings are UTF-8, and booleans are one byte (1). Unknown tags at every level
are kept verbatim and re-emitted on save (`extra`). Order of repeated items is
significant.

### 6.3 Body tags (top level)

| Tag | Type | Field |
|---|---|---|
| 0x01 | 32 bytes | `vault_secret`: stable, never rotated, root of derived keys (§10) |
| 0x02 | varint | `created_at` |
| 0x03 | 8 bytes | `head`: random save id, new on every save |
| 0x04 | n × 8 bytes | `ancestors`: previous heads, newest first, at most 32 |
| 0x05 | nested | settings: 0x01 `idle_lock_secs`, 0x02 `clipboard_clear_secs`, 0x03 `single_bank` (bool) |
| 0x10 | nested | entry (repeated, §6.4) |
| 0x20 | nested | known key (repeated, §6.5) |

### 6.4 Entry and field

Entry: 0x01 `id` (varint u64, random), 0x02 `kind` (u8: 1 Login, 2 Card,
3 Note, 4 Custom, 5 Identity), 0x03 `name`, 0x04 `host` (repeated), 0x05 `updated_at`
(varint, Unix seconds), 0x06 field (nested, repeated), 0x07 `deleted` (bool;
a tombstone keeps only id, kind, updated_at, deleted), 0x08 `created_at`.

Field: 0x01 `kind` (u8), 0x02 `label` (custom kinds only), 0x03 `value`
(bytes).

| Kind | Value |
|---|---|
| 0x01 Username, 0x02 Password, 0x07 CardHolder, 0x08 PIN, 0x09 Note, 0x10 CustomText, 0x11 CustomSecret, 0x04 CardNumber, 0x06 CardCVV | UTF-8 |
| 0x20 FirstName, 0x21 LastName, 0x22 Email, 0x23 Phone, 0x24 Street (lines separated by `\n`), 0x25 City, 0x26 Postcode, 0x27 Region, 0x28 Country | UTF-8, not secret (Identity entries, for form autofill) |
| 0x29 WebsiteOrigin | UTF-8 canonical HTTPS origin with an explicit non-default port, for login entries |
| 0x05 CardExpiry | UTF-8 `YYYY-MM` |
| 0x03 TOTP | `flags: u8 \|\| period: u8 \|\| secret` where flags bits 0-1 are the algorithm (0 SHA-1, 1 SHA-256, 2 SHA-512), bits 2-3 are digits − 6 (6, 7 or 8), bits 4-7 are 0; period 0 means 30 s; `secret` is the raw decoded key (not base32, not an `otpauth://` URI) |

`otpauth://totp/...` URIs are parsed on import and generated on export only.
HOTP is out of scope for v1.

### 6.5 Known key (one per provisioned YubiKey)

0x01 `serial` (varint), 0x02 `label`, 0x03 `piv_pubkey` (65 bytes, SEC1
uncompressed), 0x04 `slot`, 0x05 `mgmt_alg` (u8: 0x03 3DES, 0x0A AES-192, 0x0C AES-256; AES-192 only appears as `mgmt_key_prev` when the factory default key of fw 5.7+ is being replaced),
0x06 `mgmt_key`, 0x07 `last_synced_rev` (varint), 0x08 `firmware` (3 bytes),
0x09 `added_at`, 0x0A `mgmt_key_prev` (nested: 0x01 alg, 0x02 key; present only
during a rotation, §8.2).

### 6.6 Hosts

Entries store lowercase ASCII hostnames, with IDNA labels in punycode. Scheme,
port, path, userinfo and any trailing dot are removed when normalising a
saved host. A leading `www.` stays in the saved value.

The generic Rust host search ranks exact and subdomain matches, ignoring a
leading `www.` for that search. For browser fills on HTTPS port 443 the
desktop apps require an exact saved hostname. On other HTTPS ports login
and one-time-code fills require a WebsiteOrigin field with the exact
origin. The Website editor stores an explicit non-default HTTPS port in
that field, separate from the legacy host list. For example,
`https://example.com:8443` authorises just that origin. It does not
authorise port 443, any other port or any other hostname. Older apps ignore
the field and can omit it when saving. Upgrade all writers before using it. See §12.2 for the document and form checks.

## 7. PIV APDU profile

All commands use CLA 00 on the PIV application (AID `A0 00 00 03 08`).
Responses with `61xx` are drained with GET RESPONSE (`00 C0 00 00 xx`). Data
longer than 255 bytes is sent with command chaining (CLA `10` on all but the
last block, 255-byte blocks). Extended APDUs are not used. The
`SmartCard::transmit` trait (`crates/core/src/card.rs`) moves raw APDUs; everything
below is in the core's PIV client, so `MockYubiKey` covers it all.

| Operation | APDU | Data / response |
|---|---|---|
| SELECT | `00 A4 04 00 05 A0 00 00 03 08` | |
| Version | `00 FD 00 00` | 3 bytes major.minor.patch |
| Serial | `00 F8 00 00` | 4 bytes big-endian (fw ≥ 5) |
| Metadata | `00 F7 00 <slot>` | TLV: 01 alg, 02 policy (pin, touch), 03 origin, 04 public key (`86 41 04..`), 05 is-default (slot 9B) (fw ≥ 5.3) |
| GET DATA | `00 CB 3F FF` | `5C 03 <tag>` → `53 <len> <value>`; `6A82` if absent. No PIN for our tags |
| PUT DATA | `00 DB 3F FF` | `5C 03 <tag> 53 <len> <value>`; empty `53 00` deletes. Needs management key auth |
| Mgmt auth step 1 | `00 87 <alg> 9B` | `7C 02 80 00` → `7C .. 80 <n> witness` |
| Mgmt auth step 2 | `00 87 <alg> 9B` | `7C .. 80 <n> dec(witness) 81 <n> challenge` → `7C .. 82 <n> enc(challenge)` (host checks it) |
| Set mgmt key | `00 FF FF FF` | `<alg> 9B <len> <key>`; P2 = FF means no touch for mgmt ops |
| Generate key | `00 47 00 82` | `AC 09 80 01 11 AA 01 03 AB 01 02` (P-256, PIN always, touch always) → `7F 49 .. 86 41 04 X Y` |
| VERIFY PIN | `00 20 00 80` | PIN padded with `FF` to 8 bytes; no data asks for the tries left (`63Cx`, capped at 15) |
| PIN / PUK metadata | `00 F7 00 80` / `81` | 05 is-default, 06 (total, remaining) tries (fw ≥ 5.3) |
| Bio metadata | `00 F7 00 96` | Present on Bio keys, including those with no fingerprints enrolled |
| Change PIN / PUK | `00 24 00 80` / `81` | old (8) \|\| new (8), padded |
| Unblock PIN | `00 2C 00 80` | PUK (8) \|\| new PIN (8), padded |
| Set PIN retries | `00 FA <pin> <puk>` | YubiKey only; needs mgmt auth **and** a verified PIN; resets PIN and PUK to `123456` / `12345678` |
| (Block the PUK) | `00 2C 00 80` | a wrong PUK after SET PIN RETRIES with 1 PUK try → `6983` / `63C0` |
| PIV reset | `00 FB 00 00` | YubiKey only; needs PIN and PUK blocked |
| ECDH | `00 87 11 82` | `7C 45 82 00 85 41 04 X Y` → `7C 22 82 20 Z` |

Lengths are BER-TLV (`81 xx`, `82 xx xx` beyond 127). The block cipher for
management-key auth is single-block ECB (n = 8 for 3DES, 16 for AES), using the
`des` / `aes` crates.

Status words: `9000` ok; `6982` security status not satisfied (no mgmt auth, or
touch timeout on ECDH, which maps to `TOUCH_TIMEOUT` when it follows an ECDH);
`6A80` bad data; `6A82` not found; `6A84` NVM full; `63Cx` wrong PIN/PUK
with x tries left; `6983` PIN/PUK blocked; `6D00` / `6E00` wrong app.

### 7.5 PC/SC transport (macOS and Windows, `crates/pcsc/`)

`PCSC.framework` via `#[link(name = "PCSC", kind = "framework")]` and
hand-declared externs: `SCardEstablishContext`, `SCardListReaders`,
`SCardConnect` (T=1, shared), `SCardBeginTransaction` / `SCardEndTransaction`
around every multi-APDU operation, `SCardTransmit`, `SCardDisconnect`,
`SCardGetStatusChange` (removal watcher on a dedicated thread, reported to the
app through a callback). Note: on macOS `DWORD` is `u32`. Reader filter: name
contains "YubiKey" and the PIV SELECT succeeds.

Windows uses the same code over `winscard.dll` (`#[link(name = "winscard")]`,
the `A` variants of the string functions). There `SCARDCONTEXT` and
`SCARDHANDLE` are pointer-sized and `SCARD_READERSTATEA` is naturally
aligned with a 36-byte ATR. When no reader has ever been plugged in, the Smart
Card service may not run: `SCARD_E_NO_SERVICE` then means "no YubiKey".

API (`p99-pcsc`): `yubikey_readers()`, `PcscCard::open(Option<&str>)`,
`PcscCard::transaction(|card| ...)` (begins the transaction and re-selects PIV,
since another app may have selected a different applet in between),
`PcscCard::watch_removal(callback)` returning a `RemovalWatcher` (dropping it
stops the thread; the callback fires at most once). Every transport failure
after connect, including a reset by another app, maps to `CardRemoved` and the
card stays dead. Disconnect uses `SCARD_RESET_CARD` so the card forgets the
management key authentication.

## 8. Provisioning and management key

### 8.1 New vault on a fresh card

1. SELECT, read version and serial. Read metadata for slot 9B on fw ≥ 5.3.
2. **Management key**: if metadata says default, use the default key
   (`010203040506070801020304050607080102030405060708`; 3DES before 5.7,
   AES-192 on 5.7+). If it is **not** default, ask the user for the current key
   (hex). Never overwrite blindly. On fw < 5.3, try the default, and prompt on
   failure.
3. **Slot 0x82**: if metadata shows a key already there, stop and ask (it might
   be the user's). The UI may offer another retired slot (82..95).
4. **PIN and PUK** must be the factory defaults (metadata `05` on fw ≥ 5.3;
   otherwise the default PIN must verify). If not, stop: the user resets PIV
   (`99p piv-reset <serial>`) or uses another key.
5. Create the salt; derive `P` and `PIN`.
6. Authenticate the management key, VERIFY `123456`, SET PIN RETRIES with the selected PIN retry limit and one PUK try
   (this resets PIN and PUK to the defaults, which is why it comes first),
   send one wrong PUK so the PUK is **blocked**, and change the PIN to `PIN`.
   With no PUK, nothing can reset the PIN: exhausting PIN attempts bricks
   the vault on this card (the PIV application can still be reset, empty).
7. Generate the P-256 key (PIN always, touch always). Store `Q_card`.
8. Create the vault: random `vault_uuid` and `vault_secret`.
9. Management key rotation, §8.2.

A crash after step 6 leaves a card with a non-default PIN and no vault;
setting it up again needs a PIV reset first.

**Resetting PIV.** The desktop apps offer **Reset YubiKey PIV** in Settings,
on the unlock screen, and during setup, including when no vault can be opened.
The user types the serial displayed as plain digits in the confirmation. In one card
transaction, re-read the serial and check for supported YubiKey 5 hardware
before using any PIN or PUK attempts. Reject Bio keys with shared authentication.
Block the PIN and PUK if needed, then send PIV RESET (§7). Close the old session
and re-list the card. When the target has no vault, open its setup screen.
An interruption may leave the credentials blocked before the erase completes.
The same confirmed operation can be retried on that key.

PIV reset erases the on-card vault and other user PIV keys, certificates
and data, and restores the factory PIV credentials and retry counters.
The attestation slot F9 and other YubiKey 5 applications are unaffected.
The CLI command `99p piv-reset <serial>` uses the same reset procedure.

### 8.2 Crash-safe management key rotation

Changing the management key and saving the vault cannot be atomic together.
A crash between them would leave a key that is in neither place, so the PIV
application would need a reset. Order:

1. Generate `M_new`: AES-256 on fw ≥ 5.4.2, otherwise 3DES (24 random bytes).
2. Save the vault with `mgmt_key = M_new`, `mgmt_key_prev = M_old`,
   authenticated with `M_old`.
3. SET MANAGEMENT KEY to `M_new`.
4. Save again without `mgmt_key_prev`, authenticated with `M_new`.

When authenticating, try `mgmt_key`, then `mgmt_key_prev`. Every crash point
leaves one of them valid.

## 9. Save, load, tearing, clones

### 9.1 Is PUT DATA atomic?

**Not documented.** Yubico's PIV docs describe object limits and auth, but
not power-loss behaviour. Chained PUT DATA is presumably committed only after
the final block, but that is not guaranteed either. The design therefore
**assumes a PUT DATA can tear** (leaving the object old, new, missing or
partial) and does not depend on any single write being atomic, the manifest
included. Phase 3 still tests on hardware what really happens (§15).

### 9.2 Save algorithm (A/B mode)

```
0. In the card transaction, load the committed image again. Compare bank,
   revision and digest with the session snapshot. If they differ, stop and
   ask the user to unlock the current vault before retrying.
r_new  = max(committed revision, target header revision, vault max) + 1
target = the bank that is NOT the one in use (single-bank: the only bank)
1. build image (§4, §5.2) with revision r_new, fresh head, ancestors = [old head] + ancestors[..31]
2. authenticate the management key
3. PUT DATA chunks 0..n-1 of target, in order; then delete target objects n..7 if present
4. GET DATA every chunk; SHA-256 must equal image_digest (one retry, else fail)
5. PUT DATA manifest {active_bank = target, revision = r_new, digest, ...}
6. GET DATA manifest; it must match byte for byte
7. only now report "saved" to the UI
```

The bank in use is never touched before step 5, so at any interruption the
card holds a complete old vault, and from step 4 on also a complete new one.

### 9.3 Load algorithm

```
1. read manifest M
2. if M valid: read bank M.active_bank; accept if its header parses,
   uuid == M.uuid, revision == M.revision and SHA-256 check == M.digest == header.digest
3. otherwise (manifest missing, torn, or pointing at a bad bank):
   read both banks; keep those whose header parses and whose digest verifies;
   pick the highest revision (tie: the manifest's bank, else A);
   uuid must match M.uuid when M is valid
4. none valid -> Error::NoValidVault
```

Steps 1 to 3 need no PIN, no touch and no key, so a torn bank never costs the
user a touch. If step 3 fires, the next save rewrites the manifest.

**Tearing outcomes, all covered by MockYubiKey tests:** for every PUT DATA
index *k* in a save, and each tear mode (write not applied, object deleted,
object truncated to a random length, object filled with garbage), unplug,
replug and load. The result MUST be exactly the old or exactly the new vault,
never an error and never a mix. In single-bank mode the test instead asserts
that the failure is detected (`NoValidVault`), not silently mixed.

### 9.4 Clones and backup keys

- Every card has its own non-exportable slot-0x82 key and its own management
  key. All of them are listed in `known_keys`, inside the vault.
- **Clone**: keep the unlocked source YubiKey connected and insert the
  second key. Check that the source is current and the destination has no
  vault before provisioning. Provision B with the source's `P` and derived
  PIN, give B the selected retry limit (the app suggests the source limit when known), and add B to `known_keys`. Save to B
  wrapped to `Q_B`, then update A so it knows about B. The clone shares the
  source `vault_uuid`, KDF ID and salt, so the same passphrase unlocks both.
- **Sync**: check that the cards share the `vault_uuid`, KDF ID and salt.
  Recheck that the unlocked source card still matches its session snapshot.
  Decrypt the other card's loaded image with one touch, then compare heads
  to determine whether a write is needed. Both vaults must be writable:
  - same head: in sync;
  - their head is in our `ancestors`: they are stale, so offer "update backup";
  - our head is in their `ancestors`: we are stale, so adopt theirs;
  - otherwise they have **diverged**: merge.
  Clones use the source's storage mode. A stale key adopts the newer
  vault's settings when synced. A divergent merge uses the mode on the
  key that initiated sync.
- **Merge**: union of entries by `id`. For the same id, the higher `updated_at`
  wins; on a tie, the lexicographically greater TLV encoding wins
  (deterministic). Tombstones take part like entries, so deletions propagate.
  `known_keys` are unioned by serial, keeping the record with the greater
  `added_at`. The new head's `ancestors` start with both old heads. Tombstones
  older than 365 days are pruned on save.
- `last_synced_rev` is interpreted in the active card's revision numbering.
  The app uses it to show when a backup is behind. Independent cards can
  have different bank revisions even when their vault contents are in sync.

## 10. Favicon cache

```
fk      = HKDF-SHA256(salt = "99p/v1/favicons", ikm = vault_secret, info = "")
k_name  = HKDF-Expand(fk, "name", 32);  k_enc = HKDF-Expand(fk, "enc", 32)
file    = ~/Library/Caches/app.99passwords/favicons/hex(HMAC-SHA256(k_name, host))[0..32]
          (Windows: %LOCALAPPDATA%\99Passwords\favicons\…)
content = nonce(12) || ChaCha20-Poly1305(k_enc, nonce, png, AAD = filename)
```

Only 32×32 PNGs (≤ 8 KiB) are accepted. The app checks the PNG signature and
IHDR size before caching. The cache directory is 0700. A locked or foreign
cache reveals no domain names. It does reveal how many sites have icons and
when they were written, which is acceptable.

## 11. FFI (plain C ABI)

- Header: `crates/ffi/include/p99.h` (hand-written, draft). Opaque
  `P99Session*`; every call returns `P99Status`; outputs are `P99Buf`, owned by
  Rust and freed with `p99_buf_free` (which zeroizes).
- Every entry point wraps its body in `catch_unwind` and returns
  `P99_ERR_PANIC` instead of unwinding into Swift. Release builds use
  `panic = "abort"`, so this is defence in depth.
- Structured, non-secret data (entry lists, capacity, card list) is returned as
  JSON written by a ~100-line encoder in the FFI crate (no serde). Secrets are
  only returned one at a time (`p99_reveal_field`, `p99_totp_now`), so the app
  never holds the whole decrypted vault.
- Blocking calls (unlock waits for a touch, saves take about 1 s of APDUs) are
  made by the app on a background queue. A session is not thread-safe; the app
  serialises access.
- Removal events: `p99_set_removal_callback(fn(void *ctx, const char *reader))`
  locks the session before it calls back.
- `p99_set_touch_callback` fires inside `p99_unlock` after the PIN check, right before the ECDH that waits for a touch, so the UI can
  prompt at the right moment. `p99_unlock` returns `P99_ERR_WRONG_PIN` for a
  wrong passphrase and `P99_ERR_PIN_BLOCKED` once tries run out;
  `p99_pin_tries` reads the count without using one. `p99_provision` creates a vault (§8.1) and returns an unlocked
  session. `p99_mock_enable` / `p99_mock_set_present` drive in-memory cards
  for development and UI tests; they never touch real hardware.

The desktop apps use `p99_provision_with_bank_mode` for the chosen layout
at setup and `p99_set_single_bank` for a confirmed change on an unlocked
vault. The original `p99_provision` ABI continues to select A/B mode.

Provision and clone options accept 1–255 PIN attempts. The older C ABI
entry points use 255. Retries belong to each physical YubiKey and a correct
password restores its counter. Settings shows the configured limit on
hardware that can report it. Existing keys retain their limit. To set a
different limit, provision or clone a fresh key.

- `p99_reset_piv` accepts a selected session and a confirmed card serial.
  It does not require unlocking the vault. It clears session secrets and
  uses one exclusive card transaction to reset the confirmed YubiKey 5 (§8.1).
  Close and re-list the card afterwards to discover the fresh PIV state.

### 11.3 Entry JSON (`p99_upsert_entry`)

```
{"id":"123" (optional; absent or null creates a new entry),
 "kind":1, "name":"GitHub", "hosts":["github.com"],
 "fields":[{"kind":1,"value":"octocat"},
           {"kind":2,"value":"secret"},
           {"kind":3,"value":"JBSWY3DPEHPK3PXP"},
           {"kind":16,"label":"Recovery email","value":"a@b.c"}]}
```

`kind` values are §6.4's numbers (decimal in JSON). The id is a decimal
string because it is a full u64. Hosts are lowercased and deduplicated. A
TOTP value is a base32 secret with default parameters (SHA-1, 6 digits,
30 s). The fields array replaces the entry's fields, so the app reveals
the old values before editing. Username, CardHolder, CardExpiry and
CustomText and WebsiteOrigin are not secret and appear in
`p99_list_entries`. Secret values appear only through `p99_reveal_field`.

## 12. Browser bridge

### 12.1 Topology

```
Chrome MV3 extension --native messaging--> 99p-bridge --Unix socket--> menu bar app
   (service worker)      (stdin/stdout)    (.app/Contents/MacOS/)         (owns the session)
```

- Native host name `app.99passwords.bridge`. Manifest at
  `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/app.99passwords.bridge.json`,
  with `path` pointing into the app bundle and `allowed_origins` set to the
  extension id. It contains no secrets, and the app rewrites it at launch if
  the bundle moved.
- Socket: `~/Library/Application Support/99Passwords/bridge.sock`; directory
  0700, socket 0600. The app checks the peer with `LOCAL_PEERCRED` (same uid)
  and `LOCAL_PEERPID` plus `SecCodeCheckValidity` against the bridge's
  designated requirement (same team id). The bridge checks the app the same
  way. (Prototype: both sides check the uid only, with `getpeereid` /
  `LOCAL_PEERCRED`; the code-signature check is added once the app is signed.)
  If the socket is absent, the bridge runs `open -b <bundle id> --args
  --background` and retries for 5 s.
- Windows: the tray app listens on the named pipe
  `\\.\pipe\99passwords-bridge-<user name>` (byte mode, created with
  `FILE_FLAG_FIRST_PIPE_INSTANCE` and an ACL that admits only the current
  user). The app checks that the client process runs as the same user SID
  (`GetNamedPipeClientProcessId`); the bridge opens the pipe with
  `SECURITY_IDENTIFICATION` (the app cannot impersonate it) and checks the
  server's user SID the same way (`GetNamedPipeServerProcessId`), answering
  `app_untrusted` otherwise. The bridge uses overlapped I/O so it can read
  and write at once. Framing is the same as on the socket. The manifest is
  `%LOCALAPPDATA%\99Passwords\app.99passwords.bridge.json`, registered as
  the default value of
  `HKCU\Software\Google\Chrome\NativeMessagingHosts\app.99passwords.bridge`
  (and the same key under `Software\Microsoft\Edge`); its `path` is the
  `99p-bridge.exe` next to the app. If the pipe is absent, the bridge starts
  `99passwords.exe --background` from its own folder (breaking away from
  Chrome's job object when allowed) and retries for 5 s.
- Framing on both legs: u32 length (native-endian for Chrome, little-endian on
  the socket) followed by UTF-8 JSON. Maximum message 64 KiB (Chrome allows
  1 MiB to the host).

### 12.2 Messages (`"v": 1` on every message)

Bridge to app, first message on every connection:
- `{"type":"bridge_hello","bridge_version":"…","caller_origin":"chrome-extension://<id>/"}`.
  The app drops the connection if the id is not one it allows.

Extension to app:
- `{"type":"cancel","req_id":"r1"}` when the extension gives up (3 min timeout).
- `{"type":"hello","ext_version":"1.0.2"}` → `{"type":"hello","app_version":"…","locked":true}`
- `{"type":"open","req_id":"o1"}` opens the desktop panel and replies
  `{"type":"opened","req_id":"o1"}` once it is shown. The extension sends
  this from the explicit **Open 99passwords** menu action in a top-frame
  HTTPS document. It carries no site or credential data.
- `{"type":"fill_request","req_id":"r1","mode":"login"|"username"|"signup"|"totp"|"identity","host":"github.com","origin":"https://github.com","username":"optional","favicon_png":"base64, optional"}`
  - The service worker derives the destination from Chrome's content-script
    sender URL and document ID, or the tab URL for toolbar and shortcut
    requests. The app validates and displays the canonical HTTPS origin
    and matches the saved website as defined in §6.6. Identity fills remain
    limited to the default HTTPS port.
  - `username` fills the first step with only the account name. After the
    page advances, make a separate request for the password.
  - App reply: `{"type":"fill","req_id":"r1","host":"github.com","origin":"https://github.com","username":"…","password":"…","totp":"123456"}`,
    `{"type":"cancel","req_id":"r1"}` or `{"type":"error","req_id":"r1","code":"locked"}`.
  - For `signup`, the app shows Create Login with the generator; "Fill & Save"
    saves to the card **before** replying with `fill`. Regenerating updates the
    same entry id. Until then, each change to Create Login's password
    (regenerated or edited) is sent as
    `{"type":"fill_preview","req_id":"r1","host":"github.com","origin":"https://github.com","password":"…"}`,
    which does not end the request. The extension binds preview and final
    replies to the active request and origin. Closing Create Login
    without saving leaves the last one in the page, unsaved.
  - `identity` is sent for forms with two or more name, email, phone or address
    fields (or a lone email field) and no password or code field, or when the
    user picks an identity (or "Fill identity" when there is none) in an
    identity field's dropdown. Email fields are identity fields everywhere
    except as a login's username. The app lists Identity entries and
    replies `{"type":"fill",…,"identity":{"first_name","last_name","email","phone","street","city","postcode","region","country"}}`
    (present keys only). The page fills empty fields by `autocomplete` token,
    then by name/id/placeholder/label hints.
- `{"type":"has_match","req_id":"m1","host":"github.com","origin":"https://github.com"}` →
  `{"type":"has_match","req_id":"m1","origin":"https://github.com","match":true,"locked":false,"logins":[{"id":"7","name":"GitHub","username":"alice"}],"identities":[{"id":"12","name":"Ada Lovelace"}]}`.
  The app accepts older queries without an origin on port 443. On other
  ports the extension requires the exact origin in match, preview and
  fill replies.
  Drives the red dot on the toolbar icon and the dropdown under a login
  field. `logins` are the host's login entries (same rule as the panel's
  suggestions, at most 20) with name and username only, never a secret.
  `identities` are all Identity entries (at most 20) with id and name (the
  full name) only, listed in an identity field's dropdown. While the vault is
  locked, `match` is false and both lists are empty.
- `fill_request` may carry `"entry_id":"7"`, the login or identity picked in
  that dropdown. If the vault is unlocked and that entry matches the site
  (`login`) or is an identity (`identity`), the app fills it without
  showing the panel; otherwise it shows the panel as usual.
- Clicking the 99passwords icon in a field opens a menu: the site's logins,
  then "Generate a strong password", "Save new login" and "Open 99passwords".
  "Save new login" sends a `signup` request with `"password"` set to what the
  user typed in the page; Create Login then uses it instead of a generated one.
  "Generate a strong password" first asks the app for one
  (`{"type":"generate","req_id":"g1"}` → `{"type":"generate","req_id":"g1","password":"…"}`,
  made with the app's generator settings: length, symbols, random or words;
  answered while locked too, nothing is saved), fills it into the page's
  password fields at once, then sends it the same way, so it is in the page
  even if Create Login is closed without saving. Without an answer the
  extension sends a plain `signup` request and Create Login generates one. These are the only
  cases where the extension sends a password to the app.
- A new login's default name is the site's main domain without the TLD,
  capitalised: `github.com` → "Github", `app.example.co.uk` → "Example".
- Field detection uses Proton Pass's engine (`extension/vendor/`, MPL-2.0,
  a Fathom ruleset with trained models). It types each form as login,
  register, password change, recovery or none, and each field as username,
  email, password, new password, one-time code or identity field; fields
  outside a `<form>` are grouped first. Register forms (or new-password
  fields) send `signup` and fill every password field; login and
  password-change forms send `login` and fill only the current password; a
  code field sends `totp`. A visible password field the engine misses gets a
  `login` fill.
- The bridge answers `{"type":"error","code":"app_unavailable"|"app_untrusted"}`
  (no `req_id`) if it cannot reach or trust the app.
- The extension pins each request to the top-frame Chrome document ID
  and the original form and fields. If the document, URL, fields or submission
  destination change, or the form targets a different origin, the fill
  stops. This applies to password previews too. The extension drops its
  references after each request and never stores credentials.
  The form check covers the declared form action, any submit control's
  `formaction`, the form method, and the original fields' ownership and types.
  The inline menu accepts trusted user events. It passes selection and
  request metadata to the service worker. The service worker handles the
  credential reply and injects it only into the bound document.
- The manifest requests `nativeMessaging`, `activeTab`, `scripting` and
  `favicon`. Icons come from Chrome's local favicon cache. Host access and
  content-script matches are limited to `https://*/*`, while the fill path
  limits identity autofill to standard-port HTTPS. The browser shortcut
  defaults to Cmd+Shift+L or Ctrl+Shift+L on Windows. Cmd+\ also works through
  the content script.

## 13. Export / import

### 13.1 `.99p` (encrypted)

```
"99PX" | container_v u16 = 1 | flags u8 | reserved u8 | vault_uuid[16] | revision u64
| kdf_id u8 (2 = legacy HKDF-SHA256, 3 = Argon2id) | reserved[11] | salt[16]
| recipient_count u8 | recipients[n] | payload_nonce[12] | ct_len u32 | ciphertext
recipient = type u8 (1 YubiKey, 2 recovery key) | id[8] | eph_pub[33] | wrap_nonce[12] | wrapped_dek[48]   (102 bytes)
```

- YubiKey recipient: as §5.2, with `id = card_fpr` and info
  `vault_uuid || id || eph_pub || revision`. Opening it verifies the PIN
  derived from the file's salt first (§5.3).
- Recovery-key recipient: `R = random(20)`, shown once as 8 groups of 4
  Crockford base32 characters plus one group of check characters
  (SHA-256(R)[0..2]); `id = SHA-256("99p/v1/rk-id" || R)[0..8]`; eph_pub is all
  zero; `KEK = HKDF(salt = "99p/v1/recovery", ikm = R || P, info = vault_uuid)`.
  **The recovery key also needs the passphrase** (two factors: paper plus
  memory). Someone holding both the export and its recovery key can test
  passphrase guesses offline. ID 3 charges the Argon2id cost per guess.
  ID 2 has only HKDF. The file recovery key is separate from the card's PUK.
- AAD for each wrap: every byte before `recipients`, plus the recipient's
  first 54 bytes. Payload AAD: every byte before the ciphertext. The plaintext
  format is §6.1, without the 1 KiB padding requirement.
- Import of `.99p`: unlock with a known card (touch) or a recovery key, then
  merge entries (§9.4). The destination keeps its own card identities, PIN,
  UUID and KDF.

To migrate an existing vault to Argon2id or rotate its passphrase:

1. Unlock the existing vault and export a `.99p` file with a recovery key.
   Keep that key separate from the export.
2. Provision a fresh dedicated YubiKey with the patched app and a new
   passphrase. New vaults use ID 3. Leave the original card provisioned
   until you have verified the migration.
3. Open the new vault and restore the export using the old vault's
   passphrase and the file recovery key. The import must fit the new
   vault's configured layout. New vaults use A/B mode, and the desktop apps
   offer no switch to single-bank mode. Match the expected live entry count,
   then lock, unlock and check that the entries open.
4. Create a fresh encrypted backup and rebuild any backup YubiKeys from the
   new vault. Old cards and exports still protect their historical contents
   with their old PIN and KDF. Retire them according to your backup needs.

ID 3 cards and exports require a build supporting ID 3. The app does not
rewrite a live card's PIN during the migration.

### 13.2 Plaintext (behind a typed confirmation and a warning)

- CSV, Chrome-compatible: `name,url,username,password,note`, plus an optional
  `otpauth` column. Import also accepts the 1Password and Bitwarden CSV column
  names.
- CSV export writes every saved Website for each live login. The quoted
  `url` cell separates addresses with line breaks. Standard saved hostnames
  become HTTPS URLs and exact WebsiteOrigin values keep their ports.
  Some third-party importers expect a single URL per cell. The 99passwords
  JSON export retains all entry fields.

- JSON (own schema, `"format":"99p-v1"`), lossless.
  `{"format":"99p-v1","exported_at":n,"entries":[{"id":"<16 hex>","kind":"login|card|note|custom|identity",
  "name","hosts":[],"created_at","updated_at","deleted","fields":[{"kind":"username|password|totp|card_number|
  card_expiry|card_cvv|card_holder|pin|note|custom_text|custom_secret|first_name|last_name|email|phone|street|city|postcode|region|country","label"?,"value"|"value_b64"}],
  "extra":[{"tag","value_b64"}]}]}`. TOTP fields carry the packed bytes (§6.4) in `value_b64` plus an
  informational `otpauth` URI. Known keys and settings are not exported. Import keeps entry ids.
- CSV export covers live logins only (lossy); app links (`androidapp://`) become a `URL` custom field.
- Written by a small encoder in the core (no serde). Files are created 0600,
  and the UI recommends deleting them afterwards.

### 13.3 Bitwarden login JSON (import only)

- The macOS and Windows apps import Bitwarden plain JSON or **Password
  protected** encrypted JSON without network access. An **Account
  restricted** file requires its Bitwarden account or organisation key.
  Re-export that file in one of the supported formats.
- Encrypted exports derive 32 bytes from the export password as exact
  UTF-8. For PBKDF2-HMAC-SHA256 (type 0), the salt is the bytes of its
  string in the file. For Argon2id v1.3 (type 1), the salt is SHA-256 of
  those bytes. Derive the AES-256 and HMAC-SHA256 keys by HKDF-SHA256
  Expand from the 32-byte key with `enc` and `mac` as the respective
  info strings. Both the validation string and export payload use
  `2.<base64 IV>|<base64 ciphertext>|<base64 MAC>`. Verify HMAC over
  IV and ciphertext before decrypting AES-CBC and removing PKCS#7
  padding. Decrypted export bytes stay in memory.
- Limit input to 16 MiB. Before derivation enforce PBKDF2 iteration
  counts from 5,000 to 2,000,000 or Argon2id settings of 2–10 passes,
  16–1,024 MiB and 1–16 lanes.
- Map login names, usernames, passwords, supported TOTP codes, notes
  and text, hidden and boolean fields. Default, base-domain and host URI rules
  can produce multiple Website values per login. Use exact hostnames for
  standard HTTPS and exact WebsiteOrigin values for non-default HTTPS ports.
  Paths, queries and fragments are omitted for these rules. Deduplicate equivalent
  Website values while keeping different hostnames and ports distinct. Preserve
  unsupported OTP strings and URIs with exact URL, prefix, regex or never rules,
  non-web schemes or unrepresentable ports as protected custom fields.
- Skip non-login, trashed, malformed, duplicate-ID and passkey-only
  items. Passkeys, attachments, password history, organisation and
  folder metadata do not transfer. A login with a Bitwarden UUID uses
  the first eight bytes of SHA-256 interpreted as little-endian. Hash
  `"99p/v1/bitwarden/item-id"` followed by the lowercased UUID text.
  An item without an ID gets a random ID. Re-importing UUID-backed
  items updates their matching 99passwords entries.
- Apply the accepted items in one regular vault save after parsing and
  authentication. Existing card capacity and stale-session checks still
  apply. See the [Bitwarden export documentation](https://bitwarden.com/help/encrypted-export/).

## 14. Threat model (summary)

| Attacker | Gets | Does not get |
|---|---|---|
| Steals the Mac, no YubiKey | favicon cache (opaque), prefs | anything in the vault |
| Malware on the Mac, key plugged in, vault locked | **the ciphertext** (PIV data objects are readable without PIN) | `Z`: ECDH needs the PIN and a touch |
| Same, vault unlocked | process memory, so everything (same-user code execution is out of scope); clipboard | |
| Steals the YubiKey | ciphertext, unlimited touches, **up to its configured limit of passphrase guesses** checked by the card, then the vault on it is gone | `Z` for any guess the card refuses, so no offline guessing |
| Extracts the key from the chip (lab attack, firmware bug) | `Z`, then offline guessing at SHA-256 speed | nothing, if the passphrase is weak |
| Network | nothing; the core has no network code | |

1. **The PIN turns passphrase guessing into an online attack.** In earlier
   builds slot 0x82 had PIN policy NEVER, so one touch gave `Z` for the current
   bank and every guess after that ran offline (ECDH is linear, so no public
   tweak to `E` can force one touch per guess). Now the PIN is derived from
   the passphrase and the key has PIN policy ALWAYS, so each guess must be
   checked by the card, which blocks after the configured number of consecutive wrong ones. The touch still
   defends against remote attackers, who can now neither touch nor know the
   PIN.
2. **Blocked PUK and memory-hard derivation.** Provisioning blocks the PUK,
   so exhausting the card's PIN attempts makes that copy unusable. Recover
   from a backup key or an encrypted backup. New vaults use Argon2id to
   raise the cost of an offline guess when the necessary key material is
   available. Legacy vaults still use their original HKDF derivation.
3. `P` stays in the KEK (`HKDF(Z || P)`). Obtaining `Z` alone does not open
   the vault.

4. **Denial of service**: anyone holding the card can exhaust the configured PIN retry limit,
   which blocks the PIN, and reset the PIV application, which destroys the
   vault. Mitigation: synced backup keys and `.99p` exports.
5. Writing objects needs the management key, which only exists inside the
   vault. So without a prior unlock, malware cannot overwrite the vault with
   chosen content. It could delete objects only by resetting PIV (point 4).
6. Malware that watches the PC/SC traffic during an unlock sees the derived
   PIN. That gives it future ECDH (with a touch), but not `P`, since the PIN
   is one-way from `P` and `P` is never sent to the card.
7. Phishing: the host shown in the panel comes from the browser's tab URL
   through the service worker. Autofill is limited to the entry’s explicitly
   saved HTTPS hosts and the original document and form (§12.2).
8. Clipboard: copies are marked `org.nspasteboard.ConcealedType` and
   `TransientType`, and cleared after `clipboard_clear_secs` if `changeCount`
   has not changed.

## 15. To verify on a physical YubiKey (phase 3)

1. Largest value accepted in tag `53` for a custom data object (expected
   3,052; yb reports 3,063).
2. NVM left for the vault given the attestation certificate and the user's
   other certificates. Report free space via a probe write of the largest
   object if needed.
3. Tearing: pull the key during a chained PUT DATA (about 100 trials) and
   record whether the object ends up old, new, missing or partial. The design
   is safe either way; this only checks the assumption.
4. Touch timeout duration and status word for ECDH; whether a touch-cached
   policy is offered on the firmware (we use ALWAYS).
5. Management key default and algorithm on fw 5.7 (AES-192) versus 5.4 to 5.6
   (3DES), and metadata `05` default flag.
6. SET PIN RETRIES with the selected PIN retry limit and one PUK try and blocking the PUK with one wrong try, then
   VERIFY and ECDH with PIN policy ALWAYS (fw 5.7.4).
7. Speed of a full 24 KB save (8 chained PUT DATA plus read-back) and of an
   unlock including the touch.
