use core::fmt;

/// Every fallible core operation returns this error. Messages never contain
/// secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The card was removed or the transport failed mid-command.
    CardRemoved,
    /// The card answered with an unexpected status word.
    Card { sw: u16, context: &'static str },
    /// A PIV object or slot was not found (SW 6A82).
    NotFound,
    /// The vault exceeds a software limit, or the card reports insufficient
    /// PIV storage (SW 6A84, with an unknown available byte count encoded as 0).
    Capacity { needed: usize, available: usize },
    /// Management key authentication failed.
    ManagementKey,
    /// Wrong passphrase, wrong card, or tampered ciphertext. Deliberately
    /// indistinguishable.
    Decrypt,
    /// Neither bank holds a complete, verifiable vault.
    NoValidVault,
    /// Malformed binary data.
    Format(&'static str),
    /// The vault was written by a newer, incompatible schema/container.
    Unsupported(&'static str),
    /// Invalid argument from the caller.
    Invalid(&'static str),
    /// OS randomness failure.
    Rng,
    /// The session is locked.
    Locked,
    /// The passphrase-derived PIN was refused; `tries_left` before the PIN blocks.
    WrongPin { tries_left: u8 },
    /// Too many wrong passphrases: the PIN is blocked until the PUK unblocks it.
    PinBlocked,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::CardRemoved => write!(f, "YubiKey removed or not responding"),
            Error::Card { sw, context } => write!(f, "card error {sw:04X} during {context}"),
            Error::NotFound => write!(f, "object not found on card"),
            Error::Capacity { available: 0, .. } => f.write_str(
                "The YubiKey reported insufficient PIV storage while saving the vault."
            ),
            Error::Capacity { needed, available } if *available == crate::container::max_ct_len(false) => {
                write!(f, "The encrypted vault needs {} KiB. A/B mode allows {} KiB.", needed / 1024, available / 1024)?;
                if *needed <= crate::container::max_ct_len(true) {
                    f.write_str(" Single bank may fit. Open Settings → Vault storage.")?;
                }
                Ok(())
            }
            Error::Capacity { needed, available } if *available == crate::container::max_ct_len(true) => {
                write!(f, "The encrypted vault needs {} KiB. Single bank allows {} KiB.", needed / 1024, available / 1024)
            }
            Error::Capacity { needed, available } => {
                write!(f, "The uncompressed vault needs {needed} bytes. The limit is {available} bytes.")
            }
            Error::ManagementKey => write!(f, "PIV management key authentication failed"),
            Error::Decrypt => write!(f, "wrong passphrase, wrong YubiKey, or corrupted vault"),
            Error::NoValidVault => write!(f, "no valid vault found on this YubiKey"),
            Error::Format(m) => write!(f, "malformed data: {m}"),
            Error::Unsupported(m) => write!(f, "unsupported format: {m}"),
            Error::Invalid(m) => write!(f, "invalid argument: {m}"),
            Error::Rng => write!(f, "system random number generator failed"),
            Error::Locked => write!(f, "vault is locked"),
            Error::WrongPin { tries_left } => {
                write!(f, "wrong passphrase, {tries_left} tries left on this YubiKey")
            }
            Error::PinBlocked => write!(f, "too many wrong passphrases: the YubiKey PIN is blocked"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::max_ct_len;

    #[test]
    fn capacity_errors_identify_the_limit() {
        let ab = Error::Capacity { needed: 32 * 1024, available: max_ct_len(false) };
        assert!(ab.to_string().contains("A/B mode allows 23 KiB. Single bank may fit."));
        let single = Error::Capacity { needed: 51 * 1024, available: max_ct_len(true) };
        assert_eq!(single.to_string(), "The encrypted vault needs 51 KiB. Single bank allows 47 KiB.");
        let oversized = Error::Capacity { needed: 51 * 1024, available: max_ct_len(false) };
        assert!(!oversized.to_string().contains("may fit"));
        let physical = Error::Capacity { needed: 3052, available: 0 };
        assert_eq!(physical.to_string(), "The YubiKey reported insufficient PIV storage while saving the vault.");
        let raw = Error::Capacity { needed: 1_050_000, available: 1_048_576 };
        assert_eq!(raw.to_string(), "The uncompressed vault needs 1050000 bytes. The limit is 1048576 bytes.");
    }
}
