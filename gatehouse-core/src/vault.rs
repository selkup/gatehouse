//! Encrypted vault file format (versions 1 and 2).
//!
//! ```text
//! offset size  field
//!  0      7    magic "GATEHSE"
//!  7      1    format version: 1 = password only, 2 = password + key file
//!  8     16    Argon2id salt
//! 24     4    Argon2id memory cost, KiB (LE)
//! 28     4    Argon2id iterations (LE)
//! 32     4    Argon2id parallelism (LE)
//! 36    24    XChaCha20-Poly1305 nonce
//! 60     …    ciphertext + 16-byte tag (JSON payload)
//! ```
//! Both versions share this layout. In version 2 the key file's bytes are
//! mixed into the key as the Argon2 secret, so the password alone is not
//! enough. The whole 60-byte header is authenticated as AAD.

use crate::model::Database;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use std::{fs, io::Write, path::Path};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 7] = b"GATEHSE";
const VERSION: u8 = 1;
/// Same layout as version 1, but the key also depends on a key file.
const VERSION_KEYFILE: u8 = 2;
const HEADER_LEN: usize = 60;
const TAG_LEN: usize = 16;

// Upper bounds protect against a malicious file demanding absurd resources.
const MAX_M_KIB: u32 = 1024 * 1024;
const MAX_T: u32 = 100;
const MAX_P: u32 = 64;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("not a Gatehouse vault file")]
    BadMagic,
    #[error("unsupported vault version {0}")]
    UnsupportedVersion(u8),
    #[error("this vault needs a key file")]
    KeyFileRequired,
    #[error("key file is empty or unreadable")]
    BadKeyFile,
    #[error("file is truncated or corrupted")]
    Truncated,
    #[error("invalid key derivation parameters")]
    BadParams,
    #[error("wrong password or the file has been tampered with")]
    Decrypt,
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    /// 256 MiB, 3 passes, 4 lanes: roughly a second on a modern desktop.
    fn default() -> Self {
        Self { m_kib: 256 * 1024, t: 3, p: 4 }
    }
}

impl KdfParams {
    fn validate(&self) -> Result<(), VaultError> {
        if self.m_kib > MAX_M_KIB || self.t == 0 || self.t > MAX_T || self.p == 0 || self.p > MAX_P {
            return Err(VaultError::BadParams);
        }
        Params::new(self.m_kib, self.t, self.p, Some(32)).map_err(|_| VaultError::BadParams)?;
        Ok(())
    }
}

pub struct Vault {
    pub db: Database,
    key: Zeroizing<[u8; 32]>,
    salt: [u8; 16],
    params: KdfParams,
    keyfile: Option<Zeroizing<Vec<u8>>>,
}

fn derive_key(
    password: &[u8],
    keyfile: Option<&[u8]>,
    salt: &[u8; 16],
    p: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    p.validate()?;
    let params = Params::new(p.m_kib, p.t, p.p, Some(32)).map_err(|_| VaultError::BadParams)?;
    let mut key = Zeroizing::new([0u8; 32]);
    let argon = match keyfile {
        Some(k) => Argon2::new_with_secret(k, Algorithm::Argon2id, Version::V0x13, params)
            .map_err(|e| VaultError::Kdf(e.to_string()))?,
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
    };
    argon
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    Ok(key)
}

impl Vault {
    /// Creates a new empty vault protected by `password` only.
    pub fn create(password: &str, params: KdfParams) -> Result<Self, VaultError> {
        Self::create_with(password, None, params)
    }

    /// Creates a new empty vault protected by `password` and, optionally, a
    /// key file whose bytes are mixed into the key (as the Argon2 secret).
    pub fn create_with(password: &str, keyfile: Option<&[u8]>, params: KdfParams) -> Result<Self, VaultError> {
        if keyfile.is_some_and(|k| k.is_empty()) {
            return Err(VaultError::BadKeyFile);
        }
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let key = derive_key(password.as_bytes(), keyfile, &salt, &params)?;
        Ok(Vault {
            db: Database::default(),
            key,
            salt,
            params,
            keyfile: keyfile.map(|k| Zeroizing::new(k.to_vec())),
        })
    }

    /// True if this vault needs a key file in addition to the password.
    pub fn uses_keyfile(&self) -> bool {
        self.keyfile.is_some()
    }

    /// Checks `password` against the vault's current key (same salt, params
    /// and key file) without touching the file.
    pub fn verify_password(&self, password: &str) -> bool {
        match derive_key(password.as_bytes(), self.keyfile.as_deref().map(|k| k.as_slice()), &self.salt, &self.params) {
            Ok(k) => k.iter().zip(self.key.iter()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0,
            Err(_) => false,
        }
    }

    /// Re-keys the vault with a new password (fresh salt). The key file, if
    /// any, stays the same.
    pub fn change_password(&mut self, new_password: &str, params: KdfParams) -> Result<(), VaultError> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        self.key = derive_key(
            new_password.as_bytes(),
            self.keyfile.as_deref().map(|k| k.as_slice()),
            &salt,
            &params,
        )?;
        self.salt = salt;
        self.params = params;
        Ok(())
    }

    /// Serializes and encrypts the vault. A fresh nonce is used every call.
    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);

        let mut out = Vec::with_capacity(HEADER_LEN + 256);
        out.extend_from_slice(MAGIC);
        out.push(if self.keyfile.is_some() { VERSION_KEYFILE } else { VERSION });
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.params.m_kib.to_le_bytes());
        out.extend_from_slice(&self.params.t.to_le_bytes());
        out.extend_from_slice(&self.params.p.to_le_bytes());
        out.extend_from_slice(&nonce);
        debug_assert_eq!(out.len(), HEADER_LEN);

        let mut plain = serde_json::to_vec(&self.db)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(self.key.as_ref()));
        let ct = cipher.encrypt(XNonce::from_slice(&nonce), Payload { msg: &plain, aad: &out });
        plain.zeroize();
        out.extend_from_slice(&ct.map_err(|_| VaultError::Decrypt)?);
        Ok(out)
    }

    /// Parses and decrypts a vault file.
    pub fn from_bytes(data: &[u8], password: &str) -> Result<Self, VaultError> {
        Self::from_bytes_with(data, password, None)
    }

    /// Like [`Vault::from_bytes`], with an optional key file. Files of
    /// version 2 require it; for version 1 files it is ignored.
    pub fn from_bytes_with(data: &[u8], password: &str, keyfile: Option<&[u8]>) -> Result<Self, VaultError> {
        if data.len() < 7 || &data[..7] != MAGIC {
            return Err(VaultError::BadMagic);
        }
        if data.len() < HEADER_LEN + TAG_LEN {
            return Err(VaultError::Truncated);
        }
        let keyfile = match data[7] {
            VERSION => None,
            VERSION_KEYFILE => match keyfile {
                Some(k) if !k.is_empty() => Some(k),
                _ => return Err(VaultError::KeyFileRequired),
            },
            v => return Err(VaultError::UnsupportedVersion(v)),
        };
        let u32_at = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&data[8..24]);
        let params = KdfParams { m_kib: u32_at(24), t: u32_at(28), p: u32_at(32) };

        let key = derive_key(password.as_bytes(), keyfile, &salt, &params)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
        let mut plain = cipher
            .decrypt(
                XNonce::from_slice(&data[36..60]),
                Payload { msg: &data[HEADER_LEN..], aad: &data[..HEADER_LEN] },
            )
            .map_err(|_| VaultError::Decrypt)?;
        let db = serde_json::from_slice(&plain);
        plain.zeroize();
        Ok(Vault {
            db: db?,
            key,
            salt,
            params,
            keyfile: keyfile.map(|k| Zeroizing::new(k.to_vec())),
        })
    }

    pub fn load(path: &Path, password: &str) -> Result<Self, VaultError> {
        Self::from_bytes(&fs::read(path)?, password)
    }

    pub fn load_with(path: &Path, password: &str, keyfile: Option<&[u8]>) -> Result<Self, VaultError> {
        Self::from_bytes_with(&fs::read(path)?, password, keyfile)
    }

    /// Atomic save: write temp file, fsync, keep `.bak` of the old file, rename.
    pub fn save(&self, path: &Path) -> Result<(), VaultError> {
        let bytes = self.to_bytes()?;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        if path.exists() {
            let mut bak = path.as_os_str().to_owned();
            bak.push(".bak");
            fs::copy(path, std::path::PathBuf::from(bak))?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// Writes 64 random bytes to a new key file. Refuses to overwrite an existing
/// file; on Unix the file is created readable by the owner only.
pub fn generate_key_file(path: &Path) -> Result<(), VaultError> {
    let mut bytes = Zeroizing::new([0u8; 64]);
    OsRng.fill_bytes(bytes.as_mut());
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes.as_ref())?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Entry;

    #[test]
    fn keyfile_round_trip_and_requirements() {
        let kf = b"some key file bytes";
        let mut v = Vault::create_with("pw", Some(kf), FAST).unwrap();
        v.db.entries.push(Entry::new("x"));
        assert!(v.uses_keyfile());
        let bytes = v.to_bytes().unwrap();
        assert_eq!(bytes[7], 2);
        assert!(matches!(Vault::from_bytes(&bytes, "pw"), Err(VaultError::KeyFileRequired)));
        assert!(matches!(
            Vault::from_bytes_with(&bytes, "pw", Some(b"other")),
            Err(VaultError::Decrypt)
        ));
        assert!(matches!(
            Vault::from_bytes_with(&bytes, "bad", Some(kf)),
            Err(VaultError::Decrypt)
        ));
        let v2 = Vault::from_bytes_with(&bytes, "pw", Some(kf)).unwrap();
        assert_eq!(v2.db, v.db);
        assert!(v2.verify_password("pw") && !v2.verify_password("no"));
    }

    #[test]
    fn keyfile_survives_password_change() {
        let kf = b"kf";
        let mut v = Vault::create_with("pw", Some(kf), FAST).unwrap();
        v.change_password("pw2", FAST).unwrap();
        let bytes = v.to_bytes().unwrap();
        assert!(Vault::from_bytes_with(&bytes, "pw2", Some(kf)).is_ok());
    }

    #[test]
    fn empty_keyfile_rejected_and_generated_file_not_overwritten() {
        assert!(matches!(Vault::create_with("pw", Some(b""), FAST), Err(VaultError::BadKeyFile)));
        let p = std::env::temp_dir().join(format!("gatehouse-kf-{}", std::process::id()));
        generate_key_file(&p).unwrap();
        assert_eq!(fs::read(&p).unwrap().len(), 64);
        assert!(generate_key_file(&p).is_err());
        fs::remove_file(&p).unwrap();
    }

    const FAST: KdfParams = KdfParams { m_kib: 64, t: 1, p: 1 };

    fn sample() -> Vault {
        let mut v = Vault::create("correct horse", FAST).unwrap();
        let mut e = Entry::new("Example");
        e.username = "me".into();
        e.password = "s3cret".into();
        v.db.entries.push(e);
        v
    }

    #[test]
    fn round_trip() {
        let v = sample();
        let bytes = v.to_bytes().unwrap();
        let v2 = Vault::from_bytes(&bytes, "correct horse").unwrap();
        assert_eq!(v.db, v2.db);
    }

    #[test]
    fn wrong_password() {
        let bytes = sample().to_bytes().unwrap();
        assert!(matches!(Vault::from_bytes(&bytes, "nope"), Err(VaultError::Decrypt)));
    }

    #[test]
    fn tamper_detected_everywhere() {
        let bytes = sample().to_bytes().unwrap();
        // Flip one bit in each byte past magic+version (salt, params, nonce, ciphertext).
        for i in 8..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 1;
            assert!(Vault::from_bytes(&b, "correct horse").is_err(), "byte {i} not protected");
        }
    }

    #[test]
    fn nonce_changes_between_saves() {
        let v = sample();
        let a = v.to_bytes().unwrap();
        let b = v.to_bytes().unwrap();
        assert_ne!(a[36..60], b[36..60]);
    }

    #[test]
    fn bad_headers() {
        assert!(matches!(Vault::from_bytes(b"hello", "x"), Err(VaultError::BadMagic)));
        let mut b = sample().to_bytes().unwrap();
        assert!(matches!(Vault::from_bytes(&b[..30], "correct horse"), Err(VaultError::Truncated)));
        b[7] = 9;
        assert!(matches!(Vault::from_bytes(&b, "correct horse"), Err(VaultError::UnsupportedVersion(9))));
    }

    #[test]
    fn absurd_params_rejected() {
        let mut b = sample().to_bytes().unwrap();
        b[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(Vault::from_bytes(&b, "correct horse"), Err(VaultError::BadParams)));
    }

    #[test]
    fn change_password() {
        let mut v = sample();
        v.change_password("new pass", FAST).unwrap();
        let bytes = v.to_bytes().unwrap();
        assert!(Vault::from_bytes(&bytes, "correct horse").is_err());
        assert_eq!(Vault::from_bytes(&bytes, "new pass").unwrap().db, v.db);
    }

    #[test]
    fn save_and_load_with_backup() {
        let dir = std::env::temp_dir().join(format!("gatehouse-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.gate");
        let v = sample();
        v.save(&path).unwrap();
        v.save(&path).unwrap();
        assert!(dir.join("v.gate.bak").exists());
        assert_eq!(Vault::load(&path, "correct horse").unwrap().db, v.db);
        fs::remove_dir_all(&dir).unwrap();
    }
}
