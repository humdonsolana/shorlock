use crate::config;
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};
use serde::{Deserialize, Serialize};
use shorlock_interface::{key_hash, Hash, HostSha256, Sha256, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use solana_falcon512::{Falcon512PreparedPubkey, Falcon512Pubkey, Falcon512Signature};
use std::{fs, path::Path};
use zeroize::{Zeroize, Zeroizing};

const SCHEME: &str = "falcon-512";
const SECRET_KEY_LEN: usize = 1281;
const MAX_SIGN_ATTEMPTS: usize = 16;

#[derive(Serialize, Deserialize)]
struct KeyFile {
    version: u8,
    scheme: String,
    public_key: String,
    secret_key: String,
    created_at: u64,
}

/// The vault's Falcon-512 key pair. Only this key can approve withdrawals.
pub struct VaultKey {
    public: [u8; PUBLIC_KEY_LEN],
    secret: falcon512::SecretKey,
}

impl VaultKey {
    /// Generates a key pair and proves the on-chain verifier accepts its signatures.
    pub fn generate() -> Result<Self> {
        let (public, secret) = falcon512::keypair();
        let key = Self {
            public: public
                .as_bytes()
                .try_into()
                .map_err(|_| anyhow!("unexpected Falcon-512 public key length"))?,
            secret,
        };
        key.self_check()?;
        Ok(key)
    }

    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }

    /// `key_hash` of the public key: the vault address commits to it.
    pub fn fingerprint(&self) -> Hash {
        key_hash::<HostSha256>(&self.public)
    }

    /// Signs a withdrawal digest: a compressed Falcon-512 signature zero-padded to 666 bytes,
    /// checked with the same verifier the program runs before it is returned.
    pub fn sign(&self, digest: &Hash) -> Result<[u8; SIGNATURE_LEN]> {
        for _ in 0..MAX_SIGN_ATTEMPTS {
            let signature = falcon512::detached_sign(digest, &self.secret);
            let bytes = signature.as_bytes();
            let mut padded = [0u8; SIGNATURE_LEN];
            // Longer than 666 bytes: sign again with a fresh nonce.
            let Some(prefix) = padded.get_mut(..bytes.len()) else {
                continue;
            };
            prefix.copy_from_slice(bytes);
            if !verify(&self.public, digest, &padded) {
                bail!("a fresh Falcon-512 signature failed verification; the key may be damaged");
            }
            return Ok(padded);
        }
        bail!("no Falcon-512 signature of at most {SIGNATURE_LEN} bytes after {MAX_SIGN_ATTEMPTS} attempts")
    }

    /// Signs and verifies a throwaway digest, proving the halves belong together.
    pub fn self_check(&self) -> Result<()> {
        let digest = HostSha256::hashv(&[b"shorlock key self-check", &self.public]);
        self.sign(&digest)
            .map(|_| ())
            .context("this key pair does not produce signatures the on-chain verifier accepts")
    }

    /// Writes the key to `path` with mode 0600; never overwrites an existing file.
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut file = KeyFile {
            version: 1,
            scheme: SCHEME.to_owned(),
            public_key: STANDARD.encode(self.public),
            secret_key: STANDARD.encode(self.secret.as_bytes()),
            created_at: config::now(),
        };
        let mut bytes = Zeroizing::new(serde_json::to_vec_pretty(&file)?);
        file.secret_key.zeroize();
        bytes.push(b'\n');
        config::write_new(path, &bytes, 0o600)
    }

    /// Reads the key at `path` and checks that its two halves match.
    pub fn load(path: &Path) -> Result<Self> {
        let text = Zeroizing::new(fs::read_to_string(path).with_context(|| {
            format!(
                "no vault key at {}; run `shorlock keygen` or restore your backup there",
                path.display()
            )
        })?);
        let mut file: KeyFile = serde_json::from_str(&text)
            .with_context(|| format!("{} is not a Shorlock key file", path.display()))?;
        if file.version != 1 || file.scheme != SCHEME {
            bail!(
                "{} holds a {} key, version {}; this client reads {SCHEME} version 1",
                path.display(),
                file.scheme,
                file.version
            );
        }
        let secret_bytes = Zeroizing::new(
            STANDARD
                .decode(&file.secret_key)
                .context("secret key is not base64")?,
        );
        file.secret_key.zeroize();
        if secret_bytes.len() != SECRET_KEY_LEN {
            bail!(
                "secret key is {} bytes, expected {SECRET_KEY_LEN}",
                secret_bytes.len()
            );
        }
        let public: [u8; PUBLIC_KEY_LEN] = STANDARD
            .decode(&file.public_key)
            .context("public key is not base64")?
            .try_into()
            .map_err(|_| anyhow!("public key is not {PUBLIC_KEY_LEN} bytes"))?;
        let secret = falcon512::SecretKey::from_bytes(&secret_bytes)
            .map_err(|error| anyhow!("unreadable secret key: {error:?}"))?;
        let key = Self { public, secret };
        key.self_check().with_context(|| {
            format!(
                "the public and secret keys in {} do not match",
                path.display()
            )
        })?;
        Ok(key)
    }
}

/// Verifies `signature` over `message` with the code the program runs on-chain.
pub fn verify(
    public: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    Falcon512Pubkey::<false>::try_from(&public[..])
        .is_ok_and(|public| Falcon512Signature::from_ref(signature).verify(message, &public))
}

/// Verifies `signature` against a vault's stored key (prepared NTT form), as the program does.
pub fn verify_prepared(prepared: &[u8], message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool {
    Falcon512PreparedPubkey::<false>::try_from(prepared).is_ok_and(|prepared| {
        prepared.validate()
            && Falcon512Signature::from_ref(signature).verify_with_prepared(message, &prepared)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("shorlock-key-{tag}-{}", std::process::id()))
    }

    #[test]
    fn signatures_verify_and_bind_the_digest() {
        let key = VaultKey::generate().unwrap();
        let digest = [42u8; 32];
        let signature = key.sign(&digest).unwrap();
        assert_eq!(signature[0], 0x39);
        assert!(verify(key.public_key(), &digest, &signature));
        assert!(!verify(key.public_key(), &[43u8; 32], &signature));
        let mut tampered = signature;
        tampered[100] ^= 1;
        assert!(!verify(key.public_key(), &digest, &tampered));
        let other = VaultKey::generate().unwrap();
        assert!(!verify(other.public_key(), &digest, &signature));
        let prepared = Falcon512Pubkey::<false>::from_bytes(*key.public_key())
            .try_prepare_pubkey()
            .unwrap();
        assert!(verify_prepared(prepared.as_bytes(), &digest, &signature));
        assert!(!verify_prepared(
            prepared.as_bytes(),
            &[43u8; 32],
            &signature
        ));
        assert!(!verify_prepared(&[0u8; 10], &digest, &signature));
    }

    #[test]
    fn key_file_round_trips_and_refuses_overwrite() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("vault-key.json");
        let key = VaultKey::generate().unwrap();
        key.save(&path).unwrap();
        let other = VaultKey::generate().unwrap();
        assert!(other.save(&path).is_err());
        let loaded = VaultKey::load(&path).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        assert_eq!(loaded.fingerprint(), key.fingerprint());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn load_rejects_mismatched_halves() {
        let dir = temp_dir("mismatch");
        let path = dir.join("vault-key.json");
        VaultKey::generate().unwrap().save(&path).unwrap();
        let other = VaultKey::generate().unwrap();
        let mut json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        json["public_key"] = serde_json::Value::String(STANDARD.encode(other.public_key()));
        let swapped = dir.join("swapped.json");
        fs::write(&swapped, serde_json::to_vec(&json).unwrap()).unwrap();
        let error = VaultKey::load(&swapped).err().unwrap();
        assert!(format!("{error:#}").contains("do not match"), "{error:#}");
        fs::remove_dir_all(dir).unwrap();
    }
}
