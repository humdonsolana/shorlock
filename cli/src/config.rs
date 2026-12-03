use anyhow::{bail, Context, Result};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const MAINNET_URL: &str = "https://api.mainnet-beta.solana.com";
pub const DEVNET_URL: &str = "https://api.devnet.solana.com";
pub const LOCALNET_URL: &str = "http://127.0.0.1:8899";

pub struct Paths {
    pub dir: PathBuf,
}

impl Paths {
    pub fn new(dir: Option<PathBuf>) -> Result<Self> {
        let dir = match dir {
            Some(dir) => dir,
            None => home()?.join(".config").join("shorlock"),
        };
        Ok(Self { dir })
    }

    pub fn key(&self) -> PathBuf {
        self.dir.join("vault-key.json")
    }
}

pub fn home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")
}

pub fn default_keypair() -> Result<PathBuf> {
    Ok(home()?.join(".config").join("solana").join("id.json"))
}

pub fn resolve_url(name: &str) -> Result<String> {
    Ok(match name {
        "mainnet" | "mainnet-beta" => MAINNET_URL.to_owned(),
        "devnet" => DEVNET_URL.to_owned(),
        "localnet" | "localhost" => LOCALNET_URL.to_owned(),
        url if url.starts_with("http://") || url.starts_with("https://") => url.to_owned(),
        other => bail!("unknown cluster or URL: {other}"),
    })
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Creates `path` with `bytes` durably and with `mode` on Unix; fails if it already exists.
pub fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}; it may already exist", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    // Make the new directory entry durable too; Windows cannot open a directory this way.
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_cluster_names_and_urls() {
        assert_eq!(resolve_url("mainnet").unwrap(), MAINNET_URL);
        assert_eq!(resolve_url("devnet").unwrap(), DEVNET_URL);
        assert_eq!(resolve_url("localnet").unwrap(), LOCALNET_URL);
        assert_eq!(
            resolve_url("http://127.0.0.1:9000").unwrap(),
            "http://127.0.0.1:9000"
        );
        assert!(resolve_url("testnet-ish").is_err());
    }

    #[test]
    fn write_new_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("shorlock-config-{}", std::process::id()));
        let path = dir.join("file.json");
        write_new(&path, b"one", 0o600).unwrap();
        assert!(write_new(&path, b"two", 0o600).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"one");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
