//! `clarypt offline-key`: make and read the Ed25519 keys that sign offline
//! bundles.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clarypt_core::offline::{OfflineBundle, OfflineSigningKey};

use crate::args::{OfflineKeyArgs, OfflineKeyCommand};

pub(crate) fn run(args: &OfflineKeyArgs) -> ExitCode {
    match &args.command {
        OfflineKeyCommand::New { out } => new_key(out),
        OfflineKeyCommand::Show { key } => match load(key) {
            Ok(k) => {
                print_public(&k);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(2)
            }
        },
    }
}

fn public_path(out: &Path) -> PathBuf {
    let mut p = out.as_os_str().to_owned();
    p.push(".pub");
    PathBuf::from(p)
}

fn new_key(out: &Path) -> ExitCode {
    let mut seed = [0u8; 32];
    if getrandom::fill(&mut seed).is_err() {
        eprintln!("Could not get random bytes from the operating system.");
        return ExitCode::from(2);
    }
    let key = OfflineSigningKey::from_seed(&seed);
    seed.fill(0);
    if let Err(e) = write_private(out, &key) {
        eprintln!("Could not write the private key to {}: {e}", out.display());
        return ExitCode::from(2);
    }
    let pub_path = public_path(out);
    if let Err(e) = std::fs::write(&pub_path, key.public_key().to_text() + "\n") {
        eprintln!("Could not write the public key to {}: {e}", pub_path.display());
        return ExitCode::from(2);
    }
    println!(
        "Private key written to {}. Keep it on this machine.",
        out.display()
    );
    println!("Public key written to {}.", pub_path.display());
    print_public(&key);
    ExitCode::SUCCESS
}

fn print_public(key: &OfflineSigningKey) {
    let public = key.public_key();
    println!();
    println!("Add this public key in Clarypt under Offline imports, Signing keys:");
    println!("{}", public.to_text());
    println!("Key id: {}", public.key_id());
}

/// Create the file only if it does not exist, readable by the owner only.
fn write_private(out: &Path, key: &OfflineSigningKey) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts.open(out)?;
    f.write_all((key.to_text() + "\n").as_bytes())?;
    f.sync_all()
}

/// Read a private key file made by `clarypt offline-key new`.
pub(crate) fn load(path: &Path) -> Result<OfflineSigningKey, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("Could not read the offline key {}: {e}", path.display()))?;
    OfflineSigningKey::parse(&text).map_err(|e| {
        format!(
            "Could not use the offline key {}: {e}. Make one with `clarypt offline-key new --out <file>`.",
            path.display()
        )
    })
}

/// Load the key named by `--offline-key` before any work starts, so a bad
/// key path fails fast. Clap makes `--offline-bundle` require it.
pub(crate) fn load_for_bundle(path: Option<&Path>) -> Result<Option<OfflineSigningKey>, ExitCode> {
    let Some(path) = path else {
        return Ok(None);
    };
    load(path).map(Some).map_err(|e| {
        eprintln!("{e}");
        ExitCode::from(2)
    })
}

/// Sign `bundle` and write it to `path` (or standard output for `-`).
pub(crate) fn write_signed(
    path: &Path,
    key: Option<&OfflineSigningKey>,
    bundle: Result<OfflineBundle, serde_json::Error>,
) -> Result<(), ExitCode> {
    let Some(key) = key else {
        eprintln!("No offline bundle written: --offline-bundle needs --offline-key.");
        return Err(ExitCode::from(2));
    };
    let doc = bundle
        .and_then(|mut b| {
            b.sign(key)?;
            serde_json::to_value(b)
        })
        .map_err(|e| {
            eprintln!("Could not build offline bundle: {e}");
            ExitCode::from(2)
        })?;
    crate::commands::write_plain_json(path, &doc).map_err(|e| {
        eprintln!("Could not write offline bundle to {}: {e}", path.display());
        ExitCode::from(2)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_key_is_private_and_loads() -> Result<(), Box<dyn std::error::Error>> {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir -- test scratch folder with a random v4 name; nothing secret outside the test is written
        let dir = std::env::temp_dir().join(format!("clarypt-key-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir)?;
        let out = dir.join("offline.key");
        assert_eq!(new_key(&out), ExitCode::SUCCESS);
        let key = load(&out)?;
        let public = std::fs::read_to_string(public_path(&out))?;
        assert_eq!(public.trim(), key.public_key().to_text());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&out)?.permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // A second run never overwrites the key.
        assert_ne!(new_key(&out), ExitCode::SUCCESS);
        assert_eq!(load(&out)?.public_key(), key.public_key());
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn written_bundle_is_signed() -> Result<(), Box<dyn std::error::Error>> {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir -- test scratch folder with a random v4 name; nothing secret outside the test is written
        let dir = std::env::temp_dir().join(format!("clarypt-bundle-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir)?;
        let key = OfflineSigningKey::from_seed(&[5; 32]);
        let path = dir.join("bundle.json");
        let bundle = OfflineBundle::build("2026-12-11T00:00:00Z", "scan", "edge", vec![], vec![]);
        assert!(write_signed(&path, Some(&key), bundle).is_ok());
        let parsed: OfflineBundle = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
        assert!(parsed.verify_signature(&key.public_key()));

        let unsigned = OfflineBundle::build("2026-12-11T00:00:00Z", "scan", "edge", vec![], vec![]);
        assert!(write_signed(&dir.join("none.json"), None, unsigned).is_err());
        assert!(!dir.join("none.json").exists());
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
