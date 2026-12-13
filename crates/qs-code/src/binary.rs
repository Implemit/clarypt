//! Binary and container image cryptographic library scanner.
//!
//! Reads ELF, PE, Mach-O binaries and uncompressed OCI/Docker `.tar` archives
//! up to bounded limits, never executes target binaries, and detects bundled
//! cryptographic libraries (OpenSSL, BoringSSL, LibreSSL, mbedTLS, wolfSSL,
//! Go crypto, rustls/aws-lc) as well as embedded PEM private keys.
//!
//! Compressed archives (gzip image layers) are not read. Every file that was
//! not read, or read only in part, is listed in the result, so a scan that
//! missed something never reads as "nothing found".

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use clarypt_core::{FindingClass, Severity};
use clarypt_net::findings::Finding;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_FILES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    Elf,
    Pe,
    MachO,
    OciTar,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedCryptoLib {
    pub name: String,
    pub version: Option<String>,
    pub post_quantum_ready: bool,
    pub outdated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryArtifact {
    pub path: String,
    pub format: BinaryFormat,
    pub size_bytes: usize,
    pub libraries: Vec<DetectedCryptoLib>,
    pub embedded_keys: Vec<String>,
    /// Entries inside this archive that were not read (`entry (reason)`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread_entries: Vec<String>,
}

/// A file that was looked at but not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadFile {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BinaryScan {
    /// Binaries and archives recognised and read.
    pub files_scanned: usize,
    /// Every file opened, recognised or not. The file cap counts these.
    pub files_read: usize,
    /// The file cap was reached and the rest was not looked at.
    pub limit_reached: bool,
    pub artifacts: Vec<BinaryArtifact>,
    /// Files larger than the per-file cap: only the first part was read.
    pub truncated: Vec<String>,
    /// Files that could not be read, or that are compressed.
    pub unread: Vec<UnreadFile>,
    pub findings: Vec<Finding>,
}

/// gzip magic: compressed image layers and `.tar.gz` files.
fn is_gzip(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x1f, 0x8b])
}

pub fn detect_format(bytes: &[u8]) -> BinaryFormat {
    if bytes.starts_with(b"\x7fELF") {
        BinaryFormat::Elf
    } else if bytes.starts_with(b"MZ") {
        BinaryFormat::Pe
    } else if bytes.len() >= 4
        && matches!(
            [bytes[0], bytes[1], bytes[2], bytes[3]],
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCF, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
        )
    {
        BinaryFormat::MachO
    } else if bytes.len() > 265 && &bytes[257..262] == b"ustar" {
        BinaryFormat::OciTar
    } else {
        BinaryFormat::Unknown
    }
}

/// Inspect a buffer of raw binary or tar archive bytes.
pub fn scan_bytes(path: &str, bytes: &[u8]) -> BinaryArtifact {
    let format = detect_format(bytes);
    if format == BinaryFormat::OciTar {
        return scan_tar_bytes(path, bytes);
    }
    let (libraries, embedded_keys) = analyze_blob(bytes);
    BinaryArtifact {
        path: path.to_owned(),
        format,
        size_bytes: bytes.len(),
        libraries,
        embedded_keys,
        unread_entries: Vec::new(),
    }
}

/// The name of a tar entry: ustar `prefix/name`, or the plain name.
fn tar_entry_name(header: &[u8]) -> String {
    let field = |raw: &[u8]| {
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..end]).into_owned()
    };
    let name = field(&header[0..100]);
    let prefix = if &header[257..262] == b"ustar" {
        field(&header[345..500])
    } else {
        String::new()
    };
    if prefix.is_empty() {
        name
    } else {
        format!("{prefix}/{name}")
    }
}

fn scan_tar_bytes(path: &str, bytes: &[u8]) -> BinaryArtifact {
    let mut libs = Vec::new();
    let mut seen_libs = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut unread = Vec::new();
    let mut offset = 0usize;

    while offset + 512 <= bytes.len() {
        let header = &bytes[offset..offset + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let size = parse_octal(&header[124..136]).unwrap_or(0);
        let typeflag = header[156];
        let payload_start = offset + 512;
        let full_end = payload_start.saturating_add(size);
        let payload_end = full_end.min(bytes.len());
        let regular = typeflag == b'0' || typeflag == 0;
        if regular && full_end > bytes.len() {
            unread.push(format!(
                "{} (cut off: the archive was only read in part)",
                tar_entry_name(header)
            ));
        }
        if regular && payload_end > payload_start && is_gzip(&bytes[payload_start..payload_end]) {
            unread.push(format!("{} (gzip compressed, not read)", tar_entry_name(header)));
        } else if regular && payload_end > payload_start {
            let (entry_libs, entry_keys) = analyze_blob(&bytes[payload_start..payload_end]);
            for l in entry_libs {
                if seen_libs.insert((l.name.clone(), l.version.clone())) {
                    libs.push(l);
                }
            }
            for k in entry_keys {
                keys.insert(k);
            }
        }
        let padded = size.div_ceil(512) * 512;
        offset = payload_start.saturating_add(padded);
    }

    BinaryArtifact {
        path: path.to_owned(),
        format: BinaryFormat::OciTar,
        size_bytes: bytes.len(),
        libraries: libs,
        embedded_keys: keys.into_iter().collect(),
        unread_entries: unread,
    }
}

fn parse_octal(raw: &[u8]) -> Option<usize> {
    let s = std::str::from_utf8(raw).ok()?.trim_matches(['\0', ' ']);
    if s.is_empty() {
        Some(0)
    } else {
        usize::from_str_radix(s, 8).ok()
    }
}

fn analyze_blob(bytes: &[u8]) -> (Vec<DetectedCryptoLib>, Vec<String>) {
    let mut libs = Vec::new();
    let mut seen = BTreeSet::new();
    let mut keys = BTreeSet::new();

    for line in extract_ascii_runs(bytes) {
        if let Some(rest) = line.strip_prefix("OpenSSL ") {
            let ver = take_version(rest);
            let outdated = ver.as_deref().is_some_and(|v| {
                v.starts_with("0.")
                    || v.starts_with("1.")
                    || v.starts_with("3.0.")
                    || v.starts_with("3.1.")
                    || v.starts_with("3.2.")
            });
            let pq = ver.as_deref().is_some_and(openssl_has_pq);
            if seen.insert(("openssl".to_owned(), ver.clone())) {
                libs.push(DetectedCryptoLib {
                    name: "openssl".to_owned(),
                    version: ver,
                    post_quantum_ready: pq,
                    outdated,
                });
            }
        }
        if line.contains("BoringSSL") && seen.insert(("boringssl".to_owned(), None)) {
            libs.push(DetectedCryptoLib {
                name: "boringssl".to_owned(),
                version: None,
                post_quantum_ready: true,
                outdated: false,
            });
        }
        if let Some(rest) = line.strip_prefix("LibreSSL ") {
            let ver = take_version(rest);
            let outdated = ver
                .as_deref()
                .is_some_and(|v| v.starts_with("2.") || v.starts_with("3."));
            if seen.insert(("libressl".to_owned(), ver.clone())) {
                libs.push(DetectedCryptoLib {
                    name: "libressl".to_owned(),
                    version: ver,
                    post_quantum_ready: false,
                    outdated,
                });
            }
        }
        if line.contains("wolfSSL") && seen.insert(("wolfssl".to_owned(), None)) {
            libs.push(DetectedCryptoLib {
                name: "wolfssl".to_owned(),
                version: None,
                post_quantum_ready: false,
                outdated: false,
            });
        }
        if line.contains("mbedTLS") && seen.insert(("mbedtls".to_owned(), None)) {
            libs.push(DetectedCryptoLib {
                name: "mbedtls".to_owned(),
                version: None,
                post_quantum_ready: false,
                outdated: true,
            });
        }
        if line.contains("crypto/mlkem") && seen.insert(("go-crypto".to_owned(), Some("mlkem".to_owned()))) {
            libs.push(DetectedCryptoLib {
                name: "go-crypto".to_owned(),
                version: Some("mlkem".to_owned()),
                post_quantum_ready: true,
                outdated: false,
            });
        } else if (line.contains("crypto/rsa") || line.contains("crypto/ecdsa"))
            && seen.insert(("go-crypto".to_owned(), None))
        {
            libs.push(DetectedCryptoLib {
                name: "go-crypto".to_owned(),
                version: None,
                post_quantum_ready: false,
                outdated: false,
            });
        } else if line.contains("aws-lc") && seen.insert(("aws-lc".to_owned(), None)) {
            libs.push(DetectedCryptoLib {
                name: "aws-lc".to_owned(),
                version: None,
                post_quantum_ready: true,
                outdated: false,
            });
        }
    }
    for label in find_pem_private_keys(bytes) {
        keys.insert(label);
    }

    (libs, keys.into_iter().collect())
}

fn openssl_has_pq(v: &str) -> bool {
    let mut parts = v.split('.').filter_map(|p| p.parse::<u32>().ok());
    matches!((parts.next(), parts.next()), (Some(maj), Some(min)) if maj > 3 || (maj == 3 && min >= 5))
}

fn take_version(s: &str) -> Option<String> {
    let v: String = s
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let trimmed = v.trim_end_matches('.');
    (!trimmed.is_empty() && trimmed.contains('.')).then(|| trimmed.to_owned())
}

/// Labels of complete PEM private keys in `bytes`: a `-----BEGIN <label>-----`
/// line whose label ends in `PRIVATE KEY`, a base64 body of a real key's size,
/// and the matching `-----END <label>-----` line. A bare header, such as a
/// string constant in a PEM parser, is not a key.
fn find_pem_private_keys(bytes: &[u8]) -> Vec<String> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    /// Base64 characters in the smallest private key (an Ed25519 PKCS#8 key is 64).
    const MIN_BODY: usize = 64;
    /// Largest body looked at (an RSA 16384 key is about 12 KiB).
    const MAX_BODY: usize = 64 * 1024;

    let mut out = Vec::new();
    let mut from = 0;
    while let Some(pos) = find(&bytes[from..], BEGIN) {
        let start = from + pos + BEGIN.len();
        from = start;
        let Some(label_len) = find(&bytes[start..bytes.len().min(start + 70)], b"-----") else {
            continue;
        };
        let label = &bytes[start..start + label_len];
        if label.len() > 64
            || !label.ends_with(b"PRIVATE KEY")
            || !label.iter().all(|b| b.is_ascii_uppercase() || *b == b' ')
        {
            continue;
        }
        let body_start = start + label_len + 5;
        let mut end_marker = b"-----END ".to_vec();
        end_marker.extend_from_slice(label);
        end_marker.extend_from_slice(b"-----");
        let window = &bytes[body_start..bytes.len().min(body_start + MAX_BODY + end_marker.len())];
        let Some(body_len) = find(window, &end_marker) else {
            continue;
        };
        if pem_body_ok(&window[..body_len], MIN_BODY) {
            out.push(String::from_utf8_lossy(label).into_owned());
            from = body_start + body_len + end_marker.len();
        }
    }
    out
}

/// A PEM body: line breaks, optional RFC 1421 headers (`Proc-Type:`,
/// `DEK-Info:`) and at least `min` base64 characters, nothing else.
fn pem_body_ok(body: &[u8], min: usize) -> bool {
    let mut b64 = 0usize;
    let mut padding = false;
    for line in body.split(|&b| b == b'\n') {
        let line = line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        if line.starts_with(b"Proc-Type:") || line.starts_with(b"DEK-Info:") {
            continue;
        }
        for &b in line {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' if !padding => b64 += 1,
                b'=' => padding = true,
                _ => return false,
            }
        }
    }
    b64 >= min
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_ascii_runs(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            if cur.len() < 256 {
                cur.push(b);
            }
        } else if cur.len() >= 6 {
            if let Ok(s) = std::str::from_utf8(&cur) {
                out.push(s.to_owned());
            }
            cur.clear();
        } else {
            cur.clear();
        }
    }
    if cur.len() >= 6
        && let Ok(s) = std::str::from_utf8(&cur)
    {
        out.push(s.to_owned());
    }
    out
}

/// Walk files and directories to scan binaries and tar images up to safe bounds.
pub fn scan_paths(paths: &[impl AsRef<Path>]) -> std::io::Result<BinaryScan> {
    let mut scan = BinaryScan::default();
    let mut queue: Vec<std::path::PathBuf> = paths.iter().map(|p| p.as_ref().to_path_buf()).collect();

    while let Some(path) = queue.pop() {
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                scan.unread.push(UnreadFile {
                    path: path.display().to_string(),
                    reason: e.to_string(),
                });
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            match std::fs::read_dir(&path) {
                Ok(entries) => {
                    for e in entries.flatten() {
                        queue.push(e.path());
                    }
                }
                Err(e) => scan.unread.push(UnreadFile {
                    path: path.display().to_string(),
                    reason: e.to_string(),
                }),
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        // Every file opened counts toward the cap, recognised or not.
        if scan.files_read >= MAX_FILES {
            scan.limit_reached = true;
            break;
        }
        scan.files_read += 1;
        let shown = path.display().to_string();
        let mut buf = Vec::with_capacity(
            usize::try_from(meta.len())
                .unwrap_or(MAX_FILE_BYTES)
                .min(MAX_FILE_BYTES),
        );
        let read = File::open(&path).and_then(|f| f.take(MAX_FILE_BYTES as u64).read_to_end(&mut buf));
        if let Err(e) = read {
            scan.unread.push(UnreadFile {
                path: shown,
                reason: e.to_string(),
            });
            continue;
        }
        if is_gzip(&buf) {
            scan.unread.push(UnreadFile {
                path: shown,
                reason: "gzip compressed, not read".to_owned(),
            });
            continue;
        }
        let fmt = detect_format(&buf);
        if fmt == BinaryFormat::Unknown {
            continue;
        }
        if meta.len() > MAX_FILE_BYTES as u64 {
            scan.truncated.push(shown.clone());
        }
        scan.files_scanned += 1;
        scan.artifacts.push(scan_bytes(&shown, &buf));
    }

    scan.findings = findings_for(&scan.artifacts);
    Ok(scan)
}

pub fn findings_for(artifacts: &[BinaryArtifact]) -> Vec<Finding> {
    let mut outdated_items = Vec::new();
    let mut nopq_items = Vec::new();
    let mut key_items = Vec::new();

    for a in artifacts {
        for l in &a.libraries {
            let label = match &l.version {
                Some(v) => format!("{}: {} {v}", a.path, l.name),
                None => format!("{}: {}", a.path, l.name),
            };
            if l.outdated {
                outdated_items.push(label.clone());
            } else if !l.post_quantum_ready {
                nopq_items.push(label);
            }
        }
        for k in &a.embedded_keys {
            key_items.push(format!("{}: {k}", a.path));
        }
    }

    let mut out = Vec::new();
    if !outdated_items.is_empty() {
        out.push(Finding {
            control: "binary.crypto.outdated-library",
            severity: Severity::High,
            class: FindingClass::FixNow,
            evidence: clarypt_core::EvidenceState::Offered,
            title: "Compiled binary links an outdated cryptographic library".to_owned(),
            items: outdated_items,
            fix: "Rebuild the binary or container image against OpenSSL 3.5+ or a supported post-quantum library.",
        });
    }
    if !nopq_items.is_empty() {
        out.push(Finding {
            control: "binary.crypto.no-pq-library",
            severity: Severity::Medium,
            class: FindingClass::FixNow,
            evidence: clarypt_core::EvidenceState::Offered,
            title: "Compiled binary links a cryptography library without post-quantum key exchange"
                .to_owned(),
            items: nopq_items,
            fix: "Upgrade the bundled cryptographic library to a release that supports ML-KEM and ML-DSA.",
        });
    }
    if !key_items.is_empty() {
        out.push(Finding {
            control: "binary.crypto.embedded-key",
            severity: Severity::Critical,
            class: FindingClass::FixNow,
            evidence: clarypt_core::EvidenceState::Offered,
            title: "Embedded private key header found inside binary or image".to_owned(),
            items: key_items,
            fix: "Remove the embedded private key from the build artifact and rotate it immediately.",
        });
    }
    out
}

pub fn cbom_for(scan: &BinaryScan) -> Value {
    let components: Vec<Value> = scan
        .artifacts
        .iter()
        .flat_map(|a| {
            a.libraries.iter().map(move |l| {
                json!({
                    "type": "library",
                    "name": l.name,
                    "version": l.version.as_deref().unwrap_or("unknown"),
                    "properties": [
                        { "name": "clarypt:artifact", "value": a.path },
                        { "name": "clarypt:post_quantum_ready", "value": l.post_quantum_ready.to_string() },
                    ],
                })
            })
        })
        .collect();
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": components,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_elf_macho_pe_and_tar_for_crypto_and_keys() {
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(b"\0OpenSSL 1.1.1w  11 Sep 2023\0");
        elf.extend_from_slice(&pem("RSA PRIVATE KEY", 1));
        elf.push(0);
        let a = scan_bytes("app", &elf);
        assert_eq!(a.format, BinaryFormat::Elf);
        assert_eq!(a.libraries.len(), 1);
        assert!(a.libraries[0].outdated);
        assert!(!a.libraries[0].post_quantum_ready);
        assert_eq!(a.embedded_keys, vec!["RSA PRIVATE KEY"]);

        let mut macho = vec![0xCF, 0xFA, 0xED, 0xFE];
        macho.extend_from_slice(b"\0OpenSSL 3.5.0\0");
        let m = scan_bytes("modern", &macho);
        assert_eq!(m.format, BinaryFormat::MachO);
        assert!(m.libraries[0].post_quantum_ready);
        assert!(!m.libraries[0].outdated);

        // Minimal POSIX tar header (512 bytes) with ustar magic + 512 bytes payload.
        let mut tar = vec![0u8; 2048];
        tar[..8].copy_from_slice(b"lib.so\0\0");
        tar[124..136].copy_from_slice(b"00000000030\0"); // 24 decimal
        tar[156] = b'0';
        tar[257..263].copy_from_slice(b"ustar\0");
        tar[512..536].copy_from_slice(b"BoringSSL wolfSSL\0\0\0\0\0\0\0");
        let t = scan_bytes("image.tar", &tar);
        assert_eq!(t.format, BinaryFormat::OciTar);
        assert!(t.libraries.iter().any(|l| l.name == "boringssl"));
        assert!(t.libraries.iter().any(|l| l.name == "wolfssl"));

        let fs = findings_for(&[a, t]);
        assert!(fs.iter().any(|f| f.control == "binary.crypto.outdated-library"));
        assert!(fs.iter().any(|f| f.control == "binary.crypto.embedded-key"));
    }

    /// A PEM block with `lines` lines of 64 base64 characters.
    fn pem(label: &str, lines: usize) -> Vec<u8> {
        let mut p = format!("-----BEGIN {label}-----\n");
        for _ in 0..lines {
            p.push_str("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj");
            p.push('\n');
        }
        p.push_str(&format!("-----END {label}-----\n"));
        p.into_bytes()
    }

    #[test]
    fn a_bare_private_key_header_is_not_a_key() {
        // String constants in a PEM parser: headers with no key behind them.
        let mut parser = b"\x7fELF\x02\x01\x01\x00\0".to_vec();
        parser.extend_from_slice(b"-----BEGIN RSA PRIVATE KEY-----\0-----END RSA PRIVATE KEY-----\0");
        parser.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\0");
        parser.extend_from_slice(b"-----BEGIN EC PRIVATE KEY-----\n%s\n-----END EC PRIVATE KEY-----\0");
        assert!(scan_bytes("parser", &parser).embedded_keys.is_empty());

        // A body too short to be a key.
        let mut short = b"\x7fELF".to_vec();
        short.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n");
        assert!(scan_bytes("short", &short).embedded_keys.is_empty());

        // END for another label does not close the block.
        let mut mixed = b"\x7fELF".to_vec();
        let mut body = pem("RSA PRIVATE KEY", 2);
        let cut = body.len() - "-----END RSA PRIVATE KEY-----\n".len();
        body.truncate(cut);
        body.extend_from_slice(b"-----END EC PRIVATE KEY-----\n");
        mixed.extend_from_slice(&body);
        assert!(scan_bytes("mixed", &mixed).embedded_keys.is_empty());

        // A complete key is found, encrypted legacy headers included.
        let mut real = b"\x7fELF".to_vec();
        real.extend_from_slice(&pem("OPENSSH PRIVATE KEY", 3));
        assert_eq!(
            scan_bytes("real", &real).embedded_keys,
            vec!["OPENSSH PRIVATE KEY"]
        );

        let mut enc = b"\x7fELF".to_vec();
        enc.extend_from_slice(
            b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011\n\n",
        );
        enc.extend_from_slice(&[b'A'; 64]);
        enc.extend_from_slice(b"\n-----END RSA PRIVATE KEY-----\n");
        assert_eq!(scan_bytes("enc", &enc).embedded_keys, vec!["RSA PRIVATE KEY"]);
    }

    #[test]
    fn gzip_layers_are_listed_as_unread() {
        let mut tar = vec![0u8; 2048];
        tar[..10].copy_from_slice(b"layer.tgz\0");
        tar[124..136].copy_from_slice(b"00000000030\0");
        tar[156] = b'0';
        tar[257..263].copy_from_slice(b"ustar\0");
        tar[512] = 0x1f;
        tar[513] = 0x8b;
        let t = scan_bytes("image.tar", &tar);
        assert_eq!(t.unread_entries, vec!["layer.tgz (gzip compressed, not read)"]);
    }
}
