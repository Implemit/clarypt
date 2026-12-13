use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_clarypt")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("clarypt-cli-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn capabilities_outputs_json_and_markdown() {
    let json_out = Command::new(bin())
        .args(["capabilities", "--json"])
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(json_out.status.success());
    let v: Value = serde_json::from_slice(&json_out.stdout).unwrap_or_else(|e| panic!("{e}"));
    assert!(v.is_object() || v.is_array());

    let md_out = Command::new(bin())
        .args(["capabilities", "--markdown"])
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(md_out.status.success());
    let md = String::from_utf8(md_out.stdout).unwrap_or_else(|e| panic!("{e}"));
    assert!(!md.trim().is_empty());

    let conflict = Command::new(bin())
        .args(["capabilities", "--json", "--markdown"])
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!conflict.status.success());
}

#[test]
fn code_subcommand_json_fail_and_cbom_versions() {
    let dir = TempDir::new("code");
    std::fs::write(
        dir.0.join("hash.py"),
        "import hashlib\ndigest = hashlib.md5(b'data').hexdigest()\n",
    )
    .unwrap_or_else(|e| panic!("{e}"));

    let ok = Command::new(bin())
        .arg("code")
        .arg("--json")
        .arg(&dir.0)
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(ok.status.success());
    let scan: Value = serde_json::from_slice(&ok.stdout).unwrap_or_else(|e| panic!("{e}"));
    assert!(scan["uses"].as_array().is_some_and(|u| !u.is_empty()));

    let fail = Command::new(bin())
        .arg("code")
        .arg("--fail")
        .arg(&dir.0)
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(fail.status.code(), Some(1));

    let cbom16 = dir.0.join("bom16.json");
    let out16 = Command::new(bin())
        .arg("code")
        .arg("--cbom")
        .arg(&cbom16)
        .arg(&dir.0)
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(out16.status.success());
    let bom16: Value = serde_json::from_slice(&std::fs::read(&cbom16).unwrap_or_else(|e| panic!("{e}")))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(bom16["specVersion"], "1.6");

    let cbom17 = dir.0.join("bom17.json");
    let out17 = Command::new(bin())
        .args(["--cbom-spec", "1.7", "code", "--cbom"])
        .arg(&cbom17)
        .arg(&dir.0)
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(out17.status.success());
    let bom17: Value = serde_json::from_slice(&std::fs::read(&cbom17).unwrap_or_else(|e| panic!("{e}")))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(bom17["specVersion"], "1.7");
}

#[test]
fn invalid_inputs_exit_with_code_2() {
    let missing = Command::new(bin())
        .args(["code", "/definitely/does/not/exist/clarypt-test"])
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(missing.status.code(), Some(2));

    let bad_target = Command::new(bin())
        .args(["scan", ":443"])
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(bad_target.status.code(), Some(2));
}
