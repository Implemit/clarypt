//! Sample code in each language, with what the scan must find in it.

use std::path::{Path, PathBuf};

use clarypt_code::{Limits, scan};

fn write(dir: &Path, name: &str, text: &str) {
    let path = dir.join(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("{e}"));
    }
    std::fs::write(path, text).unwrap_or_else(|e| panic!("{e}"));
}

fn fresh(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    dir
}

/// Algorithm and file name of each use, in order.
fn found(dir: &Path) -> Vec<(String, String)> {
    let s = scan(&[dir], &Limits::default()).unwrap_or_else(|e| panic!("{e}"));
    s.uses
        .iter()
        .map(|u| {
            let file = u.path.rsplit('/').next().unwrap_or_default().to_owned();
            (file, u.algorithm.to_string())
        })
        .collect()
}

fn pairs(want: &[(&str, &str)]) -> Vec<(String, String)> {
    want.iter()
        .map(|(f, a)| ((*f).to_owned(), (*a).to_owned()))
        .collect()
}

#[test]
fn finds_crypto_in_each_language() {
    let dir = fresh("langs");
    write(
        &dir,
        "src/Sign.java",
        r#"
class Sign {
  void run() throws Exception {
    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
    Signature s = Signature.getInstance("SHA1withRSA", "BC");
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    MessageDigest d = MessageDigest.getInstance(name);
    KeyPairGenerator k = KeyPairGenerator.getInstance("ML-KEM-768");
  }
}
"#,
    );
    write(
        &dir,
        "Crypto.cs",
        r#"
class C {
  void Run() {
    using var rsa = RSA.Create(2048);
    var md5 = MD5.Create();
    var tdes = new TripleDESCryptoServiceProvider();
    using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
  }
}
"#,
    );
    write(
        &dir,
        "main.go",
        r#"package main

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	h := sha1.Sum(data)
	c := tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	dk, _ := mlkem.GenerateKey768()
}
"#,
    );
    write(
        &dir,
        "app.py",
        r#"
import hashlib
from cryptography.hazmat.primitives.asymmetric import ec, rsa

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
digest = hashlib.md5(b"x").hexdigest()
other = hashlib.new("sha1")
safe = hashlib.sha256(b"x")
curve = ec.generate_private_key(ec.SECP256R1())
"#,
    );
    write(
        &dir,
        "web/server.js",
        r#"
const crypto = require("crypto");
const h = crypto.createHash("md5");
const { publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const e = crypto.createECDH("prime256v1");
const ok = crypto.createHash("sha256");
"#,
    );
    write(
        &dir,
        "web/keys.ts",
        r#"
export async function make(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
}
const d: string = createHash('sha1').update(x).digest('hex');
"#,
    );
    // Other people's code and minified bundles are passed over.
    write(&dir, "node_modules/lib/index.js", r#"crypto.createHash("md5");"#);
    write(&dir, "web/app.min.js", r#"crypto.createHash("md5");"#);

    let got = found(&dir);
    assert_eq!(
        got,
        pairs(&[
            ("Crypto.cs", "RSA"),
            ("Crypto.cs", "MD5"),
            ("Crypto.cs", "3DES"),
            ("Crypto.cs", "ML-KEM-768"),
            ("app.py", "RSA"),
            ("app.py", "MD5"),
            ("app.py", "SHA-1"),
            ("app.py", "EC"),
            ("main.go", "RSA"),
            ("main.go", "SHA-1"),
            ("main.go", "X25519MLKEM768"),
            ("main.go", "ML-KEM-768"),
            ("Sign.java", "RSA"),
            ("Sign.java", "RSA"),
            ("Sign.java", "SHA-1"),
            ("Sign.java", "ML-KEM-768"),
            ("keys.ts", "ECDSA"),
            ("keys.ts", "SHA-1"),
            ("server.js", "MD5"),
            ("server.js", "RSA"),
            ("server.js", "ECDH"),
        ]),
        "{got:#?}"
    );
}

#[test]
fn private_keys_give_place_and_label_only() {
    let dir = fresh("keys");
    let d = "-".repeat(5);
    let marker = "c2VjcmV0LW1hcmtlci1kby1ub3Qtc2hpcA";
    write(
        &dir,
        "tests/fixture.py",
        &format!("KEY = \"\"\"\n{d}BEGIN EC PRIVATE KEY{d}\n{marker}\n{d}END EC PRIVATE KEY{d}\n\"\"\"\n"),
    );
    write(
        &dir,
        "deploy/server.key",
        &format!("{d}BEGIN PRIVATE KEY{d}\n{marker}\n{d}END PRIVATE KEY{d}\n"),
    );
    let s = scan(&[&dir], &Limits::default()).unwrap_or_else(|e| panic!("{e}"));
    let keys: Vec<(String, usize, &str)> = s
        .keys
        .iter()
        .map(|k| {
            let file = k.path.rsplit('/').next().unwrap_or_default().to_owned();
            (file, k.line, k.label.as_str())
        })
        .collect();
    assert_eq!(
        keys,
        vec![
            ("server.key".to_owned(), 1, "PRIVATE KEY"),
            ("fixture.py".to_owned(), 2, "EC PRIVATE KEY"),
        ]
    );
    let doc = clarypt_code::cbom(&s, "00000000-0000-4000-8000-000000000000", "2026-12-06T00:00:00Z");
    for out in [serde_json::to_string(&doc).unwrap_or_default(), format!("{s:?}")] {
        assert!(!out.contains(marker), "key body leaked");
    }
}

#[test]
fn the_cbom_lists_each_algorithm_once_with_every_place() {
    let dir = fresh("cbom");
    write(&dir, "a.go", "package a\nfunc f() { md5.Sum(x); md5.New() }\n");
    write(&dir, "b.go", "package a\nfunc g() {\n\tmd5.New()\n}\n");
    let s = scan(&[&dir], &Limits::default()).unwrap_or_else(|e| panic!("{e}"));
    let doc = clarypt_code::cbom(&s, "00000000-0000-4000-8000-000000000000", "2026-12-06T00:00:00Z");
    let comps = doc["components"].as_array().cloned().unwrap_or_default();
    let md5: Vec<_> = comps.iter().filter(|c| c["name"] == "MD5").collect();
    assert_eq!(md5.len(), 1);
    let places: Vec<(String, u64)> = md5[0]["evidence"]["occurrences"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|o| {
            let loc = o["location"].as_str().unwrap_or_default();
            (
                loc.rsplit('/').next().unwrap_or_default().to_owned(),
                o["line"].as_u64().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(places, vec![("a.go".to_owned(), 2), ("b.go".to_owned(), 3)]);
    assert_eq!(
        md5[0]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
        0
    );
    let props = doc["metadata"]["properties"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        props
            .iter()
            .any(|p| p["name"] == "clarypt:code-files-go" && p["value"] == "2")
    );
    if let Ok(out) = std::env::var("CLARYPT_CODE_CBOM_SAMPLE") {
        std::fs::write(out, serde_json::to_vec_pretty(&doc).unwrap_or_default())
            .unwrap_or_else(|e| panic!("{e}"));
    }
}

#[test]
fn dependency_files_name_crypto_libraries_with_scope() {
    let dir = fresh("deps");
    write(
        &dir,
        "web/package-lock.json",
        r#"{
  "name": "web",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "web" },
    "node_modules/node-forge": { "version": "1.3.1" },
    "node_modules/@noble/post-quantum": { "version": "0.5.2", "dev": true },
    "node_modules/lodash": { "version": "4.17.21" }
  }
}
"#,
    );
    write(
        &dir,
        "api/requirements.txt",
        "rsa==4.9\ncryptography>=42 ; python_version >= '3.9'\n# hashlib is built in\n",
    );
    write(&dir, "api/requirements-dev.txt", "cryptography[ssh]==48.0.0\n");
    write(
        &dir,
        "worker/poetry.lock",
        "[[package]]\nname = \"cryptography\"\nversion = \"49.0.1\"\ngroups = [\"main\"]\n\n[[package]]\nname = \"pytest\"\nversion = \"8.0.0\"\ngroups = [\"dev\"]\n",
    );
    write(
        &dir,
        "svc/go.mod",
        "module example.com/svc\n\ngo 1.23\n\nrequire (\n\tgithub.com/cloudflare/circl v1.6.1 // indirect\n\tgolang.org/x/net v0.30.0\n)\n",
    );
    write(
        &dir,
        "tool/Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"ring\"\nversion = \"0.17.14\"\n\n[[package]]\nname = \"rustls\"\nversion = \"0.23.20\"\n",
    );
    write(
        &dir,
        "java/pom.xml",
        r#"<?xml version="1.0"?>
<project>
  <properties><bc.version>1.78.1</bc.version></properties>
  <dependencies>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
      <version>${bc.version}</version>
    </dependency>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk15on</artifactId>
      <version>1.70</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
"#,
    );
    write(
        &dir,
        "android/build.gradle.kts",
        "dependencies {\n    implementation(\"org.bouncycastle:bcprov-jdk18on:1.80\")\n    testImplementation(\"junit:junit:4.13.2\")\n}\n",
    );
    write(
        &dir,
        "dotnet/App.csproj",
        r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" />
  </ItemGroup>
</Project>
"#,
    );
    // Other people's lock files are passed over.
    write(
        &dir,
        "web/node_modules/x/package-lock.json",
        r#"{"packages":{"node_modules/rsa":{"version":"1.0.0"}}}"#,
    );

    let s = scan(&[&dir], &Limits::default()).unwrap_or_else(|e| panic!("{e}"));
    let got: Vec<String> = s
        .dependencies
        .iter()
        .map(|d| {
            let file = d.path.rsplit('/').next().unwrap_or_default();
            format!(
                "{file}:{} {} {} {} {} {}",
                d.line.unwrap_or_default(),
                d.name,
                d.version.as_deref().unwrap_or("?"),
                d.scope.as_str(),
                d.provenance.as_str(),
                d.state.as_str()
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            "App.csproj:3 .net 8.0 prod declared upgrade",
            "package-lock.json:7 @noble/post-quantum 0.5.2 dev resolved ready",
            "App.csproj:6 bouncycastle.cryptography 2.4.0 prod declared upgrade",
            "requirements-dev.txt:1 cryptography 48.0.0 dev declared upgrade",
            "requirements.txt:2 cryptography ? prod declared unknown",
            "poetry.lock:2 cryptography 49.0.1 prod resolved ready",
            "go.mod:6 github.com/cloudflare/circl 1.6.1 prod declared ready",
            "go.mod:3 go 1.23 prod declared upgrade",
            "package-lock.json:6 node-forge 1.3.1 prod resolved replace",
            "pom.xml:10 org.bouncycastle:bcprov-jdk15on 1.70 test declared replace",
            "build.gradle.kts:2 org.bouncycastle:bcprov-jdk18on 1.80 prod declared ready",
            "pom.xml:5 org.bouncycastle:bcprov-jdk18on 1.78.1 prod declared upgrade",
            "Cargo.lock:4 ring 0.17.14 unknown resolved replace",
            "requirements.txt:1 rsa 4.9 prod declared replace",
            "Cargo.lock:8 rustls 0.23.20 unknown resolved upgrade",
        ],
        "{got:#?}"
    );
    assert_eq!(s.coverage.manifests_read, 9);
    let doc = clarypt_code::cbom(&s, "00000000-0000-4000-8000-000000000000", "2026-12-06T00:00:00Z");
    let comps = doc["components"].as_array().cloned().unwrap_or_default();
    let forge = comps
        .iter()
        .find(|c| c["name"] == "node-forge")
        .unwrap_or_else(|| panic!("no node-forge"));
    assert_eq!(forge["type"], "library");
    assert_eq!(forge["purl"], "pkg:npm/node-forge@1.3.1");
    assert_eq!(forge["scope"], "required");
    if let Ok(out) = std::env::var("CLARYPT_CODE_DEPS_CBOM_SAMPLE") {
        std::fs::write(out, serde_json::to_vec_pretty(&doc).unwrap_or_default())
            .unwrap_or_else(|e| panic!("{e}"));
    }
}

#[test]
fn additional_language_calls_exclude_comments_and_strings() {
    let dir = fresh("native-web");
    write(&dir, "a.c", "void f(void) { EVP_md5(); } /* RSA_new(); */");
    write(&dir, "b.cpp", "void f() { EVP_sha1(); }");
    write(
        &dir,
        "c.rs",
        r#"fn main() { let _ = md5::compute(b"example"); let _ = "Sha1::new()"; }"#,
    );
    write(
        &dir,
        "d.rb",
        "key = OpenSSL::PKey::RSA.new(2048)\n# Digest::MD5.new",
    );
    write(&dir, "e.php", "<?php echo sha1($value); // md5($value);");
    assert_eq!(
        found(&dir),
        pairs(&[
            ("a.c", "MD5"),
            ("b.cpp", "SHA-1"),
            ("c.rs", "MD5"),
            ("d.rb", "RSA"),
            ("e.php", "SHA-1")
        ])
    );
}
