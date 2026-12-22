//! OpenID Connect discovery and the provider's published keys (JWKS).
//!
//! Evidence ends at publication: a JWKS lists keys a provider may sign with,
//! but nothing outside shows which key signs current tokens. Every key is
//! reported as published with active use unknown. Private key members are
//! detected by name and never kept.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use clarypt_core::QuantumStatus;
use clarypt_egress::{HttpClient, Policy};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const BODY_MAX_BYTES: usize = 1024 * 1024;
const KEYS_MAX: usize = 100;
const TIMEOUT: Duration = Duration::from_secs(15);
/// Members that only a private or secret key has (RFC 7518 §6, ML-DSA `priv`).
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "k", "priv"];

fn fixed_active_use() -> &'static str {
    "unknown"
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkCert {
    pub subject: String,
    /// Unix seconds.
    pub not_after: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkView {
    pub kid: Option<String>,
    pub kty: String,
    pub alg: Option<String>,
    /// `use`: `sig` or `enc`.
    #[serde(rename = "use")]
    pub purpose: Option<String>,
    pub key_ops: Vec<String>,
    /// e.g. `RSA-2048`, `EC P-256`, `Ed25519`, `ML-DSA-65`.
    pub algorithm: String,
    pub bits: Option<u32>,
    pub status: QuantumStatus,
    /// Names of private members present. Their values are never kept.
    pub private_members: Vec<String>,
    pub cert: Option<JwkCert>,
    /// Always `unknown`: publication does not show use.
    #[serde(skip_deserializing, default = "fixed_active_use")]
    pub active_use: &'static str,
}

impl JwkView {
    pub fn label(&self) -> String {
        let kid = self
            .kid
            .as_deref()
            .map_or_else(|| "no kid".to_owned(), |k| format!("kid {k}"));
        let role = match (self.purpose.as_deref(), self.key_ops.is_empty()) {
            (Some("sig"), _) => " (signing)".to_owned(),
            (Some("enc"), _) => " (encryption)".to_owned(),
            (_, false) => format!(" ({})", self.key_ops.join(", ")),
            _ => String::new(),
        };
        format!("{kid}: {}{role}", self.algorithm)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Discovery {
    pub issuer: Option<String>,
    pub jwks_uri: Option<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcPosture {
    /// The issuer asked for, when discovery was used.
    pub issuer: Option<String>,
    pub discovery_url: Option<String>,
    pub discovery: Option<Discovery>,
    pub jwks_uri: Option<String>,
    /// Whether the JWKS was read. Keys are listed only when it was.
    pub jwks_read: bool,
    pub keys: Vec<JwkView>,
    pub errors: Vec<String>,
}

impl OidcPosture {
    pub fn assessed(&self) -> bool {
        self.discovery.is_some() || self.jwks_read
    }

    /// The discovery document names an issuer other than the one asked for.
    /// Multi-tenant templates such as `{tenantid}` are not a mismatch.
    pub fn issuer_mismatch(&self) -> Option<(&str, &str)> {
        let asked = self.issuer.as_deref()?;
        let said = self.discovery.as_ref()?.issuer.as_deref()?;
        (said != asked && !said.contains('{')).then_some((asked, said))
    }
}

/// `https://` is added when no scheme is given. Plain HTTP is refused.
pub fn normalise_url(input: &str) -> Result<String, String> {
    let s = input.trim();
    let url = if s.contains("://") {
        s.to_owned()
    } else {
        format!("https://{s}")
    };
    if !url.starts_with("https://") {
        return Err(format!("{input} is not an https URL"));
    }
    Ok(url)
}

/// OIDC Discovery §4: the issuer with `/.well-known/openid-configuration` appended.
pub fn discovery_url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

fn client(policy: &Policy) -> Result<HttpClient, String> {
    let mut p = policy.clone();
    p.allow_plain_http = false;
    p.max_redirects = 3;
    p.max_body_bytes = BODY_MAX_BYTES;
    p.request_timeout = TIMEOUT;
    HttpClient::new(p).map_err(|e| e.to_string())
}

async fn get(c: &HttpClient, url: &str) -> Result<Vec<u8>, String> {
    let r = c
        .fetch(url, &[("accept", "application/json")])
        .await
        .map_err(|e| format!("{url} could not be fetched: {e}"))?;
    if !r.status.is_success() {
        return Err(format!("{url} answered HTTP {}", r.status.as_u16()));
    }
    Ok(r.body)
}

/// Read discovery for `issuer`, then its JWKS. With `jwks` set, only that JWKS is read.
pub async fn oidc_posture(policy: &Policy, issuer: Option<&str>, jwks: Option<&str>) -> OidcPosture {
    let mut out = OidcPosture {
        issuer: issuer.map(|i| i.trim_end_matches('/').to_owned()),
        discovery_url: None,
        discovery: None,
        jwks_uri: jwks.map(str::to_owned),
        jwks_read: false,
        keys: Vec::new(),
        errors: Vec::new(),
    };
    let c = match client(policy) {
        Ok(c) => c,
        Err(e) => {
            out.errors.push(e);
            return out;
        }
    };
    if let Some(issuer) = &out.issuer {
        let url = discovery_url(issuer);
        out.discovery_url = Some(url.clone());
        match get(&c, &url).await.and_then(|b| parse_discovery(&b)) {
            Ok(d) => {
                if out.jwks_uri.is_none() {
                    out.jwks_uri.clone_from(&d.jwks_uri);
                }
                out.discovery = Some(d);
            }
            Err(e) => out.errors.push(e),
        }
    }
    let Some(jwks_uri) = out.jwks_uri.clone() else {
        if out.discovery.is_some() {
            out.errors
                .push("the discovery document has no jwks_uri".to_owned());
        }
        return out;
    };
    if !jwks_uri.starts_with("https://") {
        out.errors
            .push(format!("{jwks_uri} is not https, so it was not read"));
        return out;
    }
    match get(&c, &jwks_uri).await.and_then(|b| parse_jwks(&b)) {
        Ok(keys) => {
            out.keys = keys;
            out.jwks_read = true;
        }
        Err(e) => out.errors.push(e),
    }
    out
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
        .unwrap_or_default()
}

fn string(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str).map(str::to_owned)
}

/// Parse an OpenID Provider metadata document.
pub fn parse_discovery(body: &[u8]) -> Result<Discovery, String> {
    let v: Value =
        serde_json::from_slice(body).map_err(|e| format!("the discovery document is not JSON: {e}"))?;
    let o = v
        .as_object()
        .ok_or_else(|| "the discovery document is not a JSON object".to_owned())?;
    Ok(Discovery {
        issuer: string(o.get("issuer")),
        jwks_uri: string(o.get("jwks_uri")),
        id_token_signing_alg_values_supported: strings(o.get("id_token_signing_alg_values_supported")),
    })
}

fn b64url(v: Option<&Value>) -> Option<Vec<u8>> {
    let s = v?.as_str()?;
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

fn bits_of(bytes: &[u8]) -> Option<u32> {
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    let rest = &bytes[skip..];
    let first = *rest.first()?;
    let len = u32::try_from(rest.len()).ok()?;
    Some((len - 1) * 8 + (8 - first.leading_zeros()))
}

/// Parse a JWK Set. Keys past the first 100 are refused.
pub fn parse_jwks(body: &[u8]) -> Result<Vec<JwkView>, String> {
    let v: Value = serde_json::from_slice(body).map_err(|e| format!("the JWKS is not JSON: {e}"))?;
    let keys = v
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| "the JWKS has no keys array".to_owned())?;
    if keys.len() > KEYS_MAX {
        return Err(format!("the JWKS has {} keys, more than {KEYS_MAX}", keys.len()));
    }
    Ok(keys.iter().filter_map(parse_jwk).collect())
}

fn parse_jwk(k: &Value) -> Option<JwkView> {
    let o = k.as_object()?;
    let kty = string(o.get("kty"))?;
    let alg = string(o.get("alg"));
    let crv = string(o.get("crv"));
    let private_members: Vec<String> = PRIVATE_MEMBERS
        .iter()
        .filter(|m| o.contains_key(**m))
        .map(|m| (*m).to_owned())
        .collect();
    let (algorithm, bits, status) = match kty.as_str() {
        "RSA" => {
            let bits = b64url(o.get("n")).as_deref().and_then(bits_of);
            let name = bits.map_or_else(|| "RSA".to_owned(), |b| format!("RSA-{b}"));
            (name, bits, QuantumStatus::QuantumVulnerable)
        }
        "EC" => (
            format!("EC {}", crv.as_deref().unwrap_or("unknown curve")),
            None,
            QuantumStatus::QuantumVulnerable,
        ),
        "OKP" => (
            crv.clone().unwrap_or_else(|| "OKP".to_owned()),
            None,
            QuantumStatus::QuantumVulnerable,
        ),
        "AKP" => match alg.as_deref() {
            Some(a @ ("ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87")) => {
                (a.to_owned(), None, QuantumStatus::QuantumResistant)
            }
            other => (
                format!("AKP {}", other.unwrap_or("unknown")),
                None,
                QuantumStatus::Unknown,
            ),
        },
        "oct" => ("symmetric key".to_owned(), None, QuantumStatus::Unknown),
        other => (other.to_owned(), None, QuantumStatus::Unknown),
    };
    let cert = o
        .get("x5c")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .and_then(|s| STANDARD.decode(s).ok())
        .and_then(|der| clarypt_tls::cert::summarise(&der).ok())
        .map(|c| JwkCert {
            subject: c.subject,
            not_after: c.not_after,
        });
    Some(JwkView {
        kid: string(o.get("kid")),
        kty,
        alg,
        purpose: string(o.get("use")),
        key_ops: strings(o.get("key_ops")),
        algorithm,
        bits,
        status,
        private_members,
        cert,
        active_use: "unknown",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const N_2048: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

    #[test]
    fn rsa_ec_okp_and_ml_dsa_keys_are_named() {
        let body = format!(
            r#"{{"keys":[
            {{"kty":"RSA","kid":"r1","use":"sig","alg":"RS256","n":"{N_2048}","e":"AQAB"}},
            {{"kty":"EC","kid":"e1","crv":"P-256","x":"a","y":"b"}},
            {{"kty":"OKP","crv":"Ed25519","x":"a","key_ops":["verify"]}},
            {{"kty":"AKP","alg":"ML-DSA-65","pub":"a"}},
            {{"no":"kty"}}
        ]}}"#
        );
        let keys = parse_jwks(body.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
        let names: Vec<&str> = keys.iter().map(|k| k.algorithm.as_str()).collect();
        assert_eq!(names, ["RSA-2048", "EC P-256", "Ed25519", "ML-DSA-65"]);
        assert_eq!(keys[0].label(), "kid r1: RSA-2048 (signing)");
        assert_eq!(keys[2].label(), "no kid: Ed25519 (verify)");
        assert_eq!(keys[3].status, QuantumStatus::QuantumResistant);
        assert!(
            keys.iter()
                .all(|k| k.private_members.is_empty() && k.active_use == "unknown")
        );
    }

    #[test]
    fn private_members_are_named_not_kept() {
        let body = br#"{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","d":"SECRETVALUE","p":"x"},{"kty":"oct","k":"c2VjcmV0"}]}"#;
        let keys = parse_jwks(body).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(keys[0].private_members, ["d", "p"]);
        assert_eq!(keys[1].private_members, ["k"]);
        let json = serde_json::to_string(&keys).unwrap_or_default();
        assert!(!json.contains("SECRETVALUE") && !json.contains("c2VjcmV0"));
    }

    #[test]
    fn bad_sets_are_refused() {
        assert!(parse_jwks(b"[]").is_err());
        assert!(parse_jwks(b"{\"keys\":1}").is_err());
        let many = format!("{{\"keys\":[{}]}}", vec!["{\"kty\":\"EC\"}"; 101].join(","));
        assert!(parse_jwks(many.as_bytes()).is_err());
    }

    #[test]
    fn discovery_and_issuer_checks() {
        let d = parse_discovery(
            br#"{"issuer":"https://login.example.com/{tenantid}/v2.0","jwks_uri":"https://x/keys","id_token_signing_alg_values_supported":["RS256","none"]}"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d.id_token_signing_alg_values_supported, ["RS256", "none"]);
        let mut p = OidcPosture {
            issuer: Some("https://login.example.com/common/v2.0".into()),
            discovery_url: None,
            discovery: Some(d),
            jwks_uri: None,
            jwks_read: false,
            keys: Vec::new(),
            errors: Vec::new(),
        };
        assert_eq!(p.issuer_mismatch(), None);
        if let Some(d) = p.discovery.as_mut() {
            d.issuer = Some("https://evil.example".into());
        }
        assert!(p.issuer_mismatch().is_some());
        assert_eq!(
            normalise_url("accounts.google.com").as_deref(),
            Ok("https://accounts.google.com")
        );
        assert!(normalise_url("http://x").is_err());
        assert_eq!(
            discovery_url("https://a/b/"),
            "https://a/b/.well-known/openid-configuration"
        );
    }
}
