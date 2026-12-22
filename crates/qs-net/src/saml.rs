//! SAML metadata: the certificates each entity publishes for signing and
//! encryption, the metadata's own signature algorithms and its expiry.
//!
//! Metadata is hostile input. A document type declaration is refused, so no
//! entity is ever defined or expanded, and the body, entity and key counts are
//! capped. As with a JWKS, publication does not show which key is in use.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use clarypt_core::QuantumStatus;
use clarypt_egress::{HttpClient, Policy};
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use serde::{Deserialize, Serialize};

const BODY_MAX_BYTES: usize = 4 * 1024 * 1024;
const ENTITIES_MAX: usize = 500;
const KEYS_MAX: usize = 1000;
const DEPTH_MAX: usize = 64;
const AFTER_ROOT: &str = "the metadata has content after its root element";
const TIMEOUT: Duration = Duration::from_secs(20);

fn fixed_active_use() -> &'static str {
    "unknown"
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlKey {
    pub entity_id: String,
    /// e.g. `IDPSSODescriptor`.
    pub role: String,
    /// `signing`, `encryption`, or `signing and encryption` when unset.
    #[serde(rename = "use")]
    pub purpose: String,
    pub subject: String,
    /// e.g. `RSA-2048`.
    pub algorithm: String,
    pub bits: Option<usize>,
    pub status: QuantumStatus,
    /// Unix seconds.
    pub not_after: i64,
    pub sha256: String,
    #[serde(skip_deserializing, default = "fixed_active_use")]
    pub active_use: &'static str,
}

impl SamlKey {
    pub fn label(&self) -> String {
        format!(
            "{} {} ({}): {}",
            self.entity_id, self.role, self.purpose, self.algorithm
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SamlMetadata {
    pub entities: Vec<String>,
    pub keys: Vec<SamlKey>,
    /// Algorithms of the metadata's own signature, when signed.
    pub signature_methods: Vec<String>,
    pub digest_methods: Vec<String>,
    /// Earliest validUntil in the document, Unix seconds.
    pub valid_until: Option<i64>,
    /// Certificates that could not be read.
    pub unreadable: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlPosture {
    pub url: String,
    pub metadata: Option<SamlMetadata>,
    pub errors: Vec<String>,
}

/// Fetch and read metadata from an https URL.
pub async fn saml_posture(policy: &Policy, url: &str) -> SamlPosture {
    let mut out = SamlPosture {
        url: url.to_owned(),
        metadata: None,
        errors: Vec::new(),
    };
    let mut p = policy.clone();
    p.allow_plain_http = false;
    p.max_redirects = 3;
    p.max_body_bytes = BODY_MAX_BYTES;
    p.request_timeout = TIMEOUT;
    let body = match HttpClient::new(p) {
        Err(e) => Err(e.to_string()),
        Ok(c) => match c
            .fetch(
                url,
                &[("accept", "application/samlmetadata+xml, application/xml")],
            )
            .await
        {
            Err(e) => Err(format!("{url} could not be fetched: {e}")),
            Ok(r) if !r.status.is_success() => Err(format!("{url} answered HTTP {}", r.status.as_u16())),
            Ok(r) => Ok(r.body),
        },
    };
    match body.and_then(|b| parse_metadata(&b)) {
        Ok(m) => out.metadata = Some(m),
        Err(e) => out.errors.push(e),
    }
    out
}

fn attr(e: &BytesStart<'_>, name: &str) -> Option<String> {
    e.try_get_attribute(name).ok().flatten().and_then(|a| {
        a.normalized_value(XmlVersion::Implicit1_0)
            .ok()
            .map(|v| v.trim().to_owned())
    })
}

fn is_role(local: &str) -> bool {
    local.ends_with("Descriptor")
        && !matches!(local, "EntityDescriptor" | "EntitiesDescriptor" | "KeyDescriptor")
}

/// Parse SAML 2.0 metadata: one EntityDescriptor or an EntitiesDescriptor.
pub fn parse_metadata(body: &[u8]) -> Result<SamlMetadata, String> {
    let text = std::str::from_utf8(body).map_err(|_| "the metadata is not UTF-8".to_owned())?;
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);
    let mut out = SamlMetadata::default();
    let mut stack: Vec<String> = Vec::new();
    let mut entity = String::new();
    let mut role = String::new();
    let mut purpose: Option<String> = None;
    let mut cert_text: Option<String> = None;
    let mut saw_root = false;
    // Set once the root element has closed: only comments and processing
    // instructions may follow it.
    let mut root_closed = false;
    loop {
        let ev = reader
            .read_event()
            .map_err(|e| format!("the metadata is not well-formed XML: {e}"))?;
        match ev {
            Event::DocType(_) => {
                return Err("the metadata has a document type declaration, which is refused".to_owned());
            }
            Event::Start(ref e) | Event::Empty(ref e) => {
                if root_closed {
                    return Err(AFTER_ROOT.to_owned());
                }
                let local = e.local_name().as_ref().to_owned();
                if !saw_root {
                    if !matches!(local.as_str(), "EntityDescriptor" | "EntitiesDescriptor") {
                        return Err("the document is not SAML metadata".to_owned());
                    }
                    saw_root = true;
                }
                match local.as_str() {
                    "EntityDescriptor" | "EntitiesDescriptor" => {
                        if let Some(t) = attr(e, "validUntil").as_deref().and_then(parse_datetime) {
                            out.valid_until = Some(out.valid_until.map_or(t, |v| v.min(t)));
                        }
                        if local == "EntityDescriptor" {
                            entity = attr(e, "entityID").unwrap_or_else(|| "no entityID".to_owned());
                            if out.entities.len() >= ENTITIES_MAX {
                                return Err(format!("the metadata has more than {ENTITIES_MAX} entities"));
                            }
                            out.entities.push(entity.clone());
                        }
                    }
                    "KeyDescriptor" => purpose = attr(e, "use"),
                    "X509Certificate" if stack.iter().any(|n| n == "KeyDescriptor") => {
                        cert_text = Some(String::new());
                    }
                    "SignatureMethod" if !stack.iter().any(|n| n == "KeyDescriptor") => {
                        if let Some(a) = attr(e, "Algorithm") {
                            out.signature_methods.push(a);
                        }
                    }
                    "DigestMethod" if stack.iter().any(|n| n == "SignedInfo") => {
                        if let Some(a) = attr(e, "Algorithm") {
                            out.digest_methods.push(a);
                        }
                    }
                    l if is_role(l) => role = l.to_owned(),
                    _ => {}
                }
                if matches!(ev, Event::Start(_)) {
                    if stack.len() >= DEPTH_MAX {
                        return Err(format!("the metadata nests deeper than {DEPTH_MAX} elements"));
                    }
                    stack.push(local);
                } else if stack.is_empty() {
                    root_closed = true;
                }
            }
            Event::Text(_) | Event::CData(_) if root_closed => {
                return Err(AFTER_ROOT.to_owned());
            }
            Event::Text(t) => {
                if let Some(c) = cert_text.as_mut() {
                    c.push_str(&t.into_inner());
                }
            }
            Event::CData(t) => {
                if let Some(c) = cert_text.as_mut() {
                    c.push_str(&t.into_inner());
                }
            }
            Event::End(e) => {
                let local = e.local_name().as_ref().to_owned();
                if local == "X509Certificate"
                    && let Some(b64) = cert_text.take()
                {
                    if out.keys.len() >= KEYS_MAX {
                        return Err(format!("the metadata has more than {KEYS_MAX} certificates"));
                    }
                    push_key(&mut out, &entity, &role, purpose.as_deref(), &b64);
                }
                if local == "KeyDescriptor" {
                    purpose = None;
                }
                stack.pop();
                root_closed = stack.is_empty();
            }
            Event::Eof => {
                if let Some(open) = stack.last() {
                    return Err(format!("the metadata ends inside <{open}>"));
                }
                break;
            }
            _ => {}
        }
    }
    if !saw_root {
        return Err("the document is empty".to_owned());
    }
    out.signature_methods.dedup();
    out.digest_methods.dedup();
    Ok(out)
}

fn push_key(out: &mut SamlMetadata, entity: &str, role: &str, purpose: Option<&str>, b64: &str) {
    let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    let label = || format!("{entity} {role}");
    let Ok(der) = STANDARD.decode(clean.as_bytes()) else {
        out.unreadable
            .push(format!("{}: the certificate is not base64", label()));
        return;
    };
    let Ok(c) = clarypt_tls::cert::summarise(&der) else {
        out.unreadable
            .push(format!("{}: the certificate does not parse", label()));
        return;
    };
    out.keys.push(SamlKey {
        entity_id: entity.to_owned(),
        role: if role.is_empty() {
            "no role".to_owned()
        } else {
            role.to_owned()
        },
        purpose: match purpose {
            Some(p @ ("signing" | "encryption")) => p.to_owned(),
            _ => "signing and encryption".to_owned(),
        },
        subject: c.subject,
        algorithm: c.key.algorithm,
        bits: c.key.bits,
        status: c.key.status,
        not_after: c.not_after,
        sha256: c.sha256,
        active_use: "unknown",
    });
}

/// Retired XML signature and digest algorithms (SHA-1 and MD5).
pub fn xmldsig_retired(uri: &str) -> bool {
    let u = uri.to_ascii_lowercase();
    u.ends_with("#rsa-sha1")
        || u.ends_with("#dsa-sha1")
        || u.ends_with("#ecdsa-sha1")
        || u.ends_with("#hmac-sha1")
        || u.ends_with("#sha1")
        || u.ends_with("#rsa-md5")
        || u.ends_with("#md5")
}

/// `xs:dateTime` to Unix seconds. No zone means UTC.
pub fn parse_datetime(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, time) = s.split_once('T')?;
    let mut d = date.splitn(3, '-');
    let y: i64 = d.next()?.parse().ok()?;
    let m: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    let (clock, offset) = match time.find(['Z', '+', '-']) {
        Some(i) => (&time[..i], &time[i..]),
        None => (time, ""),
    };
    let mut c = clock.splitn(3, ':');
    let hh: i64 = c.next()?.parse().ok()?;
    let mm: i64 = c.next()?.parse().ok()?;
    let ss: i64 = c.next()?.split('.').next()?.parse().ok()?;
    // Four-digit years only, so the arithmetic below cannot overflow on hostile input.
    if !(0..=9999).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=31).contains(&day)
        || hh > 23
        || mm > 59
        || ss > 60
    {
        return None;
    }
    let off = match offset {
        "" | "Z" => 0,
        o => {
            let sign = if o.starts_with('-') { -1 } else { 1 };
            let (oh, om) = o[1..].split_once(':')?;
            let (oh, om) = (oh.parse::<i64>().ok()?, om.parse::<i64>().ok()?);
            if !(0..=14).contains(&oh) || !(0..=59).contains(&om) {
                return None;
            }
            sign * (oh * 3600 + om * 60)
        }
    };
    // Days from civil (Howard Hinnant).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss - off)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datetimes_parse_to_unix_seconds() {
        assert_eq!(parse_datetime("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_datetime("2026-12-05T00:00:00Z"), Some(1_796_428_800));
        assert_eq!(
            parse_datetime("2026-12-05T10:00:00.123+10:00"),
            Some(1_796_428_800)
        );
        assert_eq!(parse_datetime("2026-12-05T00:00:00"), Some(1_796_428_800));
        for bad in [
            "",
            "2026-12-05",
            "2026-13-01T00:00:00Z",
            "x-1-1T00:00:00Z",
            "2026-12-05T25:00:00Z",
            "99999999999999999-01-01T00:00:00Z",
            "2026-12-05T00:00:00+99999999999999:00",
        ] {
            assert_eq!(parse_datetime(bad), None, "{bad}");
        }
    }

    #[test]
    fn doctype_and_non_metadata_are_refused() {
        let bomb =
            br#"<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><EntityDescriptor entityID="&a;"/>"#;
        assert!(matches!(parse_metadata(bomb), Err(e) if e.contains("document type")));
        assert!(parse_metadata(b"<html/>").is_err());
        assert!(parse_metadata(b"").is_err());
        assert!(parse_metadata(b"<EntityDescriptor>").is_err());
        let deep = format!("<EntityDescriptor>{}", "<a>".repeat(100));
        assert!(parse_metadata(deep.as_bytes()).is_err());
    }

    #[test]
    fn only_comments_and_instructions_may_follow_the_root() {
        let after =
            |tail: &str| parse_metadata(format!("<EntityDescriptor entityID=\"a\"/>{tail}").as_bytes());
        for bad in ["<EntitiesDescriptor/>", "<x></x>", "text", "<![CDATA[x]]>"] {
            assert!(
                matches!(after(bad), Err(e) if e.contains("after its root")),
                "{bad}"
            );
        }
        let nested = parse_metadata(
            b"<EntitiesDescriptor><EntityDescriptor/></EntitiesDescriptor><EntityDescriptor/>",
        );
        assert!(matches!(nested, Err(e) if e.contains("after its root")));
        // A declaration's text inside a comment or instruction is not a declaration.
        for ok in ["", "<!-- <!DOCTYPE x> -->", "<?pi <!DOCTYPE x>?>"] {
            assert!(after(ok).is_ok(), "{ok}");
        }
        // Found by the fuzzer: a second root after instructions that hold "<!DOCTYPE".
        let found = b"<?.?><EntitiesDescriptor/>sDe<?<!DOCTYPE><?>I*&;<EntitiesDescriptor/>";
        assert!(parse_metadata(found).is_err());
    }

    /// A self-signed RSA-1024 test certificate, made for this fixture only.
    fn cert_b64() -> String {
        STANDARD.encode(include_bytes!("../testdata/saml-idp-rsa1024.der"))
    }

    #[test]
    fn metadata_keys_roles_and_signature_are_read() {
        let c = cert_b64();
        let xml = format!(
            r#"<?xml version="1.0"?>
<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" validUntil="2030-01-01T00:00:00Z">
  <ds:Signature><ds:SignedInfo>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>
    <ds:Reference><ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/></ds:Reference>
  </ds:SignedInfo></ds:Signature>
  <md:EntityDescriptor entityID="https://idp.example.test" validUntil="2026-01-01T00:00:00Z">
    <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
{c}
      </ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
      <md:KeyDescriptor><ds:KeyInfo><ds:X509Data><ds:X509Certificate><![CDATA[{c}]]></ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
      <md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>bm90IGEgY2VydA==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    </md:IDPSSODescriptor>
  </md:EntityDescriptor>
</md:EntitiesDescriptor>"#
        );
        let m = parse_metadata(xml.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.entities, ["https://idp.example.test"]);
        assert_eq!(m.keys.len(), 2);
        assert_eq!(
            m.keys[0].label(),
            "https://idp.example.test IDPSSODescriptor (signing): RSA-1024"
        );
        assert_eq!(m.keys[1].purpose, "signing and encryption");
        assert_eq!(m.keys[0].status, QuantumStatus::ClassicallyBroken);
        assert_eq!(m.unreadable.len(), 1);
        assert_eq!(
            m.signature_methods,
            ["http://www.w3.org/2000/09/xmldsig#rsa-sha1"]
        );
        assert_eq!(m.digest_methods, ["http://www.w3.org/2000/09/xmldsig#sha1"]);
        // The earliest validUntil wins.
        assert_eq!(m.valid_until, parse_datetime("2026-01-01T00:00:00Z"));
    }

    #[test]
    fn retired_xml_algorithms() {
        assert!(xmldsig_retired("http://www.w3.org/2000/09/xmldsig#rsa-sha1"));
        assert!(xmldsig_retired("http://www.w3.org/2000/09/xmldsig#sha1"));
        assert!(!xmldsig_retired(
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
        ));
        assert!(!xmldsig_retired("http://www.w3.org/2001/04/xmlenc#sha256"));
    }
}
