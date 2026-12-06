//! HTTP Strict Transport Security (RFC 6797).
//!
//! One GET of `https://host/` with redirects off: a redirect's own
//! Strict-Transport-Security header counts for the host that sent it. Only the
//! first header is read (§8.1), and a header browsers would ignore is reported
//! as invalid, not as set.

use std::net::IpAddr;
use std::time::Duration;

use clarypt_egress::{HttpClient, Policy};
use serde::Serialize;

/// One year, the floor for preload lists and the usual guidance.
pub const HSTS_MIN_MAX_AGE: u64 = 31_536_000;
const HEADER_MAX_BYTES: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HstsPolicy {
    pub max_age: u64,
    pub include_subdomains: bool,
    pub preload: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum HstsResult {
    Set {
        policy: HstsPolicy,
    },
    /// `max-age=0`: browsers delete any HSTS they hold for the host.
    Off,
    Missing,
    Invalid {
        reason: String,
    },
    /// No response was read, or HSTS does not apply. Never a pass.
    NotChecked {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HstsCheck {
    pub host: String,
    pub url: String,
    pub status: Option<u16>,
    /// The first Strict-Transport-Security header as sent.
    pub header: Option<String>,
    #[serde(flatten)]
    pub result: HstsResult,
}

/// Fetch `https://host[:port]/` once and read its HSTS header.
pub async fn check_hsts(policy: &Policy, host: &str, port: u16) -> HstsCheck {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let authority = if bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
        format!("[{bare}]")
    } else {
        bare.to_owned()
    };
    let url = match port {
        443 => format!("https://{authority}/"),
        p => format!("https://{authority}:{p}/"),
    };
    let mut out = HstsCheck {
        host: bare.to_owned(),
        url: url.clone(),
        status: None,
        header: None,
        result: HstsResult::Missing,
    };
    if bare.parse::<IpAddr>().is_ok() {
        out.result = HstsResult::NotChecked {
            reason: "HSTS does not apply to IP addresses".to_owned(),
        };
        return out;
    }
    let mut p = policy.clone();
    p.allow_plain_http = false;
    p.max_redirects = 0;
    p.request_timeout = TIMEOUT;
    let client = match HttpClient::new(p) {
        Ok(c) => c,
        Err(e) => {
            out.result = HstsResult::NotChecked {
                reason: e.to_string(),
            };
            return out;
        }
    };
    let r = match client.fetch_headers(&url).await {
        Ok(r) => r,
        Err(e) => {
            // Includes certificate errors: browsers ignore HSTS sent over them.
            out.result = HstsResult::NotChecked {
                reason: format!("{url} could not be fetched: {e}"),
            };
            return out;
        }
    };
    out.status = Some(r.status.as_u16());
    let Some(value) = r.headers.get("strict-transport-security") else {
        return out;
    };
    let text = String::from_utf8_lossy(value.as_bytes()).into_owned();
    out.result = if text.len() > HEADER_MAX_BYTES {
        HstsResult::Invalid {
            reason: format!("the header is over {HEADER_MAX_BYTES} bytes"),
        }
    } else {
        match parse_hsts(&text) {
            Ok(policy) if policy.max_age == 0 => HstsResult::Off,
            Ok(policy) => HstsResult::Set { policy },
            Err(reason) => HstsResult::Invalid { reason },
        }
    };
    out.header = Some(text.chars().take(HEADER_MAX_BYTES).collect());
    out
}

/// Parse a Strict-Transport-Security value (RFC 6797 §6.1). Directive names are
/// case-insensitive, values may be quoted, each directive may appear once,
/// `max-age` is required and unknown directives are ignored.
pub fn parse_hsts(value: &str) -> Result<HstsPolicy, String> {
    let mut max_age: Option<u64> = None;
    let mut include_subdomains = false;
    let mut preload = false;
    let mut seen: Vec<String> = Vec::new();
    for raw in split_directives(value)? {
        let d = raw.trim_matches(|c| c == ' ' || c == '\t');
        if d.is_empty() {
            continue;
        }
        let (name, val) = match d.split_once('=') {
            Some((n, v)) => (
                n.trim_matches(|c| c == ' ' || c == '\t'),
                Some(v.trim_matches(|c| c == ' ' || c == '\t')),
            ),
            None => (d, None),
        };
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(format!("\"{name}\" is not a directive name"));
        }
        let lower = name.to_ascii_lowercase();
        if seen.contains(&lower) {
            return Err(format!("{lower} appears more than once"));
        }
        seen.push(lower.clone());
        let val = val.map(unquote).transpose()?;
        match lower.as_str() {
            "max-age" => {
                let v = val.ok_or_else(|| "max-age has no value".to_owned())?;
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("max-age \"{v}\" is not a whole number"));
                }
                // Very large values are capped, as browsers do.
                max_age = Some(v.parse::<u64>().unwrap_or(u64::MAX));
            }
            "includesubdomains" => {
                if val.is_some() {
                    return Err("includeSubDomains takes no value".to_owned());
                }
                include_subdomains = true;
            }
            "preload" => preload = true,
            _ => {}
        }
    }
    let max_age = max_age.ok_or_else(|| "max-age is missing".to_owned())?;
    Ok(HstsPolicy {
        max_age,
        include_subdomains,
        preload,
    })
}

/// Split on `;` outside quoted strings.
fn split_directives(value: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (i, c) in value.char_indices() {
        if quoted {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => quoted = false,
                _ => {}
            }
        } else if c == '"' {
            quoted = true;
        } else if c == ';' {
            out.push(&value[start..i]);
            start = i + 1;
        }
    }
    if quoted {
        return Err("a quoted value is not closed".to_owned());
    }
    out.push(&value[start..]);
    Ok(out)
}

fn unquote(v: &str) -> Result<String, String> {
    if let Some(inner) = v.strip_prefix('"') {
        let inner = inner
            .strip_suffix('"')
            .ok_or_else(|| format!("{v} is not a closed quoted value"))?;
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => out.push(
                    chars
                        .next()
                        .ok_or_else(|| format!("{v} ends in a lone backslash"))?,
                ),
                '"' => return Err(format!("{v} has a quote inside it")),
                c => out.push(c),
            }
        }
        Ok(out)
    } else if v.bytes().all(is_tchar) {
        Ok(v.to_owned())
    } else {
        Err(format!("\"{v}\" is not a valid value"))
    }
}

/// RFC 9110 token characters.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// `31536000` -> `365 days`.
pub fn age_text(secs: u64) -> String {
    match secs {
        s if s >= 86_400 && s % 86_400 == 0 => format!("{} days", s / 86_400),
        s if s >= 86_400 => format!("{:.1} days", s as f64 / 86_400.0),
        s => format!("{s} seconds"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(v: &str) -> HstsPolicy {
        parse_hsts(v).unwrap_or_else(|e| panic!("{v}: {e}"))
    }

    #[test]
    fn common_headers_parse() {
        assert_eq!(
            ok("max-age=63072000; includeSubDomains; preload"),
            HstsPolicy {
                max_age: 63_072_000,
                include_subdomains: true,
                preload: true
            }
        );
        assert_eq!(ok("max-age=31536000").max_age, 31_536_000);
        assert_eq!(ok("MAX-AGE=\"300\" ; INCLUDESUBDOMAINS;").max_age, 300);
        assert!(ok(" includeSubDomains ;max-age=1").include_subdomains);
        // Unknown directives are ignored, quoted ones included.
        assert_eq!(ok("max-age=5; report-uri=\"https://x/;y\"").max_age, 5);
        assert_eq!(ok("max-age=0").max_age, 0);
        assert_eq!(ok("max-age=999999999999999999999999").max_age, u64::MAX);
    }

    #[test]
    fn headers_browsers_ignore_are_invalid() {
        for v in [
            "",
            "includeSubDomains",
            "max-age",
            "max-age=",
            "max-age=-1",
            "max-age=1.5",
            "max-age=10, max-age=20",
            "max-age=1; max-age=2",
            "max-age=1; includeSubDomains; includesubdomains",
            "max-age=1; includeSubDomains=yes",
            "max-age=\"1",
            "max-age=\"1\"x",
            "max age=1",
            "=1",
        ] {
            assert!(parse_hsts(v).is_err(), "{v:?} should be invalid");
        }
    }

    #[test]
    fn age_reads_plainly() {
        assert_eq!(age_text(31_536_000), "365 days");
        assert_eq!(age_text(86_400 * 3 / 2), "1.5 days");
        assert_eq!(age_text(300), "300 seconds");
    }
}
