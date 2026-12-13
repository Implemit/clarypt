//! Infrastructure-as-Code cryptography and TLS policy scanner.
//!
//! Parses Terraform (`.tf`), CloudFormation (`.yaml`/`.yml`/`.json`), Kubernetes
//! Ingress / Gateway manifests, and reverse-proxy configs (`nginx.conf`,
//! `haproxy.cfg`, `Caddyfile`) statically, returning structured findings with
//! optional one-line edits for automated fix PRs.

use std::borrow::Cow;
use std::path::Path;

use clarypt_core::Severity;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IacKind {
    Terraform,
    CloudFormation,
    Kubernetes,
    ProxyConfig,
}

impl IacKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Terraform => "terraform",
            Self::CloudFormation => "cloudformation",
            Self::Kubernetes => "kubernetes",
            Self::ProxyConfig => "proxy_config",
        }
    }
}

/// Lines of unchanged context on each side of an edit, as `git diff` writes.
const CONTEXT: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IacFix {
    pub kind: Cow<'static, str>,
    pub line: usize,
    pub old: String,
    pub new: String,
    /// Up to three unchanged lines before `line`, for the patch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_before: Vec<String>,
    /// Up to three unchanged lines after `line`, for the patch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_after: Vec<String>,
    /// The last line of the hunk is the file's last line and has no newline.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_newline_at_end: bool,
}

impl IacFix {
    /// Unified diff patch with context lines, for display and `git apply`.
    pub fn patch(&self, path: &str) -> String {
        use std::fmt::Write;
        const NO_NEWLINE: &str = "\\ No newline at end of file\n";
        let start = self.line.saturating_sub(self.context_before.len()).max(1);
        let n = self.context_before.len() + 1 + self.context_after.len();
        let mut out = format!("--- a/{path}\n+++ b/{path}\n@@ -{start},{n} +{start},{n} @@\n");
        for l in &self.context_before {
            let _ = writeln!(out, " {l}");
        }
        let edit_is_last = self.context_after.is_empty() && self.no_newline_at_end;
        let _ = writeln!(out, "-{}", self.old);
        if edit_is_last {
            out.push_str(NO_NEWLINE);
        }
        let _ = writeln!(out, "+{}", self.new);
        if edit_is_last {
            out.push_str(NO_NEWLINE);
        }
        for l in &self.context_after {
            let _ = writeln!(out, " {l}");
        }
        if !self.context_after.is_empty() && self.no_newline_at_end {
            out.push_str(NO_NEWLINE);
        }
        out
    }
}

/// Fill in each fix's context lines from the file it was found in.
fn add_context(text: &str, findings: &mut [IacFinding]) {
    let lines: Vec<&str> = text.lines().collect();
    let ends_without_newline = !text.is_empty() && !text.ends_with('\n');
    for f in findings {
        let Some(fix) = f.fix.as_mut() else { continue };
        let idx = fix.line.saturating_sub(1);
        if idx >= lines.len() {
            continue;
        }
        let from = idx.saturating_sub(CONTEXT);
        let to = (idx + 1 + CONTEXT).min(lines.len());
        fix.context_before = lines[from..idx].iter().map(|l| (*l).to_owned()).collect();
        fix.context_after = lines[idx + 1..to].iter().map(|l| (*l).to_owned()).collect();
        fix.no_newline_at_end = ends_without_newline && to == lines.len();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IacFinding {
    pub rule: Cow<'static, str>,
    pub control: Cow<'static, str>,
    pub severity: Severity,
    pub kind: IacKind,
    pub path: String,
    pub line: usize,
    pub message: String,
    pub current: String,
    pub recommended: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<IacFix>,
}

/// Fast path pre-filter so non-IaC source/binary files are skipped without extra checks.
pub fn maybe_iac_path(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if matches!(
        ext.as_deref(),
        Some("tf" | "yaml" | "yml" | "json" | "conf" | "cfg")
    ) {
        return true;
    }
    path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        n.eq_ignore_ascii_case("Caddyfile") || n.to_ascii_lowercase().starts_with("caddyfile.")
    })
}

/// Classify a candidate file by extension and content markers.
pub fn detect_kind(path: &Path, text: &str) -> Option<IacKind> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    match ext.as_deref() {
        Some("tf") => Some(IacKind::Terraform),
        Some("conf") => text.contains("ssl_protocols").then_some(IacKind::ProxyConfig),
        Some("cfg") => {
            (name.contains("haproxy") || text.contains("ssl-default-bind") || text.contains("ssl-min-ver"))
                .then_some(IacKind::ProxyConfig)
        }
        Some("yaml" | "yml" | "json") => {
            if text.contains("AWSTemplateFormatVersion") || text.contains("AWS::") {
                Some(IacKind::CloudFormation)
            } else if text.contains("kind:")
                && (text.contains("Ingress") || text.contains("TLSOption") || text.contains("Gateway"))
            {
                Some(IacKind::Kubernetes)
            } else {
                None
            }
        }
        _ => (name == "caddyfile" || name.starts_with("caddyfile.")).then_some(IacKind::ProxyConfig),
    }
}

fn replace_value_fix(line_no: usize, raw_line: &str, old_val: &str, new_val: &str) -> Option<IacFix> {
    if !raw_line.contains(old_val) {
        return None;
    }
    Some(IacFix {
        kind: Cow::Borrowed("edit"),
        line: line_no,
        old: raw_line.to_owned(),
        new: raw_line.replacen(old_val, new_val, 1),
        context_before: Vec::new(),
        context_after: Vec::new(),
        no_newline_at_end: false,
    })
}

fn strip_quotes(s: &str) -> &str {
    s.trim().trim_matches(|c| c == '"' || c == '\'' || c == ',')
}

fn has_legacy_tls_token(val: &str) -> bool {
    val.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\''))
        .any(|tok| {
            matches!(
                tok,
                "SSLv2"
                    | "SSLv3"
                    | "TLSv1"
                    | "TLSv1.0"
                    | "TLSv1.1"
                    | "TLS1_0"
                    | "TLS1_1"
                    | "TLSv1_0"
                    | "TLSv1_1"
            )
        })
}

const ELB_PQ_RECOMMENDED: &str = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09";

/// An ELB security policy that still allows TLS 1.0 or 1.1.
fn elb_policy_allows_legacy(policy: &str) -> bool {
    [
        "ELBSecurityPolicy-2015-",
        "ELBSecurityPolicy-2016-",
        "TLS-1-0-",
        "TLS-1-1-",
        "FS-2018-",
        "FS-1-1-",
        "TLS13-1-0-",
        "TLS13-1-1-",
    ]
    .iter()
    .any(|p| policy.contains(p))
}

/// What an ELB `ssl_policy` / `SslPolicy` value proves: legacy protocols
/// (wrong today), or TLS 1.2+ without post-quantum key exchange.
fn elb_policy_finding(
    rule_prefix: &'static str,
    kind: IacKind,
    path: &str,
    line_no: usize,
    raw: &str,
    val: &str,
) -> Option<IacFinding> {
    if !val.starts_with("ELBSecurityPolicy-") {
        return None;
    }
    let legacy = elb_policy_allows_legacy(val);
    let pq = val.contains("-PQ-");
    let (rule, control, severity, message) = if legacy {
        (
            if rule_prefix == "tf" {
                "tf-elb-legacy-protocol"
            } else {
                "cfn-elb-legacy-protocol"
            },
            "iac.tls.legacy-protocol",
            Severity::High,
            format!("Load balancer TLS policy {val} allows deprecated TLS 1.0 or 1.1."),
        )
    } else if !pq {
        (
            if rule_prefix == "tf" {
                "tf-elb-no-pq"
            } else {
                "cfn-elb-no-pq"
            },
            "iac.tls.no-pq",
            Severity::Medium,
            format!("Load balancer TLS policy {val} lacks post-quantum key exchange."),
        )
    } else {
        return None;
    };
    Some(IacFinding {
        rule: Cow::Borrowed(rule),
        control: Cow::Borrowed(control),
        severity,
        kind,
        path: path.to_owned(),
        line: line_no,
        message,
        current: val.to_owned(),
        recommended: ELB_PQ_RECOMMENDED.to_owned(),
        fix: replace_value_fix(line_no, raw, val, ELB_PQ_RECOMMENDED),
    })
}
const CLOUDFRONT_RECOMMENDED: &str = "TLSv1.2_2021";

fn scan_terraform(path: &str, text: &str) -> Vec<IacFinding> {
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.trim();
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs
            .split('#')
            .next()
            .unwrap_or(rhs)
            .split("//")
            .next()
            .map(strip_quotes)
            .unwrap_or("");
        if val.is_empty() {
            continue;
        }

        if key == "ssl_policy" && val.starts_with("ELBSecurityPolicy-") {
            out.extend(elb_policy_finding(
                "tf",
                IacKind::Terraform,
                path,
                line_no,
                raw,
                val,
            ));
        } else if key == "minimum_protocol_version"
            && matches!(val, "SSLv3" | "TLSv1" | "TLSv1_2016" | "TLSv1.1_2016")
        {
            out.push(IacFinding {
                rule: Cow::Borrowed("tf-cloudfront-legacy-tls"),
                control: Cow::Borrowed("iac.tls.legacy-protocol"),
                severity: Severity::High,
                kind: IacKind::Terraform,
                path: path.to_owned(),
                line: line_no,
                message: format!("CloudFront minimum_protocol_version {val} allows deprecated TLS."),
                current: val.to_owned(),
                recommended: CLOUDFRONT_RECOMMENDED.to_owned(),
                fix: replace_value_fix(line_no, raw, val, CLOUDFRONT_RECOMMENDED),
            });
        } else if key == "min_tls_version"
            && let Some(rec) = match val {
                "TLS1_0" | "TLS1_1" => Some("TLS1_2"),
                "TLSv1_0" | "TLSv1_1" => Some("TLSv1_2"),
                "TLS_1_0" | "TLS_1_1" => Some("TLS_1_2"),
                _ => None,
            }
        {
            out.push(IacFinding {
                rule: Cow::Borrowed("tf-min-tls-legacy"),
                control: Cow::Borrowed("iac.tls.legacy-protocol"),
                severity: Severity::High,
                kind: IacKind::Terraform,
                path: path.to_owned(),
                line: line_no,
                message: format!("Resource sets min_tls_version to deprecated {val}."),
                current: val.to_owned(),
                recommended: rec.to_owned(),
                fix: replace_value_fix(line_no, raw, val, rec),
            });
        } else if matches!(key, "customer_master_key_spec" | "key_spec" | "key_algorithm") {
            if val == "RSA_1024" {
                out.push(IacFinding {
                    rule: Cow::Borrowed("tf-key-weak"),
                    control: Cow::Borrowed("iac.key.weak"),
                    severity: Severity::High,
                    kind: IacKind::Terraform,
                    path: path.to_owned(),
                    line: line_no,
                    message: "Key specification uses weak 1024-bit RSA.".to_owned(),
                    current: val.to_owned(),
                    recommended: "RSA_2048".to_owned(),
                    fix: replace_value_fix(line_no, raw, val, "RSA_2048"),
                });
            } else if matches!(
                val,
                "RSA_2048" | "RSA_3072" | "RSA_4096" | "ECC_NIST_P256" | "ECC_NIST_P384"
            ) {
                out.push(IacFinding {
                    rule: Cow::Borrowed("tf-key-quantum-vulnerable"),
                    control: Cow::Borrowed("iac.key.quantum-vulnerable"),
                    severity: Severity::Medium,
                    kind: IacKind::Terraform,
                    path: path.to_owned(),
                    line: line_no,
                    message: format!("Provisioned key {val} is quantum-vulnerable."),
                    current: val.to_owned(),
                    recommended: "ML_DSA_65 or SYMMETRIC_DEFAULT".to_owned(),
                    fix: None,
                });
            }
        }
    }
    out
}

fn scan_cloudformation(path: &str, text: &str) -> Vec<IacFinding> {
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let key = strip_quotes(lhs);
        let val = rhs.split('#').next().map(strip_quotes).unwrap_or("");
        if val.is_empty() {
            continue;
        }

        if key == "SslPolicy" && val.starts_with("ELBSecurityPolicy-") {
            out.extend(elb_policy_finding(
                "cfn",
                IacKind::CloudFormation,
                path,
                line_no,
                raw,
                val,
            ));
        } else if key == "MinimumProtocolVersion"
            && matches!(val, "SSLv3" | "TLSv1" | "TLSv1_2016" | "TLSv1.1_2016")
        {
            out.push(IacFinding {
                rule: Cow::Borrowed("cfn-cloudfront-legacy-tls"),
                control: Cow::Borrowed("iac.tls.legacy-protocol"),
                severity: Severity::High,
                kind: IacKind::CloudFormation,
                path: path.to_owned(),
                line: line_no,
                message: format!("CloudFormation MinimumProtocolVersion {val} allows deprecated TLS."),
                current: val.to_owned(),
                recommended: CLOUDFRONT_RECOMMENDED.to_owned(),
                fix: replace_value_fix(line_no, raw, val, CLOUDFRONT_RECOMMENDED),
            });
        } else if key == "KeySpec" {
            if val == "RSA_1024" {
                out.push(IacFinding {
                    rule: Cow::Borrowed("cfn-key-weak"),
                    control: Cow::Borrowed("iac.key.weak"),
                    severity: Severity::High,
                    kind: IacKind::CloudFormation,
                    path: path.to_owned(),
                    line: line_no,
                    message: "CloudFormation KeySpec uses weak 1024-bit RSA.".to_owned(),
                    current: val.to_owned(),
                    recommended: "RSA_2048".to_owned(),
                    fix: replace_value_fix(line_no, raw, val, "RSA_2048"),
                });
            } else if matches!(
                val,
                "RSA_2048" | "RSA_3072" | "RSA_4096" | "ECC_NIST_P256" | "ECC_NIST_P384"
            ) {
                out.push(IacFinding {
                    rule: Cow::Borrowed("cfn-key-quantum-vulnerable"),
                    control: Cow::Borrowed("iac.key.quantum-vulnerable"),
                    severity: Severity::Medium,
                    kind: IacKind::CloudFormation,
                    path: path.to_owned(),
                    line: line_no,
                    message: format!("CloudFormation KeySpec {val} is quantum-vulnerable."),
                    current: val.to_owned(),
                    recommended: "ML_DSA_65 or SYMMETRIC_DEFAULT".to_owned(),
                    fix: None,
                });
            }
        }
    }
    out
}

fn scan_kubernetes(path: &str, text: &str) -> Vec<IacFinding> {
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let key = strip_quotes(lhs);
        let val = strip_quotes(rhs);
        if key == "nginx.ingress.kubernetes.io/ssl-protocols" && has_legacy_tls_token(val) {
            out.push(IacFinding {
                rule: Cow::Borrowed("k8s-ingress-legacy-tls"),
                control: Cow::Borrowed("iac.tls.legacy-protocol"),
                severity: Severity::High,
                kind: IacKind::Kubernetes,
                path: path.to_owned(),
                line: line_no,
                message: format!("Kubernetes Ingress allows deprecated TLS protocols: {val}."),
                current: val.to_owned(),
                recommended: "TLSv1.2 TLSv1.3".to_owned(),
                fix: replace_value_fix(line_no, raw, val, "TLSv1.2 TLSv1.3"),
            });
        } else if key == "minVersion" && matches!(val, "VersionTLS10" | "VersionTLS11") {
            out.push(IacFinding {
                rule: Cow::Borrowed("k8s-tls-min-version"),
                control: Cow::Borrowed("iac.tls.legacy-protocol"),
                severity: Severity::High,
                kind: IacKind::Kubernetes,
                path: path.to_owned(),
                line: line_no,
                message: format!("Kubernetes TLSOption sets minVersion to deprecated {val}."),
                current: val.to_owned(),
                recommended: "VersionTLS12".to_owned(),
                fix: replace_value_fix(line_no, raw, val, "VersionTLS12"),
            });
        }
    }
    out
}

fn scan_proxy(path: &str, text: &str) -> Vec<IacFinding> {
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("ssl_protocols") {
            let val = rest.trim().trim_end_matches(';').trim();
            if !val.is_empty() && has_legacy_tls_token(val) {
                out.push(IacFinding {
                    rule: Cow::Borrowed("proxy-nginx-legacy-tls"),
                    control: Cow::Borrowed("iac.tls.legacy-protocol"),
                    severity: Severity::High,
                    kind: IacKind::ProxyConfig,
                    path: path.to_owned(),
                    line: line_no,
                    message: format!("NGINX ssl_protocols allows deprecated TLS: {val}."),
                    current: val.to_owned(),
                    recommended: "TLSv1.2 TLSv1.3".to_owned(),
                    fix: replace_value_fix(line_no, raw, val, "TLSv1.2 TLSv1.3"),
                });
            }
        } else if trimmed.contains("ssl-min-ver") && has_legacy_tls_token(trimmed) {
            let old = if trimmed.contains("TLSv1.1") {
                "TLSv1.1"
            } else if trimmed.contains("TLSv1.0") {
                "TLSv1.0"
            } else {
                "TLSv1"
            };
            out.push(IacFinding {
                rule: Cow::Borrowed("proxy-haproxy-legacy-tls"),
                control: Cow::Borrowed("iac.tls.legacy-protocol"),
                severity: Severity::High,
                kind: IacKind::ProxyConfig,
                path: path.to_owned(),
                line: line_no,
                message: format!("HAProxy sets minimum TLS version to deprecated {old}."),
                current: old.to_owned(),
                recommended: "TLSv1.2".to_owned(),
                fix: replace_value_fix(line_no, raw, old, "TLSv1.2"),
            });
        }
    }
    out
}

/// Scan an IaC or reverse-proxy config file of known `kind`.
pub fn scan_file(kind: IacKind, path: &str, text: &str) -> Vec<IacFinding> {
    let mut out = match kind {
        IacKind::Terraform => scan_terraform(path, text),
        IacKind::CloudFormation => scan_cloudformation(path, text),
        IacKind::Kubernetes => scan_kubernetes(path, text),
        IacKind::ProxyConfig => scan_proxy(path, text),
    };
    add_context(text, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_terraform_tls_and_keys_with_one_line_fixes() {
        let tf = r#"
resource "aws_lb_listener" "https" {
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1.1_2016"
  }
}
resource "aws_kms_key" "sign" {
  customer_master_key_spec = "RSA_2048"
}
"#;
        let findings = scan_file(IacKind::Terraform, "infra/main.tf", tf);
        assert_eq!(findings.len(), 3);
        // ELBSecurityPolicy-2016-08 allows TLS 1.0: a legacy protocol.
        assert_eq!(findings[0].control, "iac.tls.legacy-protocol");
        let fix = findings[0].fix.as_ref().unwrap_or_else(|| panic!("fix"));
        assert!(fix.new.contains("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"));
        assert_eq!(
            fix.patch("infra/main.tf"),
            "--- a/infra/main.tf\n+++ b/infra/main.tf\n@@ -1,6 +1,6 @@\n \n resource \"aws_lb_listener\" \"https\" {\n-  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n+  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"\n }\n resource \"aws_cloudfront_distribution\" \"cdn\" {\n   viewer_certificate {\n"
        );
        assert_eq!(findings[1].control, "iac.tls.legacy-protocol");
        assert_eq!(findings[1].recommended, "TLSv1.2_2021");
        assert_eq!(findings[2].control, "iac.key.quantum-vulnerable");
        assert!(findings[2].fix.is_none());
    }

    #[test]
    fn scans_cfn_k8s_and_proxy_configs() {
        let cfn = "AWSTemplateFormatVersion: '2010-09-09'\nProperties:\n  SslPolicy: ELBSecurityPolicy-TLS-1-2-2017-01\n";
        let path = Path::new("template.yaml");
        assert_eq!(detect_kind(path, cfn), Some(IacKind::CloudFormation));
        let cfn_hits = scan_file(IacKind::CloudFormation, "template.yaml", cfn);
        assert_eq!(cfn_hits.len(), 1);
        // TLS 1.2 only, without post-quantum key exchange: not legacy.
        assert_eq!(cfn_hits[0].control, "iac.tls.no-pq");
        assert_eq!(cfn_hits[0].severity, Severity::Medium);
        assert_eq!(cfn_hits[0].recommended, ELB_PQ_RECOMMENDED);

        let k8s = "kind: Ingress\nmetadata:\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-protocols: \"TLSv1 TLSv1.1 TLSv1.2\"\n";
        assert_eq!(
            detect_kind(Path::new("ingress.yaml"), k8s),
            Some(IacKind::Kubernetes)
        );
        let k8s_hits = scan_file(IacKind::Kubernetes, "ingress.yaml", k8s);
        assert_eq!(k8s_hits.len(), 1);
        assert_eq!(k8s_hits[0].recommended, "TLSv1.2 TLSv1.3");

        let nginx = "server {\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n}\n";
        assert_eq!(
            detect_kind(Path::new("nginx.conf"), nginx),
            Some(IacKind::ProxyConfig)
        );
        let proxy_hits = scan_file(IacKind::ProxyConfig, "nginx.conf", nginx);
        assert_eq!(proxy_hits.len(), 1);
        let patch = proxy_hits[0]
            .fix
            .as_ref()
            .map(|f| f.patch("nginx.conf"))
            .unwrap_or_default();
        assert!(patch.contains("@@ -1,3 +1,3 @@\n server {\n-"), "{patch}");
        assert!(
            proxy_hits[0]
                .fix
                .as_ref()
                .is_some_and(|f| f.new.contains("TLSv1.2 TLSv1.3;"))
        );
    }

    #[test]
    fn elb_policies_split_legacy_from_no_pq() {
        let one = |policy: &str| {
            let tf = format!("ssl_policy = \"{policy}\"\n");
            scan_file(IacKind::Terraform, "lb.tf", &tf)
                .into_iter()
                .map(|f| f.control.into_owned())
                .collect::<Vec<_>>()
        };
        for legacy in [
            "ELBSecurityPolicy-2016-08",
            "ELBSecurityPolicy-TLS-1-1-2017-01",
            "ELBSecurityPolicy-FS-2018-06",
            "ELBSecurityPolicy-TLS13-1-0-2021-06",
        ] {
            assert_eq!(one(legacy), vec!["iac.tls.legacy-protocol"], "{legacy}");
        }
        for no_pq in [
            "ELBSecurityPolicy-TLS13-1-2-2021-06",
            "ELBSecurityPolicy-TLS13-1-3-2021-06",
            "ELBSecurityPolicy-FS-1-2-Res-2020-10",
        ] {
            assert_eq!(one(no_pq), vec!["iac.tls.no-pq"], "{no_pq}");
        }
        assert!(one("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09").is_empty());
    }

    #[test]
    fn patch_marks_a_last_line_without_newline() {
        let text = "a\nssl_protocols TLSv1 TLSv1.2;";
        let hits = scan_file(IacKind::ProxyConfig, "x.conf", text);
        let patch = hits[0]
            .fix
            .as_ref()
            .map(|f| f.patch("x.conf"))
            .unwrap_or_default();
        assert!(
            patch.ends_with("+ssl_protocols TLSv1.2 TLSv1.3;\n\\ No newline at end of file\n"),
            "{patch}"
        );
    }
}
