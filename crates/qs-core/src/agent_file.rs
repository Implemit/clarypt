//! Results an agent writes to a file, for a machine that cannot reach the server.
//!
//! The file holds what the agent would have sent online: the same bodies, each with
//! the path it goes to. A person carries it to a machine with a browser and imports it
//! in Clarypt. The agent signs the file with a key it keeps on its machine, so the
//! server knows a later file comes from the same machine and was not changed on the
//! way. The first file also proves that the machine had one of the organisation's
//! set-up files, without carrying the secret inside it.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::agent::{Machine, Sweep, signing_message};
use crate::digest::hex;

/// What the `format` field of a results file says.
pub const FORMAT: &str = "clarypt-agent-results";
pub const VERSION: u32 = 1;
/// The path a results file is signed for. Nothing is sent to it.
pub const PATH_FILE: &str = "/v1/agent/file";
/// Folders of code and built programs on the agent's machine. Only sent in a file.
pub const PATH_FOLDERS: &str = "/v1/agent/folders";
/// The largest results file the server reads.
pub const FILE_MAX: usize = 32 * 1024 * 1024;

/// What an administrator downloads in Clarypt and carries to the machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupFile {
    /// The version of this file, 1.
    pub clarypt_setup: u32,
    /// The organisation the results are for.
    pub organisation: String,
    pub organisation_id: String,
    pub token: String,
    /// The private network to check, when one was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Sweep>,
    /// Folders of source code and built programs to check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code: Vec<String>,
}

/// One body the agent would have sent to `path`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub path: String,
    pub body: Value,
}

/// The private network a file's endpoint results come from, and how many answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Swept {
    pub targets: Vec<String>,
    pub ports: Vec<u16>,
    pub tried: usize,
    pub answered: usize,
}

/// What was found in the folders the set-up file lists.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Folders {
    /// Each folder's full path on the machine.
    pub folders: Vec<String>,
    /// The code scanner's result over all of them.
    pub code: Value,
    /// The built programs and archives in them, as the binary scanner read them.
    pub built: Value,
    /// Every built file was looked at.
    pub built_complete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentFile {
    pub format: String,
    pub version: u32,
    /// When the agent wrote the file, in milliseconds since 1970.
    pub made_at_ms: i64,
    /// The raw 32-byte Ed25519 public key, base64url without padding.
    pub public_key: String,
    pub machine: Machine,
    pub messages: Vec<Message>,
    /// Lowercase hex HMAC-SHA-256 of [`AgentFile::digest`], keyed with the SHA-256 of the
    /// set-up file's token.
    pub proof: String,
    /// Ed25519 signature over [`AgentFile::signed_message`], base64url without padding.
    pub signature: String,
}

impl AgentFile {
    /// SHA-256 over everything in the file but the proof and the signature. Spacing and
    /// the order of names do not change it, so a file that was opened and saved still reads.
    pub fn digest(&self) -> Result<[u8; 32], serde_json::Error> {
        let mut value = serde_json::to_value(self)?;
        if let Some(map) = value.as_object_mut() {
            map.remove("proof");
            map.remove("signature");
        }
        let mut hash = Sha256::new();
        canonical(&value, &mut |bytes| hash.update(bytes));
        Ok(hash.finalize().into())
    }

    /// The bytes the agent signs.
    pub fn signed_message(&self) -> Result<Vec<u8>, serde_json::Error> {
        let digest = hex(&self.digest()?);
        Ok(signing_message("FILE", PATH_FILE, self.made_at_ms, &digest))
    }

    /// The file's text: valid JSON with one message on each line, so a person can read
    /// what leaves the machine.
    pub fn text(&self) -> Result<String, serde_json::Error> {
        let mut head = serde_json::to_value(self)?;
        let messages = head
            .as_object_mut()
            .and_then(|m| m.remove("messages"))
            .unwrap_or_default();
        let mut lines = Vec::new();
        for m in messages.as_array().into_iter().flatten() {
            lines.push(serde_json::to_string(m)?);
        }
        let head = serde_json::to_string_pretty(&head)?;
        let head = head.trim_end().trim_end_matches('}').trim_end();
        Ok(format!(
            "{head},\n  \"messages\": [\n{}\n  ]\n}}\n",
            lines.join(",\n")
        ))
    }
}

/// Write JSON in one fixed form: names sorted, no spacing. The agent and the server are
/// built apart, so this does not lean on how either build of serde orders a map.
fn canonical(value: &Value, out: &mut impl FnMut(&[u8])) {
    match value {
        Value::Object(map) => {
            let mut names: Vec<&String> = map.keys().collect();
            names.sort_unstable();
            out(b"{");
            for (i, name) in names.into_iter().enumerate() {
                if i > 0 {
                    out(b",");
                }
                out(Value::String(name.clone()).to_string().as_bytes());
                out(b":");
                canonical(&map[name], out);
            }
            out(b"}");
        }
        Value::Array(items) => {
            out(b"[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out(b",");
                }
                canonical(item, out);
            }
            out(b"]");
        }
        other => out(other.to_string().as_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> AgentFile {
        AgentFile {
            format: FORMAT.into(),
            version: VERSION,
            made_at_ms: 1_766_700_000_000,
            public_key: "k".into(),
            machine: Machine {
                hostname: "plant-01".into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                version: "0.2.9".into(),
                auto_update: None,
                addresses: vec!["10.4.0.9".into()],
            },
            messages: vec![
                Message {
                    path: "/v1/agent/report".into(),
                    body: json!({ "b": [1, { "z": "é\n", "a": null }], "a": true }),
                },
                Message {
                    path: "/v1/agent/probe".into(),
                    body: json!({}),
                },
            ],
            proof: "p".into(),
            signature: "s".into(),
        }
    }

    #[test]
    fn the_digest_covers_the_contents_and_not_the_spacing() -> Result<(), Box<dyn std::error::Error>> {
        let file = sample();
        let digest = file.digest()?;
        let text = file.text()?;
        assert_eq!(text.lines().filter(|l| l.contains("\"path\"")).count(), 2);
        let back: AgentFile = serde_json::from_str(&text)?;
        assert_eq!(back.digest()?, digest);
        let pretty: AgentFile = serde_json::from_str(&serde_json::to_string_pretty(&file)?)?;
        assert_eq!(pretty.digest()?, digest);

        let mut signed = file.clone();
        signed.signature = "other".into();
        signed.proof = "other".into();
        assert_eq!(signed.digest()?, digest);
        let mut changed = file;
        changed.messages[1].body = json!({ "x": 1 });
        assert_ne!(changed.digest()?, digest);
        Ok(())
    }

    #[test]
    fn names_are_sorted_at_every_level() {
        let mut out = Vec::new();
        canonical(&json!({ "b": { "d": 1, "c": [2, "x"] }, "a": false }), &mut |b| {
            out.extend_from_slice(b);
        });
        assert_eq!(out, br#"{"a":false,"b":{"c":[2,"x"],"d":1}}"#);
    }
}
