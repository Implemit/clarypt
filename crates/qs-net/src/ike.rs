//! IKEv2 (RFC 7296) on UDP: which algorithms a VPN gateway accepts in IKE_SA_INIT.
//!
//! Each probe offers one set of transforms with a key exchange payload for a
//! group outside that set. A gateway that accepts the offer answers
//! INVALID_KE_PAYLOAD naming the group it picked, and keeps no state; one that
//! does not answers NO_PROPOSAL_CHOSEN. Only the first probe sends a real key
//! share, to read the whole proposal the gateway picks from a full offer.
//! Nothing past IKE_SA_INIT is sent, so every result is "selected".

use std::net::SocketAddr;
use std::time::Duration;

use aws_lc_rs::agreement::{ECDH_P256, ECDH_P384, ECDH_P521, EphemeralPrivateKey, X25519};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use clarypt_egress::{EgressError, Policy, connect_udp};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::UdpSocket;

/// Transform types (RFC 7296 §3.3.2, RFC 9370 for the additional key exchanges).
const ENCR: u8 = 1;
const PRF: u8 = 2;
const INTEG: u8 = 3;
const KE: u8 = 4;
const ADDKE1: u8 = 6;

/// Payload types.
const P_SA: u8 = 33;
const P_KE: u8 = 34;
const P_NONCE: u8 = 40;
const P_NOTIFY: u8 = 41;

/// Notify types.
const N_INVALID_SYNTAX: u16 = 7;
const N_NO_PROPOSAL_CHOSEN: u16 = 14;
const N_INVALID_KE_PAYLOAD: u16 = 17;
const N_COOKIE: u16 = 16390;
const N_SIGNATURE_HASH_ALGORITHMS: u16 = 16431;
const N_INTERMEDIATE_EXCHANGE_SUPPORTED: u16 = 16438;

const IKE_SA_INIT: u8 = 34;
const HEADER_LEN: usize = 28;
const MAX_PAYLOADS: usize = 32;
const MAX_COOKIE: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Encryption,
    Prf,
    Integrity,
    KeyExchange,
    AdditionalKeyExchange,
}

impl Kind {
    const fn transform_type(self) -> u8 {
        match self {
            Self::Encryption => ENCR,
            Self::Prf => PRF,
            Self::Integrity => INTEG,
            Self::KeyExchange => KE,
            Self::AdditionalKeyExchange => ADDKE1,
        }
    }

    fn from_transform_type(t: u8) -> Option<Self> {
        match t {
            ENCR => Some(Self::Encryption),
            PRF => Some(Self::Prf),
            INTEG => Some(Self::Integrity),
            KE => Some(Self::KeyExchange),
            6..=12 => Some(Self::AdditionalKeyExchange),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "AlgorithmId")]
pub struct Algorithm {
    pub kind: Kind,
    pub id: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_bits: Option<u16>,
    pub name: clarypt_core::TableName,
}

const fn alg(kind: Kind, id: u16, key_bits: Option<u16>, name: &'static str) -> Algorithm {
    Algorithm {
        kind,
        id,
        key_bits,
        name,
    }
}

pub const ENCRYPTION: [Algorithm; 7] = [
    alg(Kind::Encryption, 2, None, "DES"),
    alg(Kind::Encryption, 3, None, "3DES"),
    alg(Kind::Encryption, 12, Some(128), "AES-CBC-128"),
    alg(Kind::Encryption, 12, Some(256), "AES-CBC-256"),
    alg(Kind::Encryption, 20, Some(128), "AES-GCM-128"),
    alg(Kind::Encryption, 20, Some(256), "AES-GCM-256"),
    alg(Kind::Encryption, 28, None, "ChaCha20-Poly1305"),
];

pub const PRFS: [Algorithm; 5] = [
    alg(Kind::Prf, 1, None, "HMAC-MD5"),
    alg(Kind::Prf, 2, None, "HMAC-SHA1"),
    alg(Kind::Prf, 5, None, "HMAC-SHA2-256"),
    alg(Kind::Prf, 6, None, "HMAC-SHA2-384"),
    alg(Kind::Prf, 7, None, "HMAC-SHA2-512"),
];

pub const INTEGRITY: [Algorithm; 5] = [
    alg(Kind::Integrity, 1, None, "HMAC-MD5-96"),
    alg(Kind::Integrity, 2, None, "HMAC-SHA1-96"),
    alg(Kind::Integrity, 12, None, "HMAC-SHA2-256-128"),
    alg(Kind::Integrity, 13, None, "HMAC-SHA2-384-192"),
    alg(Kind::Integrity, 14, None, "HMAC-SHA2-512-256"),
];

pub const GROUPS: [Algorithm; 14] = [
    alg(Kind::KeyExchange, 1, None, "MODP-768"),
    alg(Kind::KeyExchange, 2, None, "MODP-1024"),
    alg(Kind::KeyExchange, 5, None, "MODP-1536"),
    alg(Kind::KeyExchange, 14, None, "MODP-2048"),
    alg(Kind::KeyExchange, 15, None, "MODP-3072"),
    alg(Kind::KeyExchange, 16, None, "MODP-4096"),
    alg(Kind::KeyExchange, 19, None, "ECP-256"),
    alg(Kind::KeyExchange, 20, None, "ECP-384"),
    alg(Kind::KeyExchange, 21, None, "ECP-521"),
    alg(Kind::KeyExchange, 22, None, "MODP-1024-S160"),
    alg(Kind::KeyExchange, 23, None, "MODP-2048-S224"),
    alg(Kind::KeyExchange, 24, None, "MODP-2048-S256"),
    alg(Kind::KeyExchange, 31, None, "Curve25519"),
    alg(Kind::KeyExchange, 32, None, "Curve448"),
];

/// ML-KEM as an additional key exchange after IKE_SA_INIT (RFC 9370).
pub const ML_KEM: [Algorithm; 3] = [
    alg(Kind::AdditionalKeyExchange, 35, None, "ML-KEM-512"),
    alg(Kind::AdditionalKeyExchange, 36, None, "ML-KEM-768"),
    alg(Kind::AdditionalKeyExchange, 37, None, "ML-KEM-1024"),
];

/// Groups RFC 8247 rules out: MUST NOT for 1, SHOULD NOT for 2, 5, 22, 23 and 24.
pub fn weak_group(id: u16) -> bool {
    matches!(id, 1 | 2 | 5 | 22 | 23 | 24)
}

/// Groups of 1024 bits or less, within reach of a well-funded attacker today.
pub fn broken_group(id: u16) -> bool {
    matches!(id, 1 | 2 | 22)
}

fn is_aead(id: u16) -> bool {
    matches!(id, 18..=20 | 28)
}

/// A stored algorithm is read back by its transform id from the tables here.
#[derive(Deserialize)]
struct AlgorithmId {
    kind: Kind,
    id: u16,
    key_bits: Option<u16>,
}

impl From<AlgorithmId> for Algorithm {
    fn from(a: AlgorithmId) -> Self {
        lookup(a.kind, a.id, a.key_bits)
    }
}

fn lookup(kind: Kind, id: u16, key_bits: Option<u16>) -> Algorithm {
    let table: &[Algorithm] = match kind {
        Kind::Encryption => &ENCRYPTION,
        Kind::Prf => &PRFS,
        Kind::Integrity => &INTEGRITY,
        Kind::KeyExchange => &GROUPS,
        Kind::AdditionalKeyExchange => &ML_KEM,
    };
    if kind == Kind::AdditionalKeyExchange && id == 0 {
        return alg(kind, 0, None, "none");
    }
    table
        .iter()
        .find(|a| a.id == id && (a.key_bits == key_bits || a.key_bits.is_none()))
        .copied()
        .unwrap_or(alg(kind, id, key_bits, "unassigned"))
}

#[derive(Debug, Error)]
pub enum IkeError {
    #[error("{0}")]
    Egress(#[from] EgressError),
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed reply: {0}")]
    Malformed(&'static str),
    #[error("no answer")]
    NoAnswer,
    #[error("no randomness")]
    Random,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transform {
    pub kind: u8,
    pub id: u16,
    pub key_bits: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notify {
    pub kind: u16,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitReply {
    pub proposal: Vec<Transform>,
    pub ke_group: Option<u16>,
    pub notifies: Vec<Notify>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Accepted(InitReply),
    WantsGroup(u16),
    NoProposal,
    Cookie(Vec<u8>),
    /// Any other error notify.
    Error(u16),
    /// A datagram for another exchange, or a request rather than a response.
    NotOurs,
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// Read an IKE_SA_INIT response to the request with initiator SPI `spi`.
pub fn parse_reply(spi: &[u8; 8], msg: &[u8]) -> Result<Reply, IkeError> {
    let Some(header) = msg.get(..HEADER_LEN) else {
        return Err(IkeError::Malformed("short header"));
    };
    if header[..8] != spi[..] || header[18] != IKE_SA_INIT || header[19] & 0x20 == 0 {
        return Ok(Reply::NotOurs);
    }
    if header[17] >> 4 != 2 {
        return Err(IkeError::Malformed("not IKEv2"));
    }
    let declared = u32::from_be_bytes([header[24], header[25], header[26], header[27]]);
    if usize::try_from(declared).ok() != Some(msg.len()) {
        return Err(IkeError::Malformed("length"));
    }
    let mut next = header[16];
    let mut pos = HEADER_LEN;
    let mut proposal = None;
    let mut ke_group = None;
    let mut notifies = Vec::new();
    let mut count = 0;
    while next != 0 {
        count += 1;
        if count > MAX_PAYLOADS {
            return Err(IkeError::Malformed("too many payloads"));
        }
        let len = usize::from(be16(msg, pos + 2).ok_or(IkeError::Malformed("payload header"))?);
        let body = msg
            .get(pos + 4..pos + len)
            .filter(|_| len >= 4)
            .ok_or(IkeError::Malformed("payload length"))?;
        match next {
            P_SA => proposal = Some(parse_sa(body)?),
            P_KE => ke_group = Some(be16(body, 0).ok_or(IkeError::Malformed("KE payload"))?),
            P_NOTIFY => notifies.push(parse_notify(body)?),
            _ => {}
        }
        next = msg[pos];
        pos += len;
    }
    if pos != msg.len() {
        return Err(IkeError::Malformed("bytes after the last payload"));
    }
    if let Some(c) = notifies.iter().find(|n| n.kind == N_COOKIE) {
        if c.data.is_empty() || c.data.len() > MAX_COOKIE {
            return Err(IkeError::Malformed("cookie"));
        }
        return Ok(Reply::Cookie(c.data.clone()));
    }
    if let Some(e) = notifies.iter().find(|n| n.kind < 16384) {
        return Ok(match e.kind {
            N_INVALID_KE_PAYLOAD => {
                Reply::WantsGroup(be16(&e.data, 0).ok_or(IkeError::Malformed("INVALID_KE_PAYLOAD"))?)
            }
            N_NO_PROPOSAL_CHOSEN => Reply::NoProposal,
            other => Reply::Error(other),
        });
    }
    match proposal {
        Some(p) if !p.is_empty() => Ok(Reply::Accepted(InitReply {
            proposal: p,
            ke_group,
            notifies,
        })),
        _ => Err(IkeError::Malformed("no SA and no error")),
    }
}

/// The responder's single proposal.
fn parse_sa(body: &[u8]) -> Result<Vec<Transform>, IkeError> {
    let bad = IkeError::Malformed("SA payload");
    let len = usize::from(be16(body, 2).ok_or(IkeError::Malformed("SA payload"))?);
    let prop = body.get(..len).filter(|p| p.len() >= 8).ok_or(bad)?;
    let spi_size = usize::from(prop[6]);
    let count = prop[7];
    let mut pos = 8 + spi_size;
    let mut out = Vec::new();
    for _ in 0..count {
        let tlen = usize::from(be16(prop, pos + 2).ok_or(IkeError::Malformed("transform"))?);
        let t = prop
            .get(pos..pos + tlen)
            .filter(|t| t.len() >= 8)
            .ok_or(IkeError::Malformed("transform"))?;
        let mut key_bits = None;
        let mut a = 8;
        while a < t.len() {
            let kind = be16(t, a).ok_or(IkeError::Malformed("attribute"))?;
            if kind & 0x8000 != 0 {
                let value = be16(t, a + 2).ok_or(IkeError::Malformed("attribute"))?;
                if kind & 0x7FFF == 14 {
                    key_bits = Some(value);
                }
                a += 4;
            } else {
                let vlen = usize::from(be16(t, a + 2).ok_or(IkeError::Malformed("attribute"))?);
                a += 4 + vlen;
            }
        }
        if a != t.len() {
            return Err(IkeError::Malformed("attribute"));
        }
        out.push(Transform {
            kind: t[4],
            id: u16::from_be_bytes([t[6], t[7]]),
            key_bits,
        });
        pos += tlen;
    }
    Ok(out)
}

fn parse_notify(body: &[u8]) -> Result<Notify, IkeError> {
    let kind = be16(body, 2).ok_or(IkeError::Malformed("notify"))?;
    let spi = usize::from(*body.get(1).ok_or(IkeError::Malformed("notify"))?);
    let data = body.get(4 + spi..).ok_or(IkeError::Malformed("notify"))?;
    Ok(Notify {
        kind,
        data: data.to_vec(),
    })
}

/// What one probe offers. Encryption is split into an AEAD proposal and a
/// proposal with an integrity algorithm, as RFC 7296 requires. With `addke`,
/// each proposal is sent again with those additional key exchanges: a gateway
/// that does not know the transform type rejects only the copies.
#[derive(Debug, Clone)]
struct Offer {
    encryption: Vec<Algorithm>,
    prf: Vec<Algorithm>,
    integrity: Vec<Algorithm>,
    groups: Vec<u16>,
    /// Additional key exchange 1 (RFC 9370).
    addke: Vec<u16>,
    /// Send only the proposals with an additional key exchange.
    addke_only: bool,
}

impl Offer {
    /// Everything, so that only the probed dimension decides the answer.
    fn full(dummy: u16) -> Self {
        Self {
            encryption: ENCRYPTION.to_vec(),
            prf: PRFS.to_vec(),
            integrity: INTEGRITY.to_vec(),
            groups: GROUPS.iter().map(|g| g.id).filter(|g| *g != dummy).collect(),
            addke: ML_KEM.iter().map(|k| k.id).collect(),
            addke_only: false,
        }
    }

    fn proposals(&self) -> Vec<Vec<Transform>> {
        let t = |a: &Algorithm| Transform {
            kind: a.kind.transform_type(),
            id: a.id,
            key_bits: a.key_bits,
        };
        let tail = |out: &mut Vec<Transform>| {
            out.extend(self.prf.iter().map(t));
            out.extend(self.groups.iter().map(|g| Transform {
                kind: KE,
                id: *g,
                key_bits: None,
            }));
        };
        let mut base = Vec::new();
        let aead: Vec<Transform> = self.encryption.iter().filter(|e| is_aead(e.id)).map(t).collect();
        if !aead.is_empty() {
            let mut p = aead;
            tail(&mut p);
            base.push(p);
        }
        let plain: Vec<Transform> = self.encryption.iter().filter(|e| !is_aead(e.id)).map(t).collect();
        if !plain.is_empty() && !self.integrity.is_empty() {
            let mut p = plain;
            p.extend(self.integrity.iter().map(t));
            tail(&mut p);
            base.push(p);
        }
        let with_addke = base.iter().map(|p| {
            let mut p = p.clone();
            p.extend(self.addke.iter().map(|k| Transform {
                kind: ADDKE1,
                id: *k,
                key_bits: None,
            }));
            p
        });
        if self.addke.is_empty() {
            base
        } else if self.addke_only {
            with_addke.collect()
        } else {
            let mut out: Vec<Vec<Transform>> = with_addke.collect();
            out.extend(base);
            out
        }
    }
}

fn payload(out: &mut Vec<u8>, next: u8, body: &[u8]) {
    out.push(next);
    out.push(0);
    out.extend_from_slice(&u16::try_from(body.len() + 4).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(body);
}

fn sa_body(proposals: &[Vec<Transform>]) -> Vec<u8> {
    let mut body = Vec::new();
    for (i, p) in proposals.iter().enumerate() {
        let mut transforms = Vec::new();
        for (j, t) in p.iter().enumerate() {
            let last = j + 1 == p.len();
            let len: u16 = if t.key_bits.is_some() { 12 } else { 8 };
            transforms.extend_from_slice(&[if last { 0 } else { 3 }, 0]);
            transforms.extend_from_slice(&len.to_be_bytes());
            transforms.extend_from_slice(&[t.kind, 0]);
            transforms.extend_from_slice(&t.id.to_be_bytes());
            if let Some(bits) = t.key_bits {
                transforms.extend_from_slice(&[0x80, 0x0E]);
                transforms.extend_from_slice(&bits.to_be_bytes());
            }
        }
        let last = i + 1 == proposals.len();
        let len = u16::try_from(8 + transforms.len()).unwrap_or(u16::MAX);
        body.extend_from_slice(&[if last { 0 } else { 2 }, 0]);
        body.extend_from_slice(&len.to_be_bytes());
        let num = u8::try_from(i + 1).unwrap_or(u8::MAX);
        let count = u8::try_from(p.len()).unwrap_or(u8::MAX);
        body.extend_from_slice(&[num, 1, 0, count]);
        body.extend_from_slice(&transforms);
    }
    body
}

struct Request<'a> {
    spi: [u8; 8],
    nonce: [u8; 32],
    offer: &'a Offer,
    ke_group: u16,
    ke_data: &'a [u8],
}

fn encode(r: &Request<'_>, cookie: Option<&[u8]>) -> Vec<u8> {
    let mut payloads: Vec<(u8, Vec<u8>)> = Vec::new();
    if let Some(c) = cookie {
        let mut n = vec![0, 0];
        n.extend_from_slice(&N_COOKIE.to_be_bytes());
        n.extend_from_slice(c);
        payloads.push((P_NOTIFY, n));
    }
    payloads.push((P_SA, sa_body(&r.offer.proposals())));
    let mut ke = r.ke_group.to_be_bytes().to_vec();
    ke.extend_from_slice(&[0, 0]);
    ke.extend_from_slice(r.ke_data);
    payloads.push((P_KE, ke));
    payloads.push((P_NONCE, r.nonce.to_vec()));
    if !r.offer.addke.is_empty() {
        let mut n = vec![0, 0];
        n.extend_from_slice(&N_INTERMEDIATE_EXCHANGE_SUPPORTED.to_be_bytes());
        payloads.push((P_NOTIFY, n));
    }
    let mut body = Vec::new();
    for (i, (_, p)) in payloads.iter().enumerate() {
        let next = payloads.get(i + 1).map_or(0, |(t, _)| *t);
        payload(&mut body, next, p);
    }
    let mut msg = Vec::with_capacity(HEADER_LEN + body.len());
    msg.extend_from_slice(&r.spi);
    msg.extend_from_slice(&[0; 8]);
    msg.extend_from_slice(&[payloads.first().map_or(0, |(t, _)| *t), 0x20, IKE_SA_INIT, 0x08]);
    msg.extend_from_slice(&[0; 4]);
    msg.extend_from_slice(
        &u32::try_from(HEADER_LEN + body.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    msg.extend_from_slice(&body);
    msg
}

fn random<const N: usize>(rng: &SystemRandom) -> Result<[u8; N], IkeError> {
    let mut b = [0u8; N];
    rng.fill(&mut b).map_err(|_| IkeError::Random)?;
    Ok(b)
}

/// Public value length of a finite-field group, in bytes.
fn modp_len(group: u16) -> Option<usize> {
    Some(match group {
        1 => 96,
        2 | 22 => 128,
        5 => 192,
        14 | 23 | 24 => 256,
        15 => 384,
        16 => 512,
        _ => return None,
    })
}

/// A key share for `group`. Elliptic curve shares are real points; finite-field
/// shares are random values below the prime, which is all a responder checks
/// before it answers.
fn key_share(group: u16, rng: &SystemRandom) -> Option<Vec<u8>> {
    let curve = match group {
        19 => Some(&ECDH_P256),
        20 => Some(&ECDH_P384),
        21 => Some(&ECDH_P521),
        31 => Some(&X25519),
        _ => None,
    };
    if let Some(curve) = curve {
        let key = EphemeralPrivateKey::generate(curve, rng).ok()?;
        let public = key.compute_public_key().ok()?;
        let bytes = public.as_ref();
        return Some(match group {
            31 => bytes.to_vec(),
            // Uncompressed point without its 0x04 prefix (RFC 5903).
            _ => bytes.strip_prefix(&[4]).map(<[u8]>::to_vec)?,
        });
    }
    let len = if group == 32 { 56 } else { modp_len(group)? };
    let mut v = vec![0u8; len];
    rng.fill(&mut v).ok()?;
    if group != 32 {
        // Every prime here starts above 0x7F, so this keeps the value below it.
        v[0] = 0x7F;
    }
    Some(v)
}

#[derive(Debug, Clone)]
pub struct IkeOptions {
    pub port: u16,
    pub timeout: Duration,
    /// Resends after the first datagram.
    pub retries: u8,
    pub pause: Duration,
}

impl Default for IkeOptions {
    fn default() -> Self {
        Self {
            port: 500,
            timeout: Duration::from_secs(2),
            retries: 2,
            pause: Duration::from_millis(50),
        }
    }
}

/// Send `r` and wait for its reply, resending on silence and answering one cookie request.
async fn exchange(
    sock: &UdpSocket,
    r: &Request<'_>,
    opts: &IkeOptions,
    buf: &mut [u8],
) -> Result<Reply, IkeError> {
    let mut cookie: Option<Vec<u8>> = None;
    let mut sends = 0;
    loop {
        if sends > opts.retries {
            return Err(IkeError::NoAnswer);
        }
        sends += 1;
        sock.send(&encode(r, cookie.as_deref())).await?;
        let deadline = tokio::time::Instant::now() + opts.timeout;
        let reply = loop {
            let Ok(n) = tokio::time::timeout_at(deadline, sock.recv(buf)).await else {
                break None;
            };
            match parse_reply(&r.spi, buf.get(..n?).unwrap_or_default())? {
                Reply::NotOurs => {}
                other => break Some(other),
            }
        };
        match reply {
            None => {}
            Some(Reply::Cookie(c)) if cookie.is_none() => {
                cookie = Some(c);
                sends = 0;
            }
            Some(Reply::Cookie(_)) => return Err(IkeError::Malformed("second cookie request")),
            Some(other) => return Ok(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Accepted,
    Refused,
    NoAnswer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmResult {
    #[serde(flatten)]
    pub algorithm: Algorithm,
    pub outcome: Outcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IkeReport {
    pub host: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<SocketAddr>,
    /// Whether the gateway answered IKEv2 at all.
    pub answered: bool,
    /// What the gateway picked from a full offer, with a real key share.
    pub chosen: Vec<Algorithm>,
    /// Hash algorithms the gateway accepts for authentication signatures (RFC 7427).
    #[serde(deserialize_with = "signature_hash_names")]
    pub signature_hashes: Vec<clarypt_core::TableName>,
    /// IKE_INTERMEDIATE support, needed to run an additional key exchange.
    pub intermediate: bool,
    pub results: Vec<AlgorithmResult>,
    pub errors: Vec<String>,
}

impl IkeReport {
    pub fn accepted(&self, kind: Kind) -> impl Iterator<Item = &Algorithm> {
        self.results
            .iter()
            .filter(move |r| r.algorithm.kind == kind && r.outcome == Outcome::Accepted)
            .map(|r| &r.algorithm)
    }

    pub fn assessed(&self) -> bool {
        self.answered
    }
}

/// Hash names read back from a stored report, as [`signature_hash`] spells them.
fn signature_hash_names<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<&'static str>, D::Error> {
    let names = Vec::<String>::deserialize(d)?;
    Ok(names
        .iter()
        .map(|n| {
            (1..=5)
                .map(signature_hash)
                .find(|h| h == n)
                .unwrap_or("unassigned")
        })
        .collect())
}

fn signature_hash(id: u16) -> &'static str {
    match id {
        1 => "SHA1",
        2 => "SHA2-256",
        3 => "SHA2-384",
        4 => "SHA2-512",
        5 => "Identity",
        _ => "unassigned",
    }
}

/// Probe the IKEv2 responder at `host`.
pub async fn scan_ike(policy: &Policy, host: &str, opts: &IkeOptions) -> IkeReport {
    let mut report = IkeReport {
        host: host.to_owned(),
        port: opts.port,
        address: None,
        answered: false,
        chosen: Vec::new(),
        signature_hashes: Vec::new(),
        intermediate: false,
        results: Vec::new(),
        errors: Vec::new(),
    };
    let (sock, addr) = match connect_udp(policy, host, opts.port).await {
        Ok(s) => s,
        Err(e) => {
            report.errors.push(e.to_string());
            return report;
        }
    };
    report.address = Some(addr);
    if let Err(e) = run(&sock, opts, &mut report).await {
        report.errors.push(e.to_string());
    }
    report
}

async fn run(sock: &UdpSocket, opts: &IkeOptions, report: &mut IkeReport) -> Result<(), IkeError> {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; 65_535];
    let dummy_data = key_share(1, &rng).ok_or(IkeError::Random)?;

    // A full offer, with and without ML-KEM.
    let full = Offer::full(1);
    let mut req = Request {
        spi: random(&rng)?,
        nonce: random(&rng)?,
        offer: &full,
        ke_group: 1,
        ke_data: &dummy_data,
    };
    let group = match exchange(sock, &req, opts, &mut buf).await {
        Err(IkeError::NoAnswer) => return Ok(()),
        Err(e) => return Err(e),
        Ok(Reply::WantsGroup(g)) => Some(g),
        Ok(Reply::NoProposal) => None,
        Ok(other) => {
            report.answered = true;
            return Err(IkeError::Malformed(match other {
                Reply::Error(N_INVALID_SYNTAX) => "INVALID_SYNTAX to a full offer",
                _ => "unexpected reply to a full offer",
            }));
        }
    };
    report.answered = true;
    if let Some(g) = group {
        match key_share(g, &rng) {
            Some(share) => {
                req.ke_group = g;
                req.ke_data = &share;
                req.spi = random(&rng)?;
                match exchange(sock, &req, opts, &mut buf).await {
                    Ok(Reply::Accepted(r)) => record_choice(report, &r),
                    Ok(other) => report
                        .errors
                        .push(format!("full offer with group {g}: {other:?}")),
                    Err(e) => report.errors.push(format!("full offer with group {g}: {e}")),
                }
            }
            None => report.errors.push(format!("no key share for group {g}")),
        }
    }

    let mut probes: Vec<(Algorithm, Offer, u16)> = Vec::new();
    for g in GROUPS {
        let dummy = if g.id == 1 { 2 } else { 1 };
        let mut o = Offer::full(dummy);
        o.groups = vec![g.id];
        probes.push((g, o, dummy));
    }
    for e in ENCRYPTION {
        let mut o = Offer::full(1);
        o.encryption = vec![e];
        probes.push((e, o, 1));
    }
    for p in PRFS {
        let mut o = Offer::full(1);
        o.prf = vec![p];
        probes.push((p, o, 1));
    }
    for i in INTEGRITY {
        let mut o = Offer::full(1);
        o.encryption.retain(|e| !is_aead(e.id));
        o.integrity = vec![i];
        probes.push((i, o, 1));
    }
    for k in ML_KEM {
        let mut o = Offer::full(1);
        o.addke = vec![k.id];
        o.addke_only = true;
        probes.push((k, o, 1));
    }
    let dummy2 = key_share(2, &rng).ok_or(IkeError::Random)?;
    for (algorithm, offer, dummy) in &probes {
        tokio::time::sleep(opts.pause).await;
        let r = Request {
            spi: random(&rng)?,
            nonce: random(&rng)?,
            offer,
            ke_group: *dummy,
            ke_data: if *dummy == 1 { &dummy_data } else { &dummy2 },
        };
        let outcome = match exchange(sock, &r, opts, &mut buf).await {
            Ok(Reply::WantsGroup(_) | Reply::Accepted(_)) => Outcome::Accepted,
            Ok(Reply::NoProposal) => Outcome::Refused,
            Ok(other) => {
                report.errors.push(format!("{}: {other:?}", algorithm.name));
                Outcome::Refused
            }
            Err(IkeError::NoAnswer) => Outcome::NoAnswer,
            Err(e) => {
                report.errors.push(format!("{}: {e}", algorithm.name));
                Outcome::NoAnswer
            }
        };
        report.results.push(AlgorithmResult {
            algorithm: *algorithm,
            outcome,
        });
    }
    Ok(())
}

fn record_choice(report: &mut IkeReport, r: &InitReply) {
    report.chosen = r
        .proposal
        .iter()
        .filter_map(|t| Kind::from_transform_type(t.kind).map(|k| lookup(k, t.id, t.key_bits)))
        .collect();
    for n in &r.notifies {
        match n.kind {
            N_SIGNATURE_HASH_ALGORITHMS => {
                report.signature_hashes = n
                    .data
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| signature_hash(u16::from_be_bytes(*c)))
                    .collect();
            }
            N_INTERMEDIATE_EXCHANGE_SUPPORTED => report.intermediate = true,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPI: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    /// A response header followed by `payloads` (type, body).
    fn response(payloads: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (i, (_, p)) in payloads.iter().enumerate() {
            payload(&mut body, payloads.get(i + 1).map_or(0, |(t, _)| *t), p);
        }
        let mut msg = SPI.to_vec();
        msg.extend_from_slice(&[9; 8]);
        msg.extend_from_slice(&[payloads.first().map_or(0, |(t, _)| *t), 0x20, IKE_SA_INIT, 0x20]);
        msg.extend_from_slice(&[0; 4]);
        msg.extend_from_slice(&u32::try_from(HEADER_LEN + body.len()).unwrap_or(0).to_be_bytes());
        msg.extend_from_slice(&body);
        msg
    }

    fn notify(kind: u16, data: &[u8]) -> (u8, Vec<u8>) {
        let mut n = vec![0, 0];
        n.extend_from_slice(&kind.to_be_bytes());
        n.extend_from_slice(data);
        (P_NOTIFY, n)
    }

    fn chosen() -> Vec<Transform> {
        vec![
            Transform {
                kind: ENCR,
                id: 20,
                key_bits: Some(256),
            },
            Transform {
                kind: PRF,
                id: 7,
                key_bits: None,
            },
            Transform {
                kind: KE,
                id: 31,
                key_bits: None,
            },
            Transform {
                kind: ADDKE1,
                id: 36,
                key_bits: None,
            },
        ]
    }

    #[test]
    fn full_response_is_read() -> Result<(), IkeError> {
        let msg = response(&[
            (P_SA, sa_body(&[chosen()])),
            (P_KE, vec![0, 31, 0, 0, 7, 7, 7]),
            (P_NONCE, vec![5; 32]),
            notify(N_SIGNATURE_HASH_ALGORITHMS, &[0, 2, 0, 3, 0, 4]),
            notify(N_INTERMEDIATE_EXCHANGE_SUPPORTED, &[]),
        ]);
        let Reply::Accepted(r) = parse_reply(&SPI, &msg)? else {
            panic!("not accepted");
        };
        assert_eq!(r.proposal, chosen());
        assert_eq!(r.ke_group, Some(31));
        let mut report = scan_report();
        record_choice(&mut report, &r);
        let names: Vec<&str> = report.chosen.iter().map(|a| a.name).collect();
        assert_eq!(
            names,
            ["AES-GCM-256", "HMAC-SHA2-512", "Curve25519", "ML-KEM-768"]
        );
        assert_eq!(report.signature_hashes, ["SHA2-256", "SHA2-384", "SHA2-512"]);
        assert!(report.intermediate);
        Ok(())
    }

    fn scan_report() -> IkeReport {
        IkeReport {
            host: "vpn.example".to_owned(),
            port: 500,
            address: None,
            answered: true,
            chosen: Vec::new(),
            signature_hashes: Vec::new(),
            intermediate: false,
            results: Vec::new(),
            errors: Vec::new(),
        }
    }

    #[test]
    fn error_notifies() -> Result<(), IkeError> {
        assert_eq!(
            parse_reply(&SPI, &response(&[notify(N_INVALID_KE_PAYLOAD, &[0, 19])]))?,
            Reply::WantsGroup(19)
        );
        assert_eq!(
            parse_reply(&SPI, &response(&[notify(N_NO_PROPOSAL_CHOSEN, &[])]))?,
            Reply::NoProposal
        );
        assert_eq!(
            parse_reply(&SPI, &response(&[notify(N_COOKIE, &[1, 2, 3, 4])]))?,
            Reply::Cookie(vec![1, 2, 3, 4])
        );
        assert_eq!(
            parse_reply(&SPI, &response(&[notify(N_INVALID_SYNTAX, &[])]))?,
            Reply::Error(N_INVALID_SYNTAX)
        );
        Ok(())
    }

    #[test]
    fn other_traffic_and_garbage() {
        let mut other = response(&[notify(N_NO_PROPOSAL_CHOSEN, &[])]);
        other[0] ^= 1;
        assert!(matches!(parse_reply(&SPI, &other), Ok(Reply::NotOurs)));
        let mut long = response(&[notify(N_NO_PROPOSAL_CHOSEN, &[])]);
        long.push(0);
        assert!(parse_reply(&SPI, &long).is_err());
        let mut bad_len = response(&[(P_SA, sa_body(&[chosen()]))]);
        bad_len[HEADER_LEN + 3] = 0xFF;
        assert!(parse_reply(&SPI, &bad_len).is_err());
        assert!(parse_reply(&SPI, &SPI).is_err());
        assert!(parse_reply(&SPI, &response(&[])).is_err());
        assert!(parse_reply(&SPI, &response(&[notify(N_INVALID_KE_PAYLOAD, &[0])])).is_err());
    }

    #[test]
    fn request_round_trips_through_the_parser() -> Result<(), IkeError> {
        let o = Offer::full(1);
        let r = Request {
            spi: SPI,
            nonce: [3; 32],
            offer: &o,
            ke_group: 1,
            ke_data: &[0x7F; 96],
        };
        let msg = encode(&r, Some(&[9, 9]));
        // Read the request back by marking it a response.
        let mut as_reply = msg.clone();
        as_reply[19] = 0x20;
        assert_eq!(parse_reply(&SPI, &as_reply)?, Reply::Cookie(vec![9, 9]));
        let plain = encode(&r, None);
        let mut as_reply = plain;
        as_reply[19] = 0x20;
        let Reply::Accepted(back) = parse_reply(&SPI, &as_reply)? else {
            panic!("not read back");
        };
        // The first proposal is AEAD-only with ML-KEM: three ciphers, five PRFs, 13 groups, three ADDKE.
        assert_eq!(back.proposal.len(), 3 + 5 + 13 + 3);
        assert_eq!(o.proposals().len(), 4);
        assert!(back.proposal.iter().all(|t| t.kind != INTEG));
        assert_eq!(back.ke_group, Some(1));
        Ok(())
    }

    #[test]
    fn key_shares_have_the_right_size() {
        let rng = SystemRandom::new();
        for (g, len) in [
            (14, 256),
            (19, 64),
            (20, 96),
            (21, 132),
            (31, 32),
            (32, 56),
            (2, 128),
        ] {
            assert_eq!(key_share(g, &rng).map(|k| k.len()), Some(len), "group {g}");
        }
        assert_eq!(key_share(99, &rng), None);
    }
}
