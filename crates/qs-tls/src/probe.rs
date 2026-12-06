//! Sends one ClientHello and reads the server's answer, through `qs-egress`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use clarypt_egress::{EgressError, Policy};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::client_hello::{BuildError, ClientHelloSpec};
use crate::codec::DecodeError;
use crate::server_response::{MAX_FLIGHT_BYTES, Parse, ServerResponse, parse_server_flight};
use crate::starttls::{Starttls, StarttlsError, upgrade};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub connect: Duration,
    /// Total time for writing the hello and reading the whole answer.
    pub exchange: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            exchange: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Error)]
pub enum ProbeError {
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error(transparent)]
    Build(#[from] BuildError),
    #[error("random source failed")]
    Random,
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("server did not answer within the time limit")]
    Timeout,
    /// The connection closed before a complete answer. Many servers do this
    /// instead of sending an alert when nothing offered is acceptable.
    #[error("connection closed after {received} bytes")]
    Closed { received: usize },
    #[error("bad server response: {0}")]
    Decode(#[from] DecodeError),
    #[error("STARTTLS: {0}")]
    Starttls(#[from] StarttlsError),
}

#[derive(Debug)]
pub struct ProbeResult {
    /// The address actually connected to, for the evidence record.
    pub addr: SocketAddr,
    pub response: ServerResponse,
    pub elapsed: Duration,
}

/// Connect to `host:port` under `policy`, send `spec` and parse the answer.
pub async fn probe(
    policy: &Policy,
    host: &str,
    port: u16,
    spec: &ClientHelloSpec,
    limits: Limits,
) -> Result<ProbeResult, ProbeError> {
    probe_with(policy, host, port, None, spec, limits).await
}

/// As [`probe`], running the `starttls` plaintext opening first when given.
pub async fn probe_with(
    policy: &Policy,
    host: &str,
    port: u16,
    starttls: Option<Starttls>,
    spec: &ClientHelloSpec,
    limits: Limits,
) -> Result<ProbeResult, ProbeError> {
    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    getrandom::fill(&mut random).map_err(|_| ProbeError::Random)?;
    getrandom::fill(&mut session_id).map_err(|_| ProbeError::Random)?;
    let hello = spec.build(&random, &session_id)?;

    let start = Instant::now();
    let (mut stream, addr) = clarypt_egress::connect_tcp(policy, host, port, limits.connect).await?;
    let exchange = async {
        if let Some(proto) = starttls {
            upgrade(&mut stream, proto).await?;
        }
        stream.write_all(&hello).await?;
        let mut buf = Vec::with_capacity(8192);
        let mut chunk = [0u8; 8192];
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(ProbeError::Closed { received: buf.len() });
            }
            if buf.len() + n > MAX_FLIGHT_BYTES {
                return Err(DecodeError::TooLong(MAX_FLIGHT_BYTES).into());
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Parse::Done(response) = parse_server_flight(&buf)? {
                return Ok(response);
            }
        }
    };
    let response = tokio::time::timeout(limits.exchange, exchange)
        .await
        .map_err(|_| ProbeError::Timeout)??;
    Ok(ProbeResult {
        addr,
        response,
        elapsed: start.elapsed(),
    })
}
