use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use solana_address::Address;
use solana_hash::Hash;
use std::{str::FromStr, thread, time::Duration};

/// How long one RPC request may take before the command gives up.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Waits before sending a request again after the endpoint turned it away for
/// now. Public endpoints rate-limit each address over about ten seconds, which
/// these waits outlast.
const RETRY_DELAYS: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
];

pub struct Rpc {
    url: String,
    agent: ureq::Agent,
    retry_delays: &'static [Duration],
}

#[derive(Deserialize)]
struct Envelope<T> {
    result: Option<T>,
    error: Option<RpcError>,
}

#[derive(Deserialize)]
struct RpcError {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct WithContext<T> {
    value: T,
}

#[derive(Deserialize)]
struct RawAccount {
    owner: String,
    data: (String, String),
}

#[derive(Deserialize)]
struct KeyedRaw {
    pubkey: String,
    account: RawAccount,
}

#[derive(Clone, Debug)]
pub struct AccountInfo {
    pub owner: Address,
    pub data: Vec<u8>,
}

impl TryFrom<RawAccount> for AccountInfo {
    type Error = anyhow::Error;

    fn try_from(raw: RawAccount) -> Result<Self> {
        Ok(Self {
            owner: parse_address(&raw.owner)?,
            data: STANDARD
                .decode(raw.data.0)
                .context("account data is not base64")?,
        })
    }
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Simulation {
    pub err: Option<Value>,
    pub logs: Option<Vec<String>>,
    pub units_consumed: Option<u64>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SignatureStatus {
    pub confirmation_status: Option<String>,
    pub err: Option<Value>,
}

impl SignatureStatus {
    pub fn is_confirmed(&self) -> bool {
        matches!(
            self.confirmation_status.as_deref(),
            Some("confirmed" | "finalized")
        )
    }
}

/// HTTP statuses that turn a request away for now rather than for good: too
/// many requests, or a gateway or server that is briefly unavailable.
fn turned_away_for_now(status: u16) -> bool {
    matches!(status, 429 | 502 | 503 | 504)
}

pub fn parse_address(text: &str) -> Result<Address> {
    Address::from_str(text).map_err(|error| anyhow!("invalid address {text}: {error}"))
}

pub fn parse_hash(text: &str) -> Result<Hash> {
    Hash::from_str(text).map_err(|error| anyhow!("invalid hash {text}: {error}"))
}

impl Rpc {
    pub fn new(url: String) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(REQUEST_TIMEOUT))
            .build();
        Self {
            url,
            agent: ureq::Agent::new_with_config(config),
            retry_delays: &RETRY_DELAYS,
        }
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// Sends one JSON-RPC request, and sends it again after a wait while the
    /// endpoint turns it away for now. Every request this tool makes is a read, a
    /// simulation or a signed transaction, which the cluster executes at most
    /// once, so repeating one is safe.
    fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let mut delays = self.retry_delays.iter();
        let mut response = loop {
            let result = self.agent.post(&self.url).send_json(&body);
            let retry = match &result {
                Err(ureq::Error::StatusCode(status)) if turned_away_for_now(*status) => {
                    delays.next()
                }
                _ => None,
            };
            match retry {
                Some(delay) => thread::sleep(*delay),
                None => {
                    break result
                        .with_context(|| format!("{method} request to {} failed", self.url))?
                }
            }
        };
        let envelope: Envelope<T> = response
            .body_mut()
            .read_json()
            .with_context(|| format!("{method}: invalid JSON-RPC response"))?;
        if let Some(error) = envelope.error {
            bail!("{method}: RPC error {}: {}", error.code, error.message);
        }
        envelope
            .result
            .ok_or_else(|| anyhow!("{method}: empty result"))
    }

    pub fn genesis_hash(&self) -> Result<Hash> {
        let text: String = self.call("getGenesisHash", json!([]))?;
        parse_hash(&text)
    }

    pub fn latest_blockhash(&self) -> Result<Hash> {
        #[derive(Deserialize)]
        struct Blockhash {
            blockhash: String,
        }
        let result: WithContext<Blockhash> =
            self.call("getLatestBlockhash", json!([{ "commitment": "confirmed" }]))?;
        parse_hash(&result.value.blockhash)
    }

    pub fn is_blockhash_valid(&self, blockhash: &Hash) -> Result<bool> {
        let result: WithContext<bool> = self.call(
            "isBlockhashValid",
            json!([blockhash.to_string(), { "commitment": "confirmed" }]),
        )?;
        Ok(result.value)
    }

    pub fn slot(&self) -> Result<u64> {
        self.call("getSlot", json!([{ "commitment": "confirmed" }]))
    }

    pub fn account(&self, address: &Address) -> Result<Option<AccountInfo>> {
        let result: WithContext<Option<RawAccount>> = self.call(
            "getAccountInfo",
            json!([address.to_string(), { "encoding": "base64", "commitment": "confirmed" }]),
        )?;
        result.value.map(AccountInfo::try_from).transpose()
    }

    pub fn token_accounts(
        &self,
        owner: &Address,
        program: &Address,
    ) -> Result<Vec<(Address, AccountInfo)>> {
        let result: WithContext<Vec<KeyedRaw>> = self.call(
            "getTokenAccountsByOwner",
            json!([owner.to_string(), { "programId": program.to_string() }, { "encoding": "base64", "commitment": "confirmed" }]),
        )?;
        result
            .value
            .into_iter()
            .map(|entry| {
                Ok((
                    parse_address(&entry.pubkey)?,
                    AccountInfo::try_from(entry.account)?,
                ))
            })
            .collect()
    }

    pub fn simulate(&self, transaction: &str) -> Result<Simulation> {
        let result: WithContext<Simulation> = self.call(
            "simulateTransaction",
            json!([transaction, { "encoding": "base64", "commitment": "confirmed" }]),
        )?;
        Ok(result.value)
    }

    pub fn send(&self, transaction: &str) -> Result<String> {
        self.call(
            "sendTransaction",
            json!([transaction, { "encoding": "base64", "skipPreflight": true, "maxRetries": 3 }]),
        )
    }

    pub fn signature_status(&self, signature: &str) -> Result<Option<SignatureStatus>> {
        let result: WithContext<Vec<Option<SignatureStatus>>> = self.call(
            "getSignatureStatuses",
            json!([[signature], { "searchTransactionHistory": true }]),
        )?;
        Ok(result.value.into_iter().next().flatten())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        thread,
    };

    const GENESIS: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";

    /// A client that retries without waiting.
    fn instant(url: String) -> Rpc {
        Rpc {
            retry_delays: &[Duration::ZERO; RETRY_DELAYS.len()],
            ..Rpc::new(url)
        }
    }

    /// An RPC endpoint that answers its requests with `statuses` in turn, a 200
    /// carrying a genesis hash, and counts the requests it has answered.
    fn endpoint(statuses: Vec<u16>) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let answered = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&answered);
        thread::spawn(move || {
            for status in statuses {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream);
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                }
                reader.read_exact(&mut vec![0; length]).unwrap();
                let body = match status {
                    200 => format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{GENESIS}"}}"#),
                    _ => String::new(),
                };
                counter.fetch_add(1, Ordering::SeqCst);
                write!(
                    reader.get_mut(),
                    "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        (url, answered)
    }

    #[test]
    fn a_request_turned_away_for_now_is_sent_again() {
        let (url, answered) = endpoint(vec![429, 503, 200]);
        let rpc = instant(url);
        assert_eq!(rpc.genesis_hash().unwrap().to_string(), GENESIS);
        assert_eq!(answered.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn a_request_still_turned_away_after_every_retry_fails() {
        let (url, answered) = endpoint(vec![429; 5]);
        let rpc = instant(url);
        let error = format!("{:#}", rpc.genesis_hash().unwrap_err());
        assert!(error.contains("http status: 429"), "{error}");
        assert_eq!(answered.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn other_failures_are_not_retried() {
        let (url, answered) = endpoint(vec![400, 200]);
        let rpc = instant(url);
        assert!(rpc.genesis_hash().is_err());
        assert_eq!(answered.load(Ordering::SeqCst), 1);
    }
}
