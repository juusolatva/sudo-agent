//! The SSH agent protocol side: listing identities and approving signatures.
//! [`SudoAgent`] is the state every connection shares (the loaded keys, the
//! approval router, the queue requests wait in); [`Connection`] serves one
//! client.

mod connection;

pub use connection::Connection;

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use signature::Signer;
use ssh_agent_lib::proto::message::Identity;
use ssh_agent_lib::proto::signature::RSA_SHA2_512;
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, HashAlg, Signature};
use tokio::sync::MutexGuard;
use tokio_util::sync::CancellationToken;

use crate::keys::{self, KeyEntry};
use crate::queue::Counted;
use crate::routing::{Answer, Router};
use crate::text::{sanitize, shown};

const CLIENT_DISCONNECTED: &str = "client disconnected";
const KEY_EXPIRED_WHILE_WAITING: &str = "key expired while waiting for approval";
const KEY_REMOVED_WHILE_WAITING: &str = "key was removed or replaced while waiting for approval";

/// Longest key comment shown in an approval prompt, in characters (log lines
/// show it whole).
const MAX_COMMENT_CHARS: usize = 64;

/// Most `agent.sock` signature requests waiting or being served at once;
/// more are refused without waiting. Forwarded servers can open many
/// connections, and each queued request costs the user a prompt.
const MAX_FORWARDED_REQUESTS: usize = 16;

/// Shared agent state; [`serve`](crate::server::serve) asks it for a fresh
/// [`Connection`] per accepted socket.
#[derive(Clone)]
pub struct SudoAgent {
    keys: Arc<Mutex<Vec<KeyEntry>>>,
    approvals: Arc<Router>,
    /// Serves signature requests one at a time, in arrival order (tokio's
    /// mutex is fair), from key lookup to logged outcome. Unlike `keys`, this
    /// is meant to be held while prompting: it guards the user's attention,
    /// not key material. It keeps a queued request's prompt from appearing
    /// before the previous outcome is logged, and its details from going
    /// stale while it waits.
    requests: Arc<tokio::sync::Mutex<()>>,
    /// Held by an `agent.sock` request for as long as
    /// [`requests`](Self::requests), and taken first, so those requests
    /// queue among themselves and at most one of them is in `requests` at a
    /// time: however many a server sends, a request from `control.sock`
    /// waits for at most two prompts (one before it, one forwarded request
    /// that got in line first).
    forwarded_lane: Arc<tokio::sync::Mutex<()>>,
    /// `agent.sock` signature requests waiting or being served.
    forwarded_requests: Arc<AtomicUsize>,
}

/// The key a request was approved for: the entry [`SudoAgent::describe`]
/// found, so that signing and withdrawing go by that entry, not just its
/// public key.
struct Described {
    /// For the prompt: comment, fingerprint and time left.
    text: String,
    id: u64,
    expires_at: Duration,
}

/// A request's place in the queue: what it holds while it waits, and from
/// the moment it is its turn until it is done. The caller keeps it, so a
/// request refused while waiting still holds what it got until the refusal
/// is logged. Fields are dropped in declaration order: the turn is given
/// up first, the count last.
#[derive(Default)]
struct Place<'a> {
    _turn: Option<MutexGuard<'a, ()>>,
    _lane: Option<MutexGuard<'a, ()>>,
    _counted: Option<Counted>,
}

impl Described {
    /// Why the entry can no longer be used, once it can't: expired, or
    /// removed (or replaced by loading the key again) before then.
    fn gone(&self, now: Duration) -> &'static str {
        if now >= self.expires_at {
            KEY_EXPIRED_WHILE_WAITING
        } else {
            KEY_REMOVED_WHILE_WAITING
        }
    }
}

impl SudoAgent {
    pub fn new(keys: Arc<Mutex<Vec<KeyEntry>>>, approvals: Router) -> Self {
        Self {
            keys,
            approvals: Arc::new(approvals),
            requests: Arc::default(),
            forwarded_lane: Arc::default(),
            forwarded_requests: Arc::default(),
        }
    }

    /// Names the requested key for log lines: its comment and fingerprint,
    /// or just the fingerprint if it isn't loaded.
    fn key_name(&self, key_data: &KeyData) -> String {
        let fingerprint = key_data.fingerprint(HashAlg::Sha256);
        let keys = self.keys.lock().unwrap();
        match keys
            .iter()
            .find(|k| k.private_key.public_key().key_data() == key_data)
        {
            Some(entry) => format!("{} ({fingerprint})", sanitize(entry.private_key.comment())),
            None => fingerprint.to_string(),
        }
    }

    /// Describes the requested key for the approval prompt, or says why the
    /// request can't be served. Called before prompting so the user is never
    /// asked to approve something that would fail anyway.
    ///
    /// The fingerprint comes before the comment, which is cut short, so a
    /// long comment can't push the rest out of a popup.
    fn describe(&self, key_data: &KeyData, flags: u32) -> Result<Described, String> {
        let keys = self.keys.lock().unwrap();
        let now = keys::now();
        let entry = keys
            .iter()
            .find(|k| !k.is_expired(now) && k.private_key.public_key().key_data() == key_data)
            .ok_or("key not loaded or expired")?;
        if let Some(reason) = unsupported(entry.private_key.algorithm(), flags) {
            return Err(reason.to_owned());
        }
        let comment = match entry.private_key.comment() {
            "" => String::new(),
            comment => format!(" ({})", shown(comment.as_bytes(), MAX_COMMENT_CHARS)),
        };
        Ok(Described {
            text: format!(
                "{}{comment}, {} left",
                entry.private_key.fingerprint(HashAlg::Sha256),
                keys::format_remaining(entry.expires_at - now)
            ),
            id: entry.id(),
            expires_at: entry.expires_at,
        })
    }

    /// Signs with the entry `key` was found in, if it is still loaded and
    /// unexpired. Looked up again because the lock isn't held while the user
    /// decides, and the TTL may run out meanwhile; by entry, so a key removed
    /// and loaded again needs a new approval.
    fn sign_with(&self, key: &Described, data: &[u8]) -> Result<Signature, String> {
        let keys = self.keys.lock().unwrap();
        let now = keys::now();
        let entry = keys
            .iter()
            .find(|k| k.id() == key.id && !k.is_expired(now))
            .ok_or_else(|| key.gone(now))?;
        entry
            .private_key
            .try_sign(data)
            .map_err(|e| format!("signing failed: {e}"))
    }

    /// Resolves once the entry `key` was found in can no longer be used,
    /// with why: expired, or no longer loaded (removed, or replaced).
    async fn key_gone(&self, key: &Described) -> &'static str {
        loop {
            let left = {
                let keys = self.keys.lock().unwrap();
                let now = keys::now();
                match keys.iter().find(|k| k.id() == key.id) {
                    Some(entry) if !entry.is_expired(now) => entry.expires_at - now,
                    _ => return key.gone(now),
                }
            };
            // `sleep` runs on CLOCK_MONOTONIC, which stops during suspend;
            // sleeping at most a second at a time re-checks the TTL on the
            // suspend-aware clock soon after waking.
            tokio::time::sleep(left.min(Duration::from_secs(1))).await;
        }
    }

    /// The unexpired keys, each listed with its time left.
    fn identities(&self) -> Vec<Identity> {
        let keys = self.keys.lock().unwrap();
        let now = keys::now();

        // The reaper removes expired keys within a second; filter here too so
        // none is ever offered past its deadline.
        keys.iter()
            .filter(|k| !k.is_expired(now))
            .map(|k| Identity {
                credential: k.private_key.public_key().key_data().clone().into(),
                comment: k.listed_comment(now),
            })
            .collect()
    }

    /// Waits for a request's turn to be asked about, collecting what it
    /// holds in `place`, or says why it can't: too many `agent.sock`
    /// requests waiting, or the client went away first. A `forwarded`
    /// (`agent.sock`) request is counted, and queues in the forwarded lane
    /// before it queues with the rest.
    async fn wait_for_turn<'a>(
        &'a self,
        forwarded: bool,
        place: &mut Place<'a>,
        hung_up: &mut Pin<&mut impl Future<Output = ()>>,
    ) -> Result<(), &'static str> {
        if forwarded {
            place._counted = Some(
                Counted::enter(&self.forwarded_requests, MAX_FORWARDED_REQUESTS)
                    .ok_or("too many agent.sock requests waiting")?,
            );
            place._lane = Some(tokio::select! {
                lane = self.forwarded_lane.lock() => lane,
                () = &mut *hung_up => return Err(CLIENT_DISCONNECTED),
            });
        }
        place._turn = Some(tokio::select! {
            turn = self.requests.lock() => turn,
            () = &mut *hung_up => return Err(CLIENT_DISCONNECTED),
        });
        Ok(())
    }

    /// Asks the user, withdrawing the question if the client hangs up or the
    /// key goes away meanwhile. `Err` is the refusal reason: no answer, or
    /// why it was withdrawn.
    async fn ask(
        &self,
        key: &Described,
        message: &str,
        hung_up: &mut Pin<&mut impl Future<Output = ()>>,
    ) -> Result<Answer, String> {
        let cancel = CancellationToken::new();
        let mut confirm = pin!(self.approvals.ask(message, &cancel));
        let mut key_gone = pin!(self.key_gone(key));
        let reason = tokio::select! {
            // No backend answering counts as a denial.
            answer = &mut confirm => return answer.map_err(|e| format!("not approved: {e}")),
            () = &mut *hung_up => CLIENT_DISCONNECTED,
            reason = &mut key_gone => reason,
        };
        cancel.cancel();
        // Returns once the prompt is gone, so the log follows it.
        let _ = confirm.await;
        Err(reason.to_owned())
    }

    /// Loads `entry`. A loaded key with the same public key is replaced, which
    /// restarts its TTL; returns whether that happened.
    pub fn add(&self, entry: KeyEntry) -> bool {
        let mut keys = self.keys.lock().unwrap();
        let key_data = entry.private_key.public_key().key_data();
        let before = keys.len();
        keys.retain(|k| k.private_key.public_key().key_data() != key_data);
        let replaced = keys.len() != before;
        keys.push(entry);
        replaced
    }

    /// Removes (and so zeroizes) the key, returning its comment if it was
    /// loaded.
    pub fn remove(&self, key_data: &KeyData) -> Option<String> {
        let mut keys = self.keys.lock().unwrap();
        let index = keys
            .iter()
            .position(|k| k.private_key.public_key().key_data() == key_data)?;
        Some(keys.remove(index).private_key.comment().to_owned())
    }

    /// Removes (and so zeroizes) every key, returning how many there were.
    pub fn remove_all(&self) -> usize {
        let mut keys = self.keys.lock().unwrap();
        let count = keys.len();
        keys.clear();
        count
    }
}

/// Why a request for a key of type `algorithm` can't be served, if it
/// can't. Keys that can't sign at all are refused when loaded
/// ([`keys::unsignable`]); checked again here, before the prompt, in case
/// one gets in some other way.
///
/// `ssh-key` signs RSA only with SHA-512, so an RSA request must ask for
/// `rsa-sha2-512`; answering a SHA-1 or SHA-256 request with it would just
/// fail verification on the other end.
fn unsupported(algorithm: Algorithm, flags: u32) -> Option<&'static str> {
    keys::unsignable(&algorithm).or_else(|| {
        (algorithm.is_rsa() && flags & RSA_SHA2_512 == 0)
            .then_some("RSA signature requested without rsa-sha2-512 (use an Ed25519 key)")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::testing::entry;
    use crate::prompt::testing::ScriptedPrompter;

    #[test]
    fn log_lines_name_the_key() {
        let loaded = entry("laptop\x1b[2K", Duration::from_secs(60));
        let loaded_data = loaded.private_key.public_key().key_data().clone();
        let other = entry("other", Duration::from_secs(60));
        let other_data = other.private_key.public_key().key_data().clone();
        let agent = SudoAgent::new(
            Arc::new(Mutex::new(vec![loaded])),
            Router::only(Arc::new(ScriptedPrompter::with_confirms([true]))),
        );

        assert_eq!(
            agent.key_name(&loaded_data),
            format!(
                "laptop\\u{{1b}}[2K ({})",
                loaded_data.fingerprint(HashAlg::Sha256)
            )
        );
        // Not loaded: the fingerprint is all there is.
        assert_eq!(
            agent.key_name(&other_data),
            other_data.fingerprint(HashAlg::Sha256).to_string()
        );
    }

    #[test]
    fn a_gone_key_says_whether_it_expired() {
        let key = Described {
            text: String::new(),
            id: 0,
            expires_at: Duration::from_secs(100),
        };
        assert_eq!(key.gone(Duration::from_secs(99)), KEY_REMOVED_WHILE_WAITING);
        assert_eq!(
            key.gone(Duration::from_secs(100)),
            KEY_EXPIRED_WHILE_WAITING
        );
    }

    #[test]
    fn long_comments_are_cut_after_the_fingerprint() {
        let key = entry(&"c".repeat(1000), Duration::from_secs(60));
        let key_data = key.private_key.public_key().key_data().clone();
        let fingerprint = key.private_key.fingerprint(HashAlg::Sha256).to_string();
        let agent = SudoAgent::new(
            Arc::new(Mutex::new(vec![key])),
            Router::only(Arc::new(ScriptedPrompter::default())),
        );
        let text = agent.describe(&key_data, 0).unwrap().text;
        assert!(text.starts_with(&format!("{fingerprint} (")), "{text}");
        assert!(
            text.contains(&format!("({}…), ", "c".repeat(MAX_COMMENT_CHARS))),
            "{text}"
        );
    }

    #[test]
    fn rsa_needs_sha512_flag() {
        let rsa = Algorithm::Rsa { hash: None };
        let cases = [
            (rsa.clone(), 0, true),
            (rsa.clone(), 0x02, true), // rsa-sha2-256
            (rsa, RSA_SHA2_512, false),
            (Algorithm::Ed25519, 0, false),
        ];
        for (algorithm, flags, refused) in cases {
            assert_eq!(unsupported(algorithm, flags).is_some(), refused);
        }
    }
}
