//! One client connection: what each socket may ask of the shared
//! [`SudoAgent`], and the approval-gated signing flow.

use std::os::fd::{AsFd, OwnedFd};
use std::pin::pin;

use async_trait::async_trait;
use ssh_agent_lib::agent::Session;
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::message::Identity;
use ssh_agent_lib::proto::{
    AddIdentity, AddIdentityConstrained, AddSmartcardKeyConstrained, RemoveIdentity, SignRequest,
    SmartcardKey,
};
use ssh_key::Signature;
use ssh_key::public::KeyData;
use tokio::net::UnixStream;

use super::{Place, SudoAgent};
use crate::payload::Payload;
use crate::peer::Peer;
use crate::queue::hung_up;
use crate::routing::Answer;
use crate::server::{Gate, Sessions};

// Message types of the requests a client can send (draft-miller-ssh-agent).
const REQUEST_IDENTITIES: u8 = 11;
const SIGN_REQUEST: u8 = 13;
const ADD_IDENTITY: u8 = 17;
const REMOVE_IDENTITY: u8 = 18;
const REMOVE_ALL_IDENTITIES: u8 = 19;
const ADD_SMARTCARD_KEY: u8 = 20;
const REMOVE_SMARTCARD_KEY: u8 = 21;
const LOCK: u8 = 22;
const UNLOCK: u8 = 23;
const ADD_ID_CONSTRAINED: u8 = 25;
const ADD_SMARTCARD_KEY_CONSTRAINED: u8 = 26;
const EXTENSION: u8 = 27;

impl Sessions for SudoAgent {
    type Session = Connection;

    fn session(&self, socket: &UnixStream) -> Connection {
        Connection::new(self.clone(), socket)
    }
}

/// One client connection, e.g. `pam_ssh_agent_auth` inside a `sudo` process.
/// Serves listing and approval-gated signing, on either socket.
pub struct Connection {
    agent: SudoAgent,
    peer: Peer,
    /// A duplicate of the client's socket, watched for the client hanging up
    /// while its request waits; see [`hung_up`]. `None` if it couldn't be
    /// duplicated, which just means a stale request waits until answered.
    client: Option<OwnedFd>,
    /// Signs only what a forwarded agent is for ([`Payload::forwardable`]),
    /// as on `agent.sock`, which servers reach through forwarding: anything
    /// else (a `git` signature, say) is refused before prompting.
    forwarded: bool,
}

impl Connection {
    /// A connection to `agent.sock`: signs only `sudo` challenges and SSH
    /// logins.
    pub fn new(agent: SudoAgent, socket: &UnixStream) -> Self {
        Self {
            agent,
            peer: Peer::of(socket),
            client: socket.as_fd().try_clone_to_owned().ok(),
            forwarded: true,
        }
    }

    /// A connection to `control.sock`: signs any data, still only once
    /// approved.
    pub fn control(agent: SudoAgent, socket: &UnixStream) -> Self {
        Self {
            forwarded: false,
            ..Self::new(agent, socket)
        }
    }

    pub fn agent(&self) -> &SudoAgent {
        &self.agent
    }

    pub fn peer(&self) -> &Peer {
        &self.peer
    }

    /// Resolves once the client has closed its end of the connection; see
    /// [`hung_up`].
    pub async fn hung_up(&self) {
        hung_up(self.client.as_ref()).await;
    }

    fn refuse_management(&self, what: &str) -> Result<(), AgentError> {
        log!(
            "Refused {what} from {}: agent.sock only lists and signs (keys are managed through control.sock)",
            self.peer
        );
        Err(AgentError::Failure)
    }

    /// Logs the refusal of a request for `subject` (what it signs, with which
    /// key).
    fn refuse(&self, subject: &str, reason: &str) -> Result<Signature, AgentError> {
        log!(
            "Refused signature request for {subject} from {}: {reason}",
            self.peer
        );
        Err(AgentError::Failure)
    }

    /// What a request signs and with which key, named for log lines.
    fn subject(&self, payload: &Payload, key_data: &KeyData) -> String {
        format!("{payload} with key {}", self.agent.key_name(key_data))
    }

    /// Why a request would be refused whatever happens while it waits, if it
    /// would be.
    fn refusal_before_queueing(&self, payload: &Payload, request: &SignRequest) -> Option<String> {
        if self.forwarded && !payload.forwardable() {
            return Some(
                "agent.sock signs only sudo (pam_ssh_agent_auth) challenges and SSH logins"
                    .to_owned(),
            );
        }
        self.agent
            .describe(request.credential.key_data(), request.flags)
            .err()
    }
}

impl Gate for Connection {
    /// On `agent.sock`, only listing, signing and extensions are decoded:
    /// anything else is refused (and logged) from its message type, so a
    /// server can't make us decode, say, a request to add a key with
    /// thousands of constraints.
    fn admit(&mut self, message_type: u8) -> bool {
        if !self.forwarded {
            return true;
        }
        let what = match message_type {
            REQUEST_IDENTITIES | SIGN_REQUEST | EXTENSION => return true,
            ADD_IDENTITY | ADD_ID_CONSTRAINED => "adding a key",
            REMOVE_IDENTITY => "removing a key",
            REMOVE_ALL_IDENTITIES => "removing all keys",
            ADD_SMARTCARD_KEY | ADD_SMARTCARD_KEY_CONSTRAINED => "adding a smartcard key",
            REMOVE_SMARTCARD_KEY => "removing a smartcard key",
            LOCK => "locking",
            UNLOCK => "unlocking",
            other => {
                log!("Refused request of unknown type {other} from {}", self.peer);
                return false;
            }
        };
        let _ = self.refuse_management(what);
        false
    }
}

#[async_trait]
impl Session for Connection {
    // Key management is refused here and logged: on the forwarded socket it
    // means a server tried it. (`control.sock` overrides these.)
    async fn add_identity(&mut self, _: AddIdentity) -> Result<(), AgentError> {
        self.refuse_management("adding a key")
    }

    async fn add_identity_constrained(
        &mut self,
        _: AddIdentityConstrained,
    ) -> Result<(), AgentError> {
        self.refuse_management("adding a key")
    }

    async fn remove_identity(&mut self, _: RemoveIdentity) -> Result<(), AgentError> {
        self.refuse_management("removing a key")
    }

    async fn remove_all_identities(&mut self) -> Result<(), AgentError> {
        self.refuse_management("removing all keys")
    }

    async fn add_smartcard_key(&mut self, _: SmartcardKey) -> Result<(), AgentError> {
        self.refuse_management("adding a smartcard key")
    }

    async fn add_smartcard_key_constrained(
        &mut self,
        _: AddSmartcardKeyConstrained,
    ) -> Result<(), AgentError> {
        self.refuse_management("adding a smartcard key")
    }

    async fn remove_smartcard_key(&mut self, _: SmartcardKey) -> Result<(), AgentError> {
        self.refuse_management("removing a smartcard key")
    }

    async fn lock(&mut self, _: String) -> Result<(), AgentError> {
        self.refuse_management("locking")
    }

    async fn unlock(&mut self, _: String) -> Result<(), AgentError> {
        self.refuse_management("unlocking")
    }

    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        Ok(self.agent.identities())
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        let payload = Payload::from_request(&request);
        let key_data = request.credential.key_data();
        let subject = self.subject(&payload, key_data);

        // What would be refused anyway is refused before it queues.
        if let Some(reason) = self.refusal_before_queueing(&payload, &request) {
            return self.refuse(&subject, &reason);
        }

        // A client that goes away (e.g. its SSH connection closes) leaves the
        // queue, or has its prompt withdrawn.
        let mut hung_up = pin!(hung_up(self.client.as_ref()));
        // Held until this returns, so a refusal is logged before the request
        // gives up its place.
        let mut place = Place::default();
        let waited = self
            .agent
            .wait_for_turn(self.forwarded, &mut place, &mut hung_up);
        if let Err(reason) = waited.await {
            return self.refuse(&subject, reason);
        }

        // Looked up again now that it's this request's turn: the key may
        // have gone, or been replaced, while it waited.
        let subject = self.subject(&payload, key_data);
        let key = match self.agent.describe(key_data, request.flags) {
            Ok(key) => key,
            Err(reason) => return self.refuse(&subject, &reason),
        };

        // What is signed comes first, then the key's fingerprint: a popup that
        // has to cut the text short cuts the peer's command line instead.
        let message = format!(
            "Signature request\n  signing: {payload}\n  key: {}\n  from: {}\nAllow?",
            key.text, self.peer
        );
        let answer = match self.agent.ask(&key, &message, &mut hung_up).await {
            Ok(answer) => answer,
            Err(reason) => return self.refuse(&subject, &reason),
        };
        log_answer(&answer);
        if !answer.approved {
            return self.refuse(&subject, &format!("denied ({})", answer.by));
        }

        match self.agent.sign_with(&key, &request.data) {
            Ok(signature) => {
                log!(
                    "Approved ({}) signature request for {subject} from {}",
                    answer.by,
                    self.peer
                );
                Ok(signature)
            }
            Err(reason) => self.refuse(&subject, &reason),
        }
    }
}

/// Logs what the approval backends reported besides the verdict.
fn log_answer(answer: &Answer) {
    for problem in &answer.problems {
        log!("Approval backend failed (logged only once): {problem}");
    }
    if let Some(from) = &answer.from {
        let verdict = if answer.approved { "Allowed" } else { "Denied" };
        log!("{verdict} by {from}");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::*;
    use crate::keys::testing::entry;
    use crate::keys::{self, KeyEntry};
    use crate::payload::testing;
    use crate::prompt::Prompter;
    use crate::prompt::testing::{ApprovesAfter, ScriptedPrompter};
    use crate::routing::Router;
    use signature::Verifier;
    use ssh_agent_lib::proto::signature::RSA_SHA2_512;
    use std::io;
    use tokio::io::AsyncWriteExt;
    use tokio_util::sync::CancellationToken;

    /// A `sudo` challenge for `entry`'s key.
    fn request(entry: &KeyEntry) -> SignRequest {
        let key_data = entry.private_key.public_key().key_data();
        SignRequest {
            credential: key_data.clone().into(),
            data: testing::sudo_challenge(key_data, "alice"),
            flags: 0,
        }
    }

    /// An `agent.sock` connection to `agent` from a client that isn't watched
    /// for hanging up.
    fn connection(agent: SudoAgent) -> Connection {
        Connection {
            agent,
            peer: Peer::default(),
            client: None,
            forwarded: true,
        }
    }

    fn connect(keys: Vec<KeyEntry>, prompter: Arc<dyn Prompter>) -> Connection {
        connection(SudoAgent::new(
            Arc::new(Mutex::new(keys)),
            Router::only(prompter),
        ))
    }

    #[tokio::test]
    async fn approved_request_is_signed() {
        let key = entry("laptop", Duration::from_secs(60));
        let public = key.private_key.public_key().clone();
        let request = request(&key);
        let challenge = request.data.clone();
        let prompter = Arc::new(ScriptedPrompter::with_confirms([true]));
        let mut conn = connect(vec![key], prompter.clone());

        let signature = conn.sign(request).await.unwrap();
        public.key_data().verify(&challenge, &signature).unwrap();

        let asked = prompter.asked();
        assert_eq!(asked.len(), 1);
        assert!(asked[0].contains("(laptop)") && asked[0].ends_with("Allow?"));
        assert!(
            asked[0].contains("\n  signing: a sudo challenge for user alice\n"),
            "{asked:?}"
        );
    }

    /// On `agent.sock` a hostile server could otherwise have a `git`
    /// signature approved as if it were `sudo`. Logins are signed, saying
    /// so in the prompt.
    #[tokio::test]
    async fn agent_socket_signs_only_sudo_challenges_and_logins() {
        let key = entry("laptop", Duration::from_secs(60));
        let key_data = key.private_key.public_key().key_data().clone();
        let prompter = Arc::new(ScriptedPrompter::with_confirms([true; 4]));
        let mut conn = connect(vec![key], prompter.clone());

        let login = testing::ssh_login(&key_data, "alice");
        let request = SignRequest {
            credential: key_data.clone().into(),
            data: login.clone(),
            flags: 0,
        };
        let signature = conn.sign(request).await.unwrap();
        key_data.verify(&login, &signature).unwrap();
        let asked = prompter.asked();
        assert_eq!(asked.len(), 1);
        assert!(
            asked[0].contains("\n  signing: an SSH login as user alice\n"),
            "{asked:?}"
        );

        for data in [
            testing::sshsig("git"),
            b"pam_ssh_agent_auth challenge".to_vec(),
            Vec::new(),
        ] {
            let request = SignRequest {
                credential: key_data.clone().into(),
                data,
                flags: 0,
            };
            assert!(matches!(conn.sign(request).await, Err(AgentError::Failure)));
        }
        // Refused without asking.
        assert_eq!(prompter.asked().len(), 1);
    }

    #[tokio::test]
    async fn control_connections_sign_anything_once_approved() {
        let key = entry("laptop", Duration::from_secs(60));
        let key_data = key.private_key.public_key().key_data().clone();
        let prompter = Arc::new(ScriptedPrompter::with_confirms([true, false]));
        let mut conn = connect(vec![key], prompter.clone());
        conn.forwarded = false;

        let login = testing::ssh_login(&key_data, "alice");
        let request = |data: &[u8]| SignRequest {
            credential: key_data.clone().into(),
            data: data.to_vec(),
            flags: 0,
        };
        let signature = conn.sign(request(&login)).await.unwrap();
        key_data.verify(&login, &signature).unwrap();
        let sshsig = testing::sshsig("git");
        assert!(matches!(
            conn.sign(request(&sshsig)).await,
            Err(AgentError::Failure)
        ));

        let asked = prompter.asked();
        assert_eq!(asked.len(), 2);
        assert!(
            asked[0].contains("\n  signing: an SSH login as user alice\n"),
            "{asked:?}"
        );
        assert!(
            asked[1].contains("\n  signing: an ssh-keygen -Y sign signature, namespace git\n"),
            "{asked:?}"
        );
    }

    #[tokio::test]
    async fn denied_request_is_refused() {
        let key = entry("laptop", Duration::from_secs(60));
        let request = request(&key);
        let prompter = Arc::new(ScriptedPrompter::with_confirms([false]));
        let mut conn = connect(vec![key], prompter.clone());

        assert!(matches!(conn.sign(request).await, Err(AgentError::Failure)));
        assert_eq!(prompter.asked().len(), 1);
    }

    #[tokio::test]
    async fn unknown_key_is_refused_without_prompting() {
        let loaded = entry("loaded", Duration::from_secs(60));
        let other = entry("other", Duration::from_secs(60));
        let prompter = Arc::new(ScriptedPrompter::with_confirms([true]));
        let mut conn = connect(vec![loaded], prompter.clone());

        assert!(conn.sign(request(&other)).await.is_err());
        assert!(prompter.asked().is_empty());
    }

    /// Loading refuses such keys; this is the backstop, should one get in.
    #[tokio::test]
    async fn key_that_cannot_sign_is_refused_without_prompting() {
        let key = KeyEntry::new(
            keys::testing::security_key("token"),
            keys::now() + Duration::from_secs(60),
        );
        let mut request = request(&key);
        request.flags = RSA_SHA2_512;
        let prompter = Arc::new(ScriptedPrompter::with_confirms([true]));
        let mut conn = connect(vec![key], prompter.clone());

        assert!(conn.sign(request).await.is_err());
        assert!(prompter.asked().is_empty());
    }

    #[tokio::test]
    async fn expired_key_is_refused_without_prompting() {
        let mut key = entry("old", Duration::ZERO);
        key.expires_at = keys::now();
        let request = request(&key);
        let prompter = Arc::new(ScriptedPrompter::with_confirms([true]));
        let mut conn = connect(vec![key], prompter.clone());

        assert!(conn.sign(request).await.is_err());
        assert!(prompter.asked().is_empty());
    }

    /// Approves, but lets the key's TTL run out while "the user" decides.
    struct ExpiresWhileAsking(Arc<Mutex<Vec<KeyEntry>>>);

    #[async_trait]
    impl Prompter for ExpiresWhileAsking {
        async fn passphrase(&self, _: &str) -> io::Result<zeroize::Zeroizing<String>> {
            unreachable!()
        }
        async fn confirm(&self, _: &str, _: &CancellationToken) -> io::Result<bool> {
            self.0.lock().unwrap()[0].expires_at = keys::now();
            Ok(true)
        }
    }

    #[tokio::test]
    async fn key_expiring_during_prompt_is_not_used() {
        let key = entry("racing", Duration::from_secs(60));
        let request = request(&key);
        let store = Arc::new(Mutex::new(vec![key]));
        let prompter = Arc::new(ExpiresWhileAsking(Arc::clone(&store)));
        let mut conn = connection(SudoAgent::new(store, Router::only(prompter)));

        assert!(matches!(conn.sign(request).await, Err(AgentError::Failure)));
    }

    /// Approves after a pause, recording the most prompts ever open at once.
    #[derive(Default)]
    struct SlowApprover {
        open: std::sync::atomic::AtomicUsize,
        max_open: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl Prompter for SlowApprover {
        async fn passphrase(&self, _: &str) -> io::Result<zeroize::Zeroizing<String>> {
            unreachable!()
        }
        async fn confirm(&self, _: &str, _: &CancellationToken) -> io::Result<bool> {
            use std::sync::atomic::Ordering::SeqCst;
            let open = self.open.fetch_add(1, SeqCst) + 1;
            self.max_open.fetch_max(open, SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            self.open.fetch_sub(1, SeqCst);
            Ok(true)
        }
    }

    #[tokio::test]
    async fn concurrent_requests_are_served_one_at_a_time() {
        let key = entry("shared", Duration::from_secs(60));
        let (first, second) = (request(&key), request(&key));
        let prompter = Arc::new(SlowApprover::default());
        let agent = SudoAgent::new(
            Arc::new(Mutex::new(vec![key])),
            Router::only(prompter.clone()),
        );
        let mut a = connection(agent.clone());
        let mut b = connection(agent);

        let (a, b) = tokio::join!(a.sign(first), b.sign(second));
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(
            prompter.max_open.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    /// A connection whose client end is returned, to hang up or write to.
    fn with_client(agent: SudoAgent) -> (Connection, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let conn = Connection {
            agent,
            peer: Peer::default(),
            client: Some(ours.as_fd().try_clone_to_owned().unwrap()),
            forwarded: true,
        };
        (conn, theirs)
    }

    #[tokio::test]
    async fn hanging_up_withdraws_the_prompt() {
        let key = entry("laptop", Duration::from_secs(60));
        let request = request(&key);
        let prompter = Arc::new(ApprovesAfter::new(Duration::from_secs(60)));
        let agent = SudoAgent::new(
            Arc::new(Mutex::new(vec![key])),
            Router::only(prompter.clone()),
        );
        let (mut conn, client) = with_client(agent);

        let sign = tokio::spawn(async move { conn.sign(request).await });
        prompter.until_asked(1).await;
        drop(client);

        let result = tokio::time::timeout(Duration::from_secs(5), sign)
            .await
            .expect("prompt withdrawn")
            .unwrap();
        assert!(matches!(result, Err(AgentError::Failure)));
        assert_eq!(prompter.times_cancelled(), 1);
    }

    #[tokio::test]
    async fn key_expiring_withdraws_the_prompt() {
        let key = entry("short-lived", Duration::from_millis(100));
        let request = request(&key);
        let prompter = Arc::new(ApprovesAfter::new(Duration::from_secs(60)));
        let mut conn = connect(vec![key], prompter.clone());

        let result = tokio::time::timeout(Duration::from_secs(5), conn.sign(request))
            .await
            .expect("prompt withdrawn");
        assert!(matches!(result, Err(AgentError::Failure)));
        assert_eq!(prompter.times_cancelled(), 1);
    }

    #[tokio::test]
    async fn hanging_up_while_queued_skips_the_prompt() {
        let key = entry("shared", Duration::from_secs(60));
        let (first_request, second_request) = (request(&key), request(&key));
        let prompter = Arc::new(ApprovesAfter::new(Duration::from_millis(500)));
        let agent = SudoAgent::new(
            Arc::new(Mutex::new(vec![key])),
            Router::only(prompter.clone()),
        );
        let mut first = connection(agent.clone());
        let (mut second, client) = with_client(agent);

        let first = tokio::spawn(async move { first.sign(first_request).await });
        prompter.until_asked(1).await;
        let second = tokio::spawn(async move { second.sign(second_request).await });
        drop(client);

        // Leaves the queue while the first prompt is still open.
        let second = tokio::time::timeout(Duration::from_millis(250), second)
            .await
            .expect("left the queue")
            .unwrap();
        assert!(matches!(second, Err(AgentError::Failure)));
        assert!(first.await.unwrap().is_ok());
        assert_eq!(prompter.times_asked(), 1);
    }

    #[tokio::test]
    async fn pipelined_request_is_not_a_hang_up() {
        let key = entry("laptop", Duration::from_secs(60));
        let request = request(&key);
        let prompter = Arc::new(ApprovesAfter::new(Duration::from_millis(50)));
        let agent = SudoAgent::new(
            Arc::new(Mutex::new(vec![key])),
            Router::only(prompter.clone()),
        );
        let (mut conn, mut client) = with_client(agent);

        // A complete REQUEST_IDENTITIES message, sent before the answer.
        client.write_all(&[0, 0, 0, 1, 11]).await.unwrap();
        assert!(conn.sign(request).await.is_ok());
        assert_eq!(prompter.times_cancelled(), 0);
    }

    #[tokio::test]
    async fn key_loaded_again_needs_a_new_approval() {
        let key = entry("laptop", Duration::from_secs(60));
        let again = KeyEntry::new(key.private_key.clone(), key.expires_at);
        let key_data = key.private_key.public_key().key_data().clone();
        let request = request(&key);
        let prompter = Arc::new(ApprovesAfter::new(Duration::from_millis(300)));
        let agent = SudoAgent::new(
            Arc::new(Mutex::new(vec![key])),
            Router::only(prompter.clone()),
        );
        let mut conn = connection(agent.clone());

        let sign = tokio::spawn(async move { conn.sign(request).await });
        prompter.until_asked(1).await;
        // Removed and loaded again before the prompt is answered.
        assert!(agent.remove(&key_data).is_some());
        assert!(!agent.add(again));
        let result = tokio::time::timeout(Duration::from_secs(5), sign)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, Err(AgentError::Failure)));
    }

    #[tokio::test]
    async fn forwarded_requests_queue_among_themselves() {
        let key = entry("laptop", Duration::from_secs(60));
        let prompter = Arc::new(ApprovesAfter::new(Duration::from_millis(150)));
        let agent = SudoAgent::new(
            Arc::new(Mutex::new(vec![key])),
            Router::only(prompter.clone()),
        );
        let key = agent.keys.lock().unwrap()[0].private_key.clone();
        let entry = KeyEntry::new(key, Duration::MAX);
        let done = Arc::new(Mutex::new(Vec::new()));
        let start = |name: &'static str, forwarded: bool| {
            let mut conn = connection(agent.clone());
            conn.forwarded = forwarded;
            let request = request(&entry);
            let done = Arc::clone(&done);
            tokio::spawn(async move {
                assert!(conn.sign(request).await.is_ok(), "{name}");
                done.lock().unwrap().push(name);
            })
        };

        let mut tasks = vec![start("forwarded 1", true)];
        prompter.until_asked(1).await;
        for (name, forwarded) in [
            ("forwarded 2", true),
            ("forwarded 3", true),
            ("control", false),
        ] {
            tasks.push(start(name, forwarded));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for task in tasks {
            task.await.unwrap();
        }
        // The control request waited only for the open prompt, not for the
        // forwarded ones queued behind it.
        assert_eq!(
            *done.lock().unwrap(),
            ["forwarded 1", "control", "forwarded 2", "forwarded 3"]
        );
    }
}
