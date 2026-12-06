//! What a signature request asks to have signed, read from the request's data.

use std::fmt;

use ssh_agent_lib::proto::SignRequest;
use ssh_agent_lib::ssh_encoding::Encode;

use crate::text::shown;

/// The method name of an OpenSSH 8.9+ login bound to the server's host key:
/// a [`publickey`] request with the host key appended.
const HOSTBOUND_METHOD: &[u8] = b"publickey-hostbound-v00@openssh.com";

/// `SSH_MSG_USERAUTH_REQUEST` (RFC 4252).
const USERAUTH_REQUEST: u8 = 50;

/// `SSH2_MSG_USERAUTH_TRUST_REQUEST`, the message type `pam_ssh_agent_auth`
/// defines for its challenges (as remembered from its `ssh2.h`; see
/// [`Payload::userauth`]).
const USERAUTH_TRUST_REQUEST: u8 = 54;

/// The service name in `pam_ssh_agent_auth`'s challenges.
const PAM_SERVICE: &[u8] = b"pam_ssh_agent_auth";

/// The service name in an SSH login's user authentication request.
const LOGIN_SERVICE: &[u8] = b"ssh-connection";

/// The start of the data `ssh-keygen -Y sign` (and so `git`) has signed.
const SSHSIG_MAGIC: &[u8] = b"SSHSIG";

/// Longest user name or namespace from a request's data shown in a prompt,
/// in characters.
const MAX_LABEL_CHARS: usize = 64;

/// What a signature request asks to have signed, as far as its data tells.
/// Named in the prompt; `agent.sock` signs only the
/// [`forwardable`](Self::forwardable) kinds. The text held is from the
/// request, already made safe to show ([`shown`]).
#[derive(Debug, PartialEq)]
pub(crate) enum Payload {
    /// A `pam_ssh_agent_auth` challenge, from `sudo` run by `user`.
    Sudo { user: String },
    /// An SSH login as `user`.
    Login { user: String },
    /// `ssh-keygen -Y sign` data (`git` signs commits this way).
    Sshsig { namespace: Option<String> },
    /// Anything else.
    Unknown,
}

impl Payload {
    /// What `data` is, to be signed with the key whose blob (the request's
    /// credential, encoded) is `key`.
    pub(crate) fn of(data: &[u8], key: &[u8]) -> Self {
        if let Some(mut rest) = data.strip_prefix(SSHSIG_MAGIC) {
            let namespace = take_string(&mut rest).map(|ns| shown(ns, MAX_LABEL_CHARS));
            return Self::Sshsig { namespace };
        }
        Self::userauth(data, key).unwrap_or(Self::Unknown)
    }

    /// What `request` asks to have signed, going by its credential and data.
    pub(crate) fn from_request(request: &SignRequest) -> Self {
        let mut blob = Vec::new();
        match request.credential.encode(&mut blob) {
            Ok(()) => Self::of(&request.data, &blob),
            Err(_) => Self::Unknown,
        }
    }

    /// Whether `agent.sock` signs it: a `sudo` challenge, or an SSH login
    /// (onward `ssh`, `scp` or `git push` from the server). Both are still
    /// approved one by one, and the prompt says which it is, so a login
    /// swapped in for the `sudo` the user just ran stands out.
    pub(crate) fn forwardable(&self) -> bool {
        matches!(self, Self::Sudo { .. } | Self::Login { .. })
    }

    /// Reads an SSH public key user authentication request (RFC 4252 § 7),
    /// the layout `pam_ssh_agent_auth` also uses for its challenge (as
    /// remembered from its `userauth_pubkey_from_id.c`, 0.10.x):
    ///
    /// ```text
    /// string   session identifier (the module's own)
    /// byte     message type (the module's: SSH2_MSG_USERAUTH_TRUST_REQUEST)
    /// string   user name
    /// string   service name ("pam_ssh_agent_auth"; a login's: "ssh-connection")
    /// string   "publickey" (a login's may be "publickey-hostbound-v00@openssh.com")
    /// boolean  TRUE
    /// string   public key algorithm name
    /// string   public key blob
    /// string   server host key (only after the hostbound method)
    /// ```
    ///
    /// The service name is what makes it safe to sign, so it must match
    /// exactly: an SSH server checks a login signature over this data with
    /// its own service name, "ssh-connection" (OpenSSH treats any other as
    /// an invalid user), so a signature over a challenge can't be replayed
    /// as a login. The rest must be well formed too, so the prompt never
    /// names something else: the flag must be TRUE, the key blob the key
    /// asked to sign with, and nothing may follow. The message type may be
    /// 54 (the module's own, as remembered) or 50 (the standard one), and the
    /// algorithm name isn't checked (an RSA key signs as rsa-sha2-512 under
    /// the name ssh-rsa, say).
    fn userauth(mut data: &[u8], key: &[u8]) -> Option<Self> {
        take_string(&mut data)?; // session identifier
        let kind = take_byte(&mut data)?;
        let user = shown(take_string(&mut data)?, MAX_LABEL_CHARS);
        let service = take_string(&mut data)?;
        if service == PAM_SERVICE {
            let challenge = matches!(kind, USERAUTH_REQUEST | USERAUTH_TRUST_REQUEST)
                && publickey(data, key, false).is_some();
            return challenge.then_some(Self::Sudo { user });
        }
        let login = kind == USERAUTH_REQUEST
            && service == LOGIN_SERVICE
            && publickey(data, key, true).is_some();
        login.then_some(Self::Login { user })
    }
}

impl fmt::Display for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sudo { user } => write!(f, "a sudo challenge for user {user}"),
            Self::Login { user } => write!(f, "an SSH login as user {user}"),
            Self::Sshsig {
                namespace: Some(namespace),
            } => write!(f, "an ssh-keygen -Y sign signature, namespace {namespace}"),
            Self::Sshsig { namespace: None } => f.write_str("an ssh-keygen -Y sign signature"),
            Self::Unknown => f.write_str("unrecognized data"),
        }
    }
}

/// The rest of a public key user authentication request, after the
/// service name: the method name, has-signature flag (TRUE), algorithm name
/// and the blob of `key`, and with `hostbound` allowed, OpenSSH's
/// host-bound method, followed by the server's host key. Nothing may
/// follow.
fn publickey(mut data: &[u8], key: &[u8], hostbound: bool) -> Option<()> {
    let method = take_string(&mut data)?;
    let bound = match method {
        b"publickey" => false,
        HOSTBOUND_METHOD if hostbound => true,
        _ => return None,
    };
    (take_byte(&mut data)? != 0).then_some(())?;
    take_string(&mut data)?; // algorithm name
    (take_string(&mut data)? == key).then_some(())?;
    if bound {
        take_string(&mut data)?; // server host key
    }
    data.is_empty().then_some(())
}

/// Takes an SSH `string` (a big-endian `u32` length, then that many bytes)
/// off the front of `data`.
fn take_string<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = data.split_first_chunk::<4>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    let (string, rest) = rest.split_at_checked(length)?;
    *data = rest;
    Some(string)
}

fn take_byte(data: &mut &[u8]) -> Option<u8> {
    let (&byte, rest) = data.split_first()?;
    *data = rest;
    Some(byte)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::testing::entry;
    use ssh_key::public::KeyData;
    use std::time::Duration;

    /// A fresh key's public half and its encoded blob.
    fn key_and_blob() -> (KeyData, Vec<u8>) {
        let laptop = entry("laptop", Duration::ZERO);
        let key = laptop.private_key.public_key().key_data().clone();
        let blob = testing::blob(&key);
        (key, blob)
    }

    fn sudo() -> Payload {
        Payload::Sudo {
            user: "alice".into(),
        }
    }

    fn login() -> Payload {
        Payload::Login {
            user: "alice".into(),
        }
    }

    /// Where `publickey` starts in a `sudo` challenge.
    fn method_at(challenge: &[u8]) -> usize {
        challenge
            .windows(9)
            .position(|w| w == b"publickey")
            .unwrap()
    }

    #[test]
    fn sudo_challenges_are_recognized() {
        let (key, blob) = key_and_blob();
        assert_eq!(
            Payload::of(&testing::sudo_challenge(&key, "alice"), &blob),
            sudo()
        );
        // The standard message type, in case the module uses it.
        let standard = testing::userauth(USERAUTH_REQUEST, &key, "alice", "pam_ssh_agent_auth");
        assert_eq!(Payload::of(&standard, &blob), sudo());
    }

    #[test]
    fn sudo_challenge_must_be_complete() {
        let (key, blob) = key_and_blob();
        let challenge = testing::sudo_challenge(&key, "alice");
        // Nothing may follow the key blob.
        let mut longer = challenge.clone();
        longer.extend_from_slice(b"more");
        assert_eq!(Payload::of(&longer, &blob), Payload::Unknown);
        // Every field up to the key blob must be there.
        for cut in 0..challenge.len() {
            assert_ne!(
                Payload::of(&challenge[..cut], &blob),
                sudo(),
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn sudo_service_must_match_exactly() {
        let (key, blob) = key_and_blob();
        for service in [
            "pam_ssh_agent_auth2",
            "PAM_SSH_AGENT_AUTH",
            "ssh-connection",
        ] {
            let other = testing::userauth(USERAUTH_TRUST_REQUEST, &key, "alice", service);
            assert_ne!(Payload::of(&other, &blob), sudo(), "{service}");
        }
    }

    #[test]
    fn sudo_challenge_must_be_a_public_key_request() {
        let (key, blob) = key_and_blob();
        let challenge = testing::sudo_challenge(&key, "alice");
        let at = method_at(&challenge);
        // The method must be a public key.
        let mut not_publickey = challenge.clone();
        not_publickey[at + 8] = b'z';
        // The flag must be TRUE.
        let mut no_signature = challenge;
        no_signature[at + 9] = 0;
        let other_type = testing::userauth(51, &key, "alice", "pam_ssh_agent_auth");
        // Only `ssh` logins may be host-bound.
        let hostbound_sudo = testing::UserAuth {
            kind: USERAUTH_TRUST_REQUEST,
            user: "alice",
            service: "pam_ssh_agent_auth",
            method: "publickey-hostbound-v00@openssh.com",
        }
        .data(&key);
        for data in [not_publickey, no_signature, other_type, hostbound_sudo] {
            assert_eq!(Payload::of(&data, &blob), Payload::Unknown);
        }
    }

    #[test]
    fn key_blob_must_be_the_key_asked_to_sign_with() {
        let (key, _) = key_and_blob();
        let (_, other_blob) = key_and_blob();
        for data in [
            testing::sudo_challenge(&key, "alice"),
            testing::ssh_login(&key, "alice"),
        ] {
            assert_eq!(Payload::of(&data, &other_blob), Payload::Unknown);
        }
    }

    #[test]
    fn ssh_logins_are_recognized() {
        let (key, blob) = key_and_blob();
        let ssh_login = testing::ssh_login(&key, "alice");
        assert_eq!(Payload::of(&ssh_login, &blob), login());
        let mut longer = ssh_login.clone();
        longer.push(0);
        assert_eq!(Payload::of(&longer, &blob), Payload::Unknown);
        for cut in 0..ssh_login.len() {
            assert_ne!(
                Payload::of(&ssh_login[..cut], &blob),
                login(),
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn host_bound_logins_need_the_host_key() {
        let (key, blob) = key_and_blob();
        // OpenSSH 8.9+ logs in with "publickey-hostbound-v00@openssh.com"
        // where the server supports it, with the server's host key last.
        let hostbound = testing::UserAuth {
            kind: USERAUTH_REQUEST,
            user: "alice",
            service: "ssh-connection",
            method: "publickey-hostbound-v00@openssh.com",
        }
        .data(&key);
        assert_eq!(Payload::of(&hostbound, &blob), login());
        let mut no_host_key = hostbound.clone();
        no_host_key.truncate(hostbound.len() - blob.len() - 4);
        assert_eq!(Payload::of(&no_host_key, &blob), Payload::Unknown);
    }

    #[test]
    fn other_data_is_sshsig_or_unknown() {
        let (_, blob) = key_and_blob();
        let cases = [
            (
                testing::sshsig("git"),
                Payload::Sshsig {
                    namespace: Some("git".into()),
                },
            ),
            (b"SSHSIG".to_vec(), Payload::Sshsig { namespace: None }),
            (b"pam_ssh_agent_auth challenge".to_vec(), Payload::Unknown),
            (Vec::new(), Payload::Unknown),
        ];
        for (data, expected) in cases {
            assert_eq!(Payload::of(&data, &blob), expected);
        }
    }

    #[test]
    fn payload_labels_are_safe_to_show() {
        let (key, blob) = key_and_blob();
        let long = format!("an SSH login as user {}…", "x".repeat(MAX_LABEL_CHARS));
        let cases = [
            (
                testing::sudo_challenge(&key, "alice"),
                "a sudo challenge for user alice".to_owned(),
            ),
            (
                testing::sudo_challenge(&key, "root\x1b[2K\nok"),
                "a sudo challenge for user root\\u{1b}[2K\\u{a}ok".to_owned(),
            ),
            (testing::ssh_login(&key, &"x".repeat(1000)), long),
            (
                testing::sshsig("file"),
                "an ssh-keygen -Y sign signature, namespace file".to_owned(),
            ),
            (
                b"SSHSIG".to_vec(),
                "an ssh-keygen -Y sign signature".to_owned(),
            ),
            (b"anything".to_vec(), "unrecognized data".to_owned()),
        ];
        for (data, label) in cases {
            assert_eq!(Payload::of(&data, &blob).to_string(), label);
        }
    }
}

/// Signature request data for tests, as real clients send it.
#[cfg(test)]
pub mod testing {
    use super::*;
    use ssh_key::HashAlg;
    use ssh_key::public::KeyData;

    /// What `pam_ssh_agent_auth` asks to sign when `user` runs `sudo` with
    /// `key` ([`Payload::userauth`]).
    pub fn sudo_challenge(key: &KeyData, user: &str) -> Vec<u8> {
        userauth(USERAUTH_TRUST_REQUEST, key, user, "pam_ssh_agent_auth")
    }

    /// What `ssh` asks to sign to log in as `user` with `key`.
    pub fn ssh_login(key: &KeyData, user: &str) -> Vec<u8> {
        userauth(USERAUTH_REQUEST, key, user, "ssh-connection")
    }

    /// What `ssh-keygen -Y sign -n <namespace>` asks to sign.
    pub fn sshsig(namespace: &str) -> Vec<u8> {
        ssh_key::SshSig::signed_data(namespace, HashAlg::Sha512, b"a commit").unwrap()
    }

    /// A public key user authentication request of message type `kind`.
    pub fn userauth(kind: u8, key: &KeyData, user: &str, service: &str) -> Vec<u8> {
        UserAuth {
            kind,
            user,
            service,
            method: "publickey",
        }
        .data(key)
    }

    /// The fields of a user authentication request that tests vary.
    pub struct UserAuth<'a> {
        pub kind: u8,
        pub user: &'a str,
        pub service: &'a str,
        pub method: &'a str,
    }

    impl UserAuth<'_> {
        /// The request's data, for a signature with `key`.
        pub fn data(&self, key: &KeyData) -> Vec<u8> {
            let mut data = Vec::new();
            [7u8; 32].as_slice().encode(&mut data).unwrap(); // session identifier
            self.kind.encode(&mut data).unwrap();
            self.user.encode(&mut data).unwrap();
            self.service.encode(&mut data).unwrap();
            self.method.encode(&mut data).unwrap();
            1u8.encode(&mut data).unwrap();
            key.algorithm().as_str().encode(&mut data).unwrap();
            blob(key).encode(&mut data).unwrap();
            if self.method == "publickey-hostbound-v00@openssh.com" {
                // The server's host key; any key will do.
                blob(key).encode(&mut data).unwrap();
            }
            data
        }
    }

    /// The encoded public key, as in a request's data and credential.
    pub fn blob(key: &KeyData) -> Vec<u8> {
        let mut blob = Vec::new();
        key.encode(&mut blob).unwrap();
        blob
    }
}
