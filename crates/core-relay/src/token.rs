//! Relay tokens: the user name and password a client gets from the Media Relay Authentication
//! Service and presents to the TURN server (SRV-SR-24).
//!
//! **Documented:** the token is a user name and password, valid for a limited time; the user
//! name contains the lifetime and a hash of the identity; both are made with keys the service
//! shares with the TURN server ([MS-AVEDGEA] 20250520 §1.3, p. 8; §3.1.5.7, p. 24) using a
//! keyed hash such as HMAC-SHA-256 (§5.1.1, p. 29).
//!
//! **Our design (inference, the format is the server's own):** one configured secret per key
//! (at least 32 bytes) gives two keys, one for the identity hash and one for the password
//! (HMAC-SHA-256 with distinct labels). The user name is 40 ASCII characters:
//! `c1` (format), the key id (2 hex digits), the expiry (12 hex digits, Unix seconds) and the
//! first 96 bits of the identity hash (24 hex digits). The password is HMAC-SHA-256 of the user
//! name under the password key, 64 hex digits. The TURN server needs no state to check a token:
//! it recomputes the password from the user name, so any node with the secret can serve it.
//! Key ids let a second, older secret stay valid while tokens issued with it run out.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Minimum length of a configured secret (256 bits, BSI TR-02102-1 for MAC keys).
pub const MIN_SECRET: usize = 32;
/// Length of a user name.
pub const USERNAME_LEN: usize = 40;
const FORMAT: &str = "c1";
const LABEL_IDENTITY: &[u8] = b"commscraft relay token identity v1";
const LABEL_PASSWORD: &[u8] = b"commscraft relay token password v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A secret shorter than [`MIN_SECRET`] bytes.
    ShortSecret,
    /// No secret, or two secrets with the same key id.
    Keys,
}

struct Key {
    id: u8,
    identity: Zeroizing<[u8; 32]>,
    password: Zeroizing<[u8; 32]>,
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC accepts keys of any length; the error branch cannot occur.
    let Ok(mut m) = <Hmac<Sha256> as KeyInit>::new_from_slice(key) else {
        return [0; 32];
    };
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The keys of the relay tokens. The first secret issues tokens; all verify them.
pub struct Keys {
    keys: Vec<Key>,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<u8> = self.keys.iter().map(|k| k.id).collect();
        f.debug_struct("Keys").field("ids", &ids).finish()
    }
}

/// A token as issued (both parts ASCII; the service sends them Base64-encoded).
pub struct Token {
    pub username: String,
    pub password: Zeroizing<String>,
}

/// A user name that checked out: when it expires, the identity hash (for limits per user) and
/// the password the client has to prove (the TURN long-term password).
pub struct Verified {
    pub expires: u64,
    pub identity: [u8; 12],
    pub password: Zeroizing<Vec<u8>>,
}

impl Keys {
    /// Keys from the configured secrets, the issuing one first.
    pub fn new(secrets: &[&[u8]]) -> Result<Self, Error> {
        let mut keys: Vec<Key> = Vec::new();
        for s in secrets {
            if s.len() < MIN_SECRET {
                return Err(Error::ShortSecret);
            }
            let id = Sha256::digest(s).first().copied().unwrap_or(0);
            if keys.iter().any(|k| k.id == id) {
                return Err(Error::Keys);
            }
            keys.push(Key {
                id,
                identity: Zeroizing::new(hmac(s, &[LABEL_IDENTITY])),
                password: Zeroizing::new(hmac(s, &[LABEL_PASSWORD])),
            });
        }
        if keys.is_empty() {
            return Err(Error::Keys);
        }
        Ok(Self { keys })
    }

    /// A token for `identity` that expires at `expires` (Unix seconds).
    pub fn issue(&self, identity: &str, expires: u64) -> Option<Token> {
        let key = self.keys.first()?;
        let hash = hmac(key.identity.as_slice(), &[identity.as_bytes()]);
        let username = format!(
            "{FORMAT}{:02x}{:012x}{}",
            key.id,
            expires.min(0xffff_ffff_ffff),
            hex(hash.get(..12)?)
        );
        let password = Zeroizing::new(hex(&hmac(key.password.as_slice(), &[username.as_bytes()])));
        Some(Token { username, password })
    }

    /// The identity hashes of `identity` under every key (what a token's user name carries),
    /// for revocation (SRV-SR-34).
    pub fn identity_hashes(&self, identity: &str) -> Vec<[u8; 12]> {
        self.keys
            .iter()
            .filter_map(|k| {
                let h = hmac(k.identity.as_slice(), &[identity.as_bytes()]);
                h.get(..12).and_then(|s| <[u8; 12]>::try_from(s).ok())
            })
            .collect()
    }

    /// Checks a user name as the TURN server receives it: format, a known key, not expired.
    pub fn verify(&self, username: &[u8], now: u64) -> Option<Verified> {
        if username.len() != USERNAME_LEN {
            return None;
        }
        let text = std::str::from_utf8(username).ok()?;
        if !text.is_ascii() || text.get(..2)? != FORMAT {
            return None;
        }
        let digits = text.get(2..)?;
        if !digits
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        let id = u8::from_str_radix(digits.get(..2)?, 16).ok()?;
        let expires = u64::from_str_radix(digits.get(2..14)?, 16).ok()?;
        if expires <= now {
            return None;
        }
        let key = self.keys.iter().find(|k| k.id == id)?;
        let mut identity = [0u8; 12];
        let hash = digits.get(14..)?;
        for (i, slot) in identity.iter_mut().enumerate() {
            let at = i.checked_mul(2)?;
            *slot = u8::from_str_radix(hash.get(at..at.checked_add(2)?)?, 16).ok()?;
        }
        let password = hex(&hmac(key.password.as_slice(), &[username]));
        Some(Verified {
            expires,
            identity,
            password: Zeroizing::new(password.into_bytes()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &[u8] = b"0123456789abcdef0123456789abcdef";
    const B: &[u8] = b"fedcba9876543210fedcba9876543210";

    #[test]
    fn a_token_verifies_until_it_expires() {
        let keys = Keys::new(&[A]).unwrap();
        let t = keys.issue("sip:alice@example.test", 1000).unwrap();
        assert_eq!(t.username.len(), USERNAME_LEN);
        assert!(t.username.starts_with("c1"));
        let v = keys.verify(t.username.as_bytes(), 999).unwrap();
        assert_eq!(v.expires, 1000);
        assert_eq!(v.password.as_slice(), t.password.as_bytes());
        assert!(keys.verify(t.username.as_bytes(), 1000).is_none());
        // The identity hash is the same for the same user, different for another.
        let u = keys.issue("sip:alice@example.test", 2000).unwrap();
        let w = keys.issue("sip:bob@example.test", 2000).unwrap();
        let ident = |t: &Token| keys.verify(t.username.as_bytes(), 0).unwrap().identity;
        assert_eq!(ident(&t), ident(&u));
        assert_ne!(ident(&t), ident(&w));
    }

    #[test]
    fn tokens_of_another_secret_or_altered_ones_fail() {
        let a = Keys::new(&[A]).unwrap();
        let b = Keys::new(&[B]).unwrap();
        let t = a.issue("sip:alice@example.test", 1000).unwrap();
        assert!(b.verify(t.username.as_bytes(), 0).is_none());
        // A later expiry gives another password: the client cannot extend its token.
        let mut longer = t.username.clone().into_bytes();
        longer[13] = b'f';
        let v = a.verify(&longer, 0).unwrap();
        assert_ne!(v.password.as_slice(), t.password.as_bytes());
        for bad in [
            &b""[..],
            b"c1",
            &t.username.as_bytes()[1..],
            t.username.to_uppercase().as_bytes(),
        ] {
            assert!(a.verify(bad, 0).is_none());
        }
        // Rotation: the old secret still verifies while the new one issues.
        let both = Keys::new(&[B, A]).unwrap();
        assert!(both.verify(t.username.as_bytes(), 0).is_some());
        let n = both.issue("sip:alice@example.test", 1000).unwrap();
        assert!(b.verify(n.username.as_bytes(), 0).is_some());
        assert!(a.verify(n.username.as_bytes(), 0).is_none());
    }

    #[test]
    fn weak_or_duplicate_secrets_are_refused() {
        assert_eq!(Keys::new(&[b"short"]).unwrap_err(), Error::ShortSecret);
        assert_eq!(Keys::new(&[]).unwrap_err(), Error::Keys);
        assert_eq!(Keys::new(&[A, A]).unwrap_err(), Error::Keys);
        assert!(!format!("{:?}", Keys::new(&[A]).unwrap()).contains("0123"));
    }
}
