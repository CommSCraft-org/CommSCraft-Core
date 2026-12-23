//! NTLM test mode: the server side of connectionless NTLMv2 as MS-SIPAE uses it.
//!
//! **Not in the BSI profile** (SRV-SR-02, `docs/bsi/krypto-abgleich.md` K9): NTLM rests on
//! MD4/MD5/RC4 and the stored secret is password-equivalent. It exists only to test clients
//! without a directory; the program switches it on only with `insecure = true` and says so at
//! every start.
//!
//! Sources: [MS-NLMP] 20261110 §2.2.1.2 CHALLENGE_MESSAGE (pp. 22–25), §2.2.1.3
//! AUTHENTICATE_MESSAGE (pp. 25–30), §2.2.2.1 AV_PAIR (pp. 30–33), §2.2.2.7
//! NTLMv2_CLIENT_CHALLENGE (p. 36), §3.2.5.1.2 server checks (pp. 53–56), §3.2.5.2 connectionless
//! (pp. 56–57), §3.3.2 NTLMv2 (p. 60); [MS-SIPAE] 20250520 §3.3.5.2 (pp. 34–37). Key derivation,
//! NTOWFv2 and the SIP signature come from the CommSCraft client crates (`commscraft-ntlm`,
//! `commscraft-sipae::NtlmMic`), so both sides compute them with the same code.
//!
//! Checks (all fail closed): message bounds; the client's flags include NTLMv2 with extended
//! session security, 128-bit keys, key exchange and signing; the NTLMv2 blob carries exactly the
//! timestamp of our CHALLENGE (so a response cannot be replayed into another exchange, and
//! MaxLifetime is that of the exchange); NTProofStr in constant time; the MIC when the client
//! announces one; one AUTHENTICATE per exchange. No anonymous or guest sessions, no LM.

use commscraft_core_auth::{Accepted, NtlmAcceptor, NtlmExchange};
use commscraft_ntlm::messages::{av, flags, REQUIRED};
use commscraft_ntlm::{encrypt_session_key, nt_proof_str, ntowf_v2, session_base_key};
use commscraft_sipae::NtlmMic;
use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
/// Upper bound of an AUTHENTICATE_MESSAGE (inference: real ones are well below 2 KiB).
pub const MAX_AUTHENTICATE: usize = 8 * 1024;
/// Seconds between 1601-01-01 and 1970-01-01 (FILETIME epoch).
const FILETIME_UNIX_OFFSET: u64 = 11_644_473_600;

/// Flags the server offers (§2.2.2.5; connectionless always with key exchange, §3.2.5.2.1).
pub const OFFERED: u32 = flags::UNICODE
    | flags::REQUEST_TARGET
    | flags::SIGN
    | flags::DATAGRAM
    | flags::NTLM
    | flags::ALWAYS_SIGN
    | flags::TARGET_TYPE_DOMAIN
    | flags::EXTENDED_SESSIONSECURITY
    | flags::TARGET_INFO
    | flags::N128
    | flags::KEY_EXCH;

/// A test account.
pub struct TestUser {
    /// User name (compared case-insensitively, §3.2.5.1.2 note).
    pub user: String,
    pub password: Zeroizing<String>,
    /// The principal the directory knows, e.g. `ntlmtest@EXAMPLE.TEST`.
    pub principal: String,
}

impl std::fmt::Debug for TestUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "TestUser {{ user: {:?}, password: <redacted> }}",
            self.user
        )
    }
}

/// Names announced in the CHALLENGE (target name and AV pairs).
#[derive(Debug, Clone)]
pub struct Names {
    pub netbios_domain: String,
    pub dns_domain: String,
    pub netbios_computer: String,
    pub dns_computer: String,
}

/// Fills a buffer from the OS random source; `false` when there is none.
pub type RandomSource = Box<dyn FnMut(&mut [u8]) -> bool + Send>;

/// Starts NTLM exchanges for the configured test users.
pub struct NtlmTestMode {
    users: Arc<Vec<TestUser>>,
    names: Names,
    random: RandomSource,
}

impl NtlmTestMode {
    /// `random` fills a buffer from the OS (false: no entropy, the exchange is refused).
    pub fn new(users: Vec<TestUser>, names: Names, random: RandomSource) -> Self {
        Self {
            users: Arc::new(users),
            names,
            random,
        }
    }
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn from_utf16le(b: &[u8]) -> Option<String> {
    if b.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| {
            u16::from_le_bytes([
                c.first().copied().unwrap_or(0),
                c.get(1).copied().unwrap_or(0),
            ])
        })
        .collect();
    String::from_utf16(&units).ok()
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([*s.first()?, *s.get(1)?]))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    let mut a = [0u8; 4];
    a.copy_from_slice(s);
    Some(u32::from_le_bytes(a))
}

/// A `Len, MaxLen, Offset` field; the bytes and the offset (for the payload-start check).
fn field_at(b: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = usize::from(u16_at(b, at)?);
    let off = usize::try_from(u32_at(b, at.checked_add(4)?)?).ok()?;
    if len == 0 {
        return Some((&[], usize::MAX));
    }
    Some((b.get(off..off.checked_add(len)?)?, off))
}

fn put_field(
    header: &mut Vec<u8>,
    payload_offset: usize,
    payload: &mut Vec<u8>,
    data: &[u8],
) -> Option<()> {
    let len = u16::try_from(data.len()).ok()?;
    let off = u32::try_from(payload_offset.checked_add(payload.len())?).ok()?;
    header.extend_from_slice(&len.to_le_bytes());
    header.extend_from_slice(&len.to_le_bytes());
    header.extend_from_slice(&off.to_le_bytes());
    payload.extend_from_slice(data);
    Some(())
}

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> Option<[u8; 16]> {
    let mut m = <Hmac<Md5> as KeyInit>::new_from_slice(key).ok()?;
    for p in parts {
        m.update(p);
    }
    let out = m.finalize().into_bytes();
    let mut a = [0u8; 16];
    a.copy_from_slice(out.as_slice().get(..16)?);
    Some(a)
}

/// The CHALLENGE_MESSAGE (§2.2.1.2) without a Version field (VERSION not offered).
fn challenge_message(
    names: &Names,
    server_challenge: [u8; 8],
    timestamp: [u8; 8],
) -> Option<Vec<u8>> {
    let mut info = Vec::new();
    for (id, value) in [
        (2u16, utf16le(&names.netbios_domain)),
        (1, utf16le(&names.netbios_computer)),
        (4, utf16le(&names.dns_domain)),
        (3, utf16le(&names.dns_computer)),
        (av::TIMESTAMP, timestamp.to_vec()),
    ] {
        info.extend_from_slice(&id.to_le_bytes());
        info.extend_from_slice(&u16::try_from(value.len()).ok()?.to_le_bytes());
        info.extend_from_slice(&value);
    }
    info.extend_from_slice(&[0, 0, 0, 0]); // MsvAvEOL
    const PAYLOAD: usize = 48;
    let mut header = SIGNATURE.to_vec();
    header.extend_from_slice(&2u32.to_le_bytes());
    let mut payload = Vec::new();
    put_field(
        &mut header,
        PAYLOAD,
        &mut payload,
        &utf16le(&names.netbios_domain),
    )?;
    header.extend_from_slice(&OFFERED.to_le_bytes());
    header.extend_from_slice(&server_challenge);
    header.extend_from_slice(&[0; 8]);
    put_field(&mut header, PAYLOAD, &mut payload, &info)?;
    header.extend_from_slice(&payload);
    Some(header)
}

impl NtlmAcceptor for NtlmTestMode {
    fn start(&mut self, now: u64) -> Result<Box<dyn NtlmExchange>, String> {
        let mut server_challenge = [0u8; 8];
        if !(self.random)(&mut server_challenge) {
            return Err("no random source".into());
        }
        let timestamp = now
            .saturating_add(FILETIME_UNIX_OFFSET)
            .saturating_mul(10_000_000)
            .to_le_bytes();
        let raw =
            challenge_message(&self.names, server_challenge, timestamp).ok_or("names too long")?;
        Ok(Box::new(Exchange {
            users: self.users.clone(),
            raw,
            server_challenge,
            timestamp,
            used: false,
        }))
    }
}

struct Exchange {
    users: Arc<Vec<TestUser>>,
    raw: Vec<u8>,
    server_challenge: [u8; 8],
    timestamp: [u8; 8],
    used: bool,
}

/// The client's AV pairs in the NTLMv2 blob: MsvAvFlags, if any (bounded walk).
fn av_flags(mut b: &[u8]) -> Result<u32, &'static str> {
    for _ in 0..64 {
        let id = u16_at(b, 0).ok_or("AV list")?;
        let len = usize::from(u16_at(b, 2).ok_or("AV list")?);
        let value = b.get(4..4 + len).ok_or("AV list")?;
        if id == av::EOL {
            return Ok(0);
        }
        if id == av::FLAGS {
            return u32_at(value, 0).ok_or("AV flags");
        }
        b = b.get(4 + len..).ok_or("AV list")?;
    }
    Err("AV list too long")
}

impl NtlmExchange for Exchange {
    fn challenge(&self) -> Vec<u8> {
        self.raw.clone()
    }

    fn authenticate(&mut self, msg: &[u8]) -> Result<Accepted, String> {
        if std::mem::replace(&mut self.used, true) {
            return Err("exchange already used".into());
        }
        if msg.len() > MAX_AUTHENTICATE || msg.get(..8) != Some(SIGNATURE.as_slice()) {
            return Err("not an NTLM message".into());
        }
        if u32_at(msg, 8) != Some(3) {
            return Err("not an AUTHENTICATE_MESSAGE".into());
        }
        let bad = || "bad field".to_string();
        let (_lm, o1) = field_at(msg, 12).ok_or_else(bad)?;
        let (nt, o2) = field_at(msg, 20).ok_or_else(bad)?;
        let (domain, o3) = field_at(msg, 28).ok_or_else(bad)?;
        let (user, o4) = field_at(msg, 36).ok_or_else(bad)?;
        let (_ws, o5) = field_at(msg, 44).ok_or_else(bad)?;
        let (enc_key, o6) = field_at(msg, 52).ok_or_else(bad)?;
        let neg = u32_at(msg, 60).ok_or_else(bad)?;
        if neg & REQUIRED != REQUIRED || neg & flags::KEY_EXCH == 0 {
            return Err("the client's flags are too weak".into());
        }
        let payload_start = [o1, o2, o3, o4, o5, o6]
            .into_iter()
            .min()
            .unwrap_or(usize::MAX);
        // NTLMv2 response: NTProofStr (16) ‖ temp (§2.2.2.7: 28 bytes before the AV pairs).
        let (proof, temp) = (nt.get(..16).ok_or_else(bad)?, nt.get(16..).ok_or_else(bad)?);
        if temp.len() < 28 + 4 || temp.first() != Some(&1) || temp.get(1) != Some(&1) {
            return Err("not an NTLMv2 response".into());
        }
        if temp.get(8..16) != Some(self.timestamp.as_slice()) {
            return Err("the response is not for this challenge".into());
        }
        let client_flags = av_flags(temp.get(28..).ok_or_else(bad)?)?;
        let user = from_utf16le(user).ok_or_else(bad)?;
        let domain = from_utf16le(domain).ok_or_else(bad)?;
        if user.is_empty() || enc_key.len() != 16 {
            return Err("no user or no session key".into());
        }
        let account = self
            .users
            .iter()
            .find(|u| u.user.to_lowercase() == user.to_lowercase())
            .ok_or("unknown user")?;
        let mut key = ntowf_v2(&account.password, &user, &domain);
        let expected = nt_proof_str(&key, self.server_challenge, temp);
        let ok = bool::from(expected.ct_eq(proof));
        let mut proof16 = [0u8; 16];
        proof16.copy_from_slice(proof);
        let mut kek = session_base_key(&key, &proof16);
        key.zeroize();
        if !ok {
            kek.zeroize();
            return Err("wrong response".into());
        }
        let mut enc = [0u8; 16];
        enc.copy_from_slice(enc_key);
        let mut exported = encrypt_session_key(&kek, enc); // RC4K is its own inverse.
        kek.zeroize();
        if client_flags & 0x2 != 0 {
            // MIC at offset 72 (after the 8-byte Version), before the payload (§2.2.1.3).
            if payload_start < 88 {
                exported.zeroize();
                return Err("no room for the MIC".into());
            }
            let mic = msg.get(72..88).ok_or_else(bad)?;
            let mut zeroed = msg.to_vec();
            if let Some(slot) = zeroed.get_mut(72..88) {
                slot.fill(0);
            }
            let want = hmac_md5(&exported, &[&self.raw, &zeroed]).ok_or_else(bad)?;
            if !bool::from(want.ct_eq(mic)) {
                exported.zeroize();
                return Err("wrong MIC".into());
            }
        }
        let mic = NtlmMic::server(&exported);
        exported.zeroize();
        Ok(Accepted {
            principal: account.principal.clone(),
            mic: Box::new(mic),
            lifetime: None,
        })
    }
}

#[cfg(test)]
mod tests;
