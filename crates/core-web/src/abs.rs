//! Address book files ([MS-ABS] 20250520) from the address book imported from the directory
//! (`commscraft-core-ldap`), served under the virtual directory that provisioning announces as
//! `absInternalServerUrl`/`absExternalServerUrl` ([MS-SIPREGE] 20250819 §2.2.2.5.1, p. 26).
//!
//! - One full file per import day, `F-XXXX.lsabs` (XXXX = days since 2001-01-01, four hex
//!   digits; [MS-ABS] §1.3, pp. 9–10). Delta files are not written: a client asks for them
//!   first and takes the full file after the 404 ([MS-ABS] §1.3, p. 10; inference from the
//!   client's order of requests). Device files (`.dabs`) are not written either.
//! - Layout: ABF_FULL_HEADER, ABF_NORMALIZATION_RULES (empty: numbers are stored as imported,
//!   UseNormalizationRules 0), ABF_ATTRIBUTES, ABF_CONTACTS with the sentinel, ABF_FULL_TRAILER,
//!   ABF_TRAILER_LENGTH (§2.2.3–§2.2.14, pp. 18–24). Header field order as the field
//!   descriptions and the hex example give it (CreationDate, NumberOfAttributes,
//!   MaximumAttributeId, UseNormalizationRules; the client reads real SfB files that way).
//! - Compression: blocks of at most 0x10000 bytes stored uncompressed (CompressedSize =
//!   DecompressedSize) with their CRC-32 (§2.2.1–§2.2.2, pp. 17–18): linear in the size of the
//!   book, which matters at 100 000 users.
//! - Hash (§2.2.12, p. 23): any function, the same for all files: the first two bytes of the
//!   SHA-256 of everything before the trailer (inference; [MS-ABS] §6 is only an example).
//! - Contents: enabled people with a SIP address or a mail address; groups are found through
//!   DLX (design). Authentication as for DLX (SRV-SR-20): HTTP Negotiate with Kerberos only,
//!   checked by the adapter.

use crate::{Request, Response};
use commscraft_core_store::{AddressBook, Person};
use sha2::{Digest, Sha256};

/// The virtual directory, as SfB serves it (observed on the wire: `…/abs/handler/F-XXXX.lsabs`).
pub const PATH: &str = "/abs/handler";
/// Days since 1970-01-01 of 2001-01-01, the day 0 of the file names ([MS-ABS] §1.3, p. 10).
const DAY_ZERO: u64 = 11_323;
/// Largest block ([MS-ABS] §2.2.2, p. 18).
const MAX_BLOCK: usize = 0x10000;
/// FileType of a full file ([MS-ABS] §2.2.3, p. 18).
const FULL_FILE: [u8; 16] = [
    0x76, 0x6c, 0xe1, 0x44, 0xfd, 0x0a, 0xa9, 0x40, 0x8b, 0x63, 0x5f, 0xe9, 0xb0, 0x81, 0x73, 0x8f,
];
/// ABF_ATTRIBUTE_FLAGS_EMAIL (§2.1.1, p. 14).
const FLAG_EMAIL: u32 = 0x0000_0400;

/// The attributes of the file: Id, client field (high byte of the flags, §2.1.4, pp. 16–17),
/// extra flags, the directory attribute name. Ids below 256: one-byte Ids in the contacts.
const ATTRIBUTES: [(u8, u32, u32, &str); 10] = [
    (1, 0x01, 0, "givenName"),
    (2, 0x02, 0, "sn"),
    (3, 0x03, 0, "displayName"),
    (4, 0x04, 0, "title"),
    (5, 0x06, 0, "company"),
    (6, 0x07, 0, "physicalDeliveryOfficeName"),
    (7, 0x08, 0, "msRTCSIP-PrimaryUserAddress"),
    (8, 0x09, 0, "telephoneNumber"),
    (9, 0x0B, 0, "mobile"),
    (10, 0x0E, FLAG_EMAIL, "mail"),
];

/// The file of one import.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct File {
    /// `F-XXXX.lsabs`; empty when there is no book yet.
    pub name: String,
    /// The compressed file as served.
    pub bytes: Vec<u8>,
    /// Contacts in the file.
    pub contacts: usize,
}

/// The day number of the file names for a Unix time; `None` before 2001 or after 2180.
pub fn day(unix: u64) -> Option<u16> {
    u16::try_from((unix / 86_400).checked_sub(DAY_ZERO)?).ok()
}

fn values(p: &Person) -> [Option<&String>; 10] {
    [
        p.given_name.as_ref(),
        p.surname.as_ref(),
        p.display_name.as_ref(),
        p.title.as_ref(),
        p.company.as_ref(),
        p.office.as_ref(),
        p.sip.as_ref(),
        p.phone.as_ref(),
        p.mobile.as_ref(),
        p.mail.as_ref(),
    ]
}

fn guid(id: &str) -> Option<[u8; 16]> {
    let mut g = [0u8; 16];
    if id.len() != 32 {
        return None;
    }
    for (i, slot) in g.iter_mut().enumerate() {
        *slot = u8::from_str_radix(id.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    (g != [0u8; 16]).then_some(g)
}

fn u16_le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn u32_le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// The decompressed full file (§2.2.3–§2.2.14).
pub fn full_file(book: &AddressBook, created: u16) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    out.extend_from_slice(&FULL_FILE);
    u16_le(&mut out, created);
    u16_le(&mut out, u16::try_from(ATTRIBUTES.len()).ok()?);
    let max_id = ATTRIBUTES.iter().map(|a| a.0).max().unwrap_or(0);
    u16_le(&mut out, u16::from(max_id));
    u16_le(&mut out, 0);
    out.extend_from_slice(&[0u8; 128]);
    // No normalization rules (§2.2.5: Length 0, no Rules).
    u32_le(&mut out, 0);
    for (id, field, flags, name) in ATTRIBUTES {
        let len = u16::try_from(2 + 4 + name.len() + 1).ok()?;
        u16_le(&mut out, len);
        u16_le(&mut out, u16::from(id));
        u32_le(&mut out, (field << 24) | flags);
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    let mut count = 0usize;
    for p in book.people.iter().filter(|p| p.enabled) {
        if p.sip.is_none() && p.mail.is_none() {
            continue;
        }
        let Some(g) = guid(&p.id) else { continue };
        let mut body = Vec::new();
        let mut n = 0u16;
        for ((id, ..), v) in ATTRIBUTES.iter().zip(values(p)) {
            // Values were checked at import (no NUL, bounded length).
            let Some(v) = v.filter(|v| !v.is_empty() && !v.contains('\0')) else {
                continue;
            };
            body.push(*id);
            body.extend_from_slice(v.as_bytes());
            body.push(0);
            n += 1;
        }
        let len = u16::try_from(16 + 2 + body.len()).ok()?;
        u16_le(&mut out, len);
        out.extend_from_slice(&g);
        u16_le(&mut out, n);
        out.extend_from_slice(&body);
        count += 1;
    }
    // The sentinel (§2.2.10: null Id, no attributes, Length 0x12).
    u16_le(&mut out, 0x12);
    out.extend_from_slice(&[0u8; 18]);
    let digest = Sha256::digest(&out);
    let hash = u16::from_le_bytes([*digest.first()?, *digest.get(1)?]);
    u16_le(&mut out, hash);
    u32_le(&mut out, u32::try_from(count).ok()?);
    u32_le(&mut out, 6);
    Some((out, count))
}

/// CRC-32 with the reflected polynomial 0xEDB88320, start and final XOR 0xFFFFFFFF ([MS-ABS]
/// §5.1, pp. 63–64).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for b in data {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                0xedb8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xffff_ffff
}

/// Blocks stored uncompressed (§2.2.1–§2.2.2: CompressedSize = DecompressedSize).
pub fn stored_blocks(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / MAX_BLOCK * 12 + 12);
    for chunk in data.chunks(MAX_BLOCK) {
        // A chunk is at most 0x10000 bytes: it fits into u32.
        let len = u32::try_from(chunk.len()).unwrap_or(0);
        u32_le(&mut out, crc32(chunk));
        u32_le(&mut out, len);
        u32_le(&mut out, len);
        out.extend_from_slice(chunk);
    }
    out
}

impl File {
    /// The file of an import; empty before the first import.
    pub fn build(book: &AddressBook) -> Self {
        let Some(created) = day(book.imported) else {
            return File::default();
        };
        match full_file(book, created) {
            Some((raw, contacts)) => File {
                name: format!("F-{created:04X}.lsabs"),
                bytes: stored_blocks(&raw),
                contacts,
            },
            None => File::default(),
        }
    }
}

/// Is this request for the address book files?
pub fn is_service(req: &Request) -> bool {
    req.path
        .get(..PATH.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(PATH))
        && req.path.get(PATH.len()..PATH.len() + 1) == Some("/")
}

/// Method check, then the Negotiate token for the adapter to accept.
pub fn begin(req: &Request) -> Result<Vec<u8>, Response> {
    accepts(req)?;
    crate::negotiate_token(req)
}

/// The request is one the service takes (method), before any authentication.
pub fn accepts(req: &Request) -> Result<(), Response> {
    if req.method != "GET" {
        let mut r = Response::new(405, "text/plain", Vec::new());
        r.headers.push(("allow", "GET".into()));
        return Err(r);
    }
    Ok(())
}

/// Answers an authenticated request: the current full file by its name, else 404 (also for
/// delta and device files, which are not written).
pub fn handle(req: &Request, file: &File) -> Response {
    let name = req.path.get(PATH.len() + 1..).unwrap_or_default();
    if file.name.is_empty() || !name.eq_ignore_ascii_case(&file.name) {
        return Response::new(404, "text/plain", Vec::new());
    }
    let mut r = Response::new(200, "application/octet-stream", file.bytes.clone());
    r.headers
        .push(("cache-control", "private, max-age=3600".into()));
    r
}

#[cfg(test)]
mod tests;
