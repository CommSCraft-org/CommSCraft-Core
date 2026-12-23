//! SRV-SR-47: TLS channel binding for HTTP Negotiate (Kerberos inside TLS).
//!
//! `tls-server-end-point` ([RFC 5929] §4): the bytes `tls-server-end-point:` followed by the
//! hash of the server's certificate (DER). §4.1 picks the hash: the one of the certificate's
//! signature algorithm, SHA-256 for MD5 and SHA-1. An algorithm without a single hash
//! (Ed25519, RSASSA-PSS) has no defined binding here. The value goes into the application data
//! of the GSS channel bindings ([RFC 2743] §1.1.6); the Kerberos mechanism carries their MD5
//! hash in the authenticator checksum ([RFC 4121] §4.1.1.2, documented). Windows' Extended
//! Protection for Authentication uses the same binding for HTTP (inference, not checked here).
//!
//! `tls-unique` is unsafe without the extended master secret and not defined for TLS 1.3
//! ([RFC 9266] §1); `tls-exporter` is defined for TLS 1.3 but not used by HTTP Negotiate
//! clients (inference). The end-point binding works with both versions.

use sha2::{Digest, Sha256, Sha384, Sha512};

pub const PREFIX: &[u8] = b"tls-server-end-point:";

// Signature algorithm OIDs (content bytes): RFC 8017 App. C, RFC 5758 §3.2, RFC 3279 §2.2.
const MD5_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04];
const SHA1_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const SHA384_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const SHA512_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const SHA1_ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
const SHA256_ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const SHA384_ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const SHA512_ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];

/// One DER element: (tag, content, the rest after it). Definite lengths up to 4 bytes.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&first, mut b) = b.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || b.len() < n {
            return None;
        }
        let (bytes, rest) = b.split_at(n);
        b = rest;
        bytes.iter().fold(0usize, |a, &x| (a << 8) | usize::from(x))
    };
    if b.len() < len {
        return None;
    }
    let (content, rest) = b.split_at(len);
    Some((tag, content, rest))
}

/// The certificate's `signatureAlgorithm` OID (RFC 5280 §4.1.1.2).
fn signature_oid(cert: &[u8]) -> Option<&[u8]> {
    let (0x30, certificate, _) = tlv(cert)? else {
        return None;
    };
    let (0x30, _tbs, rest) = tlv(certificate)? else {
        return None;
    };
    let (0x30, algorithm, _) = tlv(rest)? else {
        return None;
    };
    let (0x06, oid, _) = tlv(algorithm)? else {
        return None;
    };
    Some(oid)
}

/// The `tls-server-end-point` binding of a certificate (DER).
pub fn tls_server_end_point(cert: &[u8]) -> Result<Vec<u8>, &'static str> {
    let oid = signature_oid(cert).ok_or("the certificate cannot be read")?;
    let hash = match oid {
        MD5_RSA | SHA1_RSA | SHA1_ECDSA | SHA256_RSA | SHA256_ECDSA => {
            Sha256::digest(cert).to_vec()
        }
        SHA384_RSA | SHA384_ECDSA => Sha384::digest(cert).to_vec(),
        SHA512_RSA | SHA512_ECDSA => Sha512::digest(cert).to_vec(),
        _ => {
            return Err(
                "the certificate's signature algorithm has no tls-server-end-point hash \
                 (RFC 5929 §4.1)",
            )
        }
    };
    let mut out = PREFIX.to_vec();
    out.extend_from_slice(&hash);
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Expected values recomputed with `sha384sum`/`sha256sum`/`sha512sum` over the DER files
    /// (self-signed test certificates for web.example.test).
    #[test]
    fn the_hash_follows_the_signature_algorithm() {
        for (der, want) in [
            (
                &include_bytes!("testdata/ec384.der")[..],
                "c269fda031903bddb6add630f25957a32322ecf77318e91f9cc850e3d7f7802196076390319c17741350c64af9198487",
            ),
            (
                &include_bytes!("testdata/ec256.der")[..],
                "448222b605a7302b3a05037e412ccea404e61bc11fed9be64d1f3e089098e9a8",
            ),
            // SHA-1 signature: SHA-256 (§4.1).
            (
                &include_bytes!("testdata/rsa1.der")[..],
                "c83ad92bb4d900a230843db9d5fe0dce1fa93c6fa83de9bdec7a0e3e7857d2e2",
            ),
            (
                &include_bytes!("testdata/rsa512.der")[..],
                "fb760f44017cf2e53eb3fcdbafd7156d09bfcc78b2f5f7305b0420f61a9fd8705c45da7bb28d862d8e950e61b3fa9a1417868b5698230d76fec257ea359208c3",
            ),
        ] {
            let b = tls_server_end_point(der).unwrap();
            assert_eq!(&b[..PREFIX.len()], PREFIX);
            assert_eq!(hex(&b[PREFIX.len()..]), want);
        }
    }

    #[test]
    fn certificates_without_a_defined_hash_or_unreadable_ones_have_no_binding() {
        assert!(tls_server_end_point(include_bytes!("testdata/ed25519.der")).is_err());
        for bad in [
            &b""[..],
            b"\x30",
            b"\x30\x84\xff\xff\xff\xff",
            b"\x31\x00",
            b"\x30\x03\x30\x01",
        ] {
            assert!(tls_server_end_point(bad).is_err());
        }
        let der = include_bytes!("testdata/ec384.der");
        for n in 0..der.len() {
            assert!(tls_server_end_point(&der[..n]).is_err(), "cut at {n}");
        }
    }
}
