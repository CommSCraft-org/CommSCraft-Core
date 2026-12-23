//! TLS records from `gssapi-data` into the server's TLS-DSK handshake (rustls adapter); the
//! input is split at `\0` into round trips. Also the certificate-to-principal reader.
#![no_main]
use commscraft_core_auth::TlsDskAcceptor;
use commscraft_core_tlsdsk::{identity, RustlsTlsDsk};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::{Mutex, OnceLock};

static SERVER: OnceLock<Option<Mutex<RustlsTlsDsk>>> = OnceLock::new();

fn server() -> Option<Mutex<RustlsTlsDsk>> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).ok()?;
    let cert = rcgen::CertificateParams::new(vec!["cs01.example.test".into()])
        .ok()?
        .self_signed(&key)
        .ok()?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).ok()?;
    RustlsTlsDsk::new(
        vec![cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        roots,
    )
    .ok()
    .map(Mutex::new)
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = identity(data);
    let Some(s) = SERVER.get_or_init(server).as_ref() else {
        return;
    };
    let Ok(mut s) = s.lock() else {
        return;
    };
    let Ok(mut h) = s.start() else {
        return;
    };
    for part in data.split(|b| *b == 0).take(4) {
        if h.step(part).is_err() {
            break;
        }
    }
});
