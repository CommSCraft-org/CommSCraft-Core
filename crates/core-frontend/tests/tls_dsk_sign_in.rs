//! End to end without a network: the CommSCraft client's registrar signs in with TLS-DSK
//! ([MS-SIPAE] 20250520 §3.3.5.2, pp. 34–37): its certificate comes from the server's own
//! certificate service (`commscraft-core-certprov`), its TLS handshake (`commscraft-tlsdsk`) runs
//! against the server's rustls adapter (`commscraft-core-tlsdsk`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use commscraft_core_auth::{Accepted, Acceptor, Directory, Random};
use commscraft_core_certprov::{parse_request, CertIssuer};
use commscraft_core_frontend::{AuditEvent, AuthConfig, Core, Env, Output, RegistrarConfig};
use commscraft_core_tlsdsk::RustlsTlsDsk;
use commscraft_register::{
    Config as ClientConfig, Event, Password, Random as ClientRandom, Registrar as ClientRegistrar,
    TlsDskProvider, TlsDskStart,
};
use commscraft_sip_msg::Message;
use commscraft_sipae::Policy;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P384_SHA384,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::RootCertStore;
use std::sync::Arc;

const FQDN: &str = "cs01.example.test";
const STS: &str = "https://cs01.example.test/CertProv/CertProvisioningService.svc";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn ca(name: &str) -> (rcgen::Certificate, KeyPair, CertificateParams) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    (p.self_signed(&key).unwrap(), key, p)
}

/// The client side: one stored identity.
struct Provider {
    identity: Option<commscraft_tlsdsk::Identity>,
    roots: Arc<RootCertStore>,
}

impl TlsDskProvider for Provider {
    fn start(&mut self, target: &str) -> Result<TlsDskStart, String> {
        match self.identity.take() {
            Some(id) => Ok(TlsDskStart::Handshake(Box::new(
                commscraft_tlsdsk::Handshake::new(target, id, self.roots.clone())?,
            ))),
            None => Ok(TlsDskStart::NeedCertificate),
        }
    }
}

/// No Kerberos in these tests.
struct NoKerberos;

impl Acceptor for NoKerberos {
    fn accept(&mut self, _: &[u8]) -> Result<Accepted, String> {
        Err("no Kerberos".into())
    }
}

/// alice may sign in; `revoked_until`: her certificates issued until then are revoked
/// (SRV-SR-67; compared with the notBefore plus the issuer's back-dating, as the server does).
#[derive(Default)]
struct Dir {
    revoked_until: Option<u64>,
}

impl Directory for Dir {
    fn certificate_valid(&self, principal: &str, valid_from: u64) -> bool {
        assert_eq!(principal, "sip:alice@example.test");
        self.revoked_until
            .is_none_or(|t| valid_from.saturating_add(300) > t)
    }

    fn may_use(&self, principal: &str, aor: &str) -> bool {
        principal == "sip:alice@example.test" && aor == "sip:alice@example.test"
    }
}

struct Lcg(u32);

impl Random for Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0
    }
}

struct ClientRng(u8);

impl ClientRandom for ClientRng {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.0 = self.0.wrapping_add(53);
            *b = self.0;
        }
    }
}

struct Lab {
    core: Core,
    dir: Dir,
    client_roots: Arc<RootCertStore>,
    issuer: CertIssuer,
}

fn lab() -> Lab {
    let (server_ca, server_ca_key, server_ca_params) = ca("server CA");
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let leaf = CertificateParams::new(vec![FQDN.into()])
        .unwrap()
        .signed_by(&key, &rcgen::Issuer::new(server_ca_params, &server_ca_key))
        .unwrap();
    let (user_ca, user_key, _) = ca("user CA");
    let mut user_roots = RootCertStore::empty();
    user_roots.add(user_ca.der().clone()).unwrap();
    let acceptor = RustlsTlsDsk::new(
        vec![leaf.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        user_roots,
    )
    .unwrap();
    let core = Core::new(
        AuthConfig {
            realm: "SIP Communications Service".into(),
            fqdn: FQDN.into(),
            max_sas: 100,
        },
        RegistrarConfig {
            domains: vec!["example.test".into()],
            ..RegistrarConfig::default()
        },
    )
    .with_tls_dsk(Box::new(acceptor), STS.into());
    let mut client_roots = RootCertStore::empty();
    client_roots.add(server_ca.der().clone()).unwrap();
    Lab {
        core,
        dir: Dir::default(),
        client_roots: Arc::new(client_roots),
        issuer: CertIssuer::from_pem(&user_ca.pem(), &user_key.serialize_pem(), 180).unwrap(),
    }
}

/// A certificate for `entity` from `issuer`, requested the way the client requests it.
fn identity(issuer: &CertIssuer, entity: &str) -> commscraft_tlsdsk::Identity {
    let req = commscraft_tlsdsk::Request::generate(entity).unwrap();
    let xml = commscraft_ocauthws::certificate_request(
        &format!("sip:{entity}"),
        "{161CCE75-E0C7-5F60-BDD1-054099725B0B}",
        &req.csr,
        "{0f8fad5b-d9cb-469f-a165-70867728950e}",
    )
    .unwrap();
    let der = issuer
        .issue(&parse_request(&xml).unwrap(), now(), [5; 16])
        .unwrap();
    commscraft_tlsdsk::Identity::new(req, der).unwrap()
}

fn client(lab: &Lab, identity: Option<commscraft_tlsdsk::Identity>) -> ClientRegistrar<ClientRng> {
    let cfg = ClientConfig {
        aor: "sip:alice@example.test".into(),
        registrar_uri: "sip:example.test".into(),
        epid: "8248ca9ebb".into(),
        local_host: "192.0.2.1".into(),
        local_port: 4320,
        user_agent: "CommSCraft/test".into(),
        user: String::new(),
        domain: String::new(),
        workstation: String::new(),
        subnet: None,
        policy: Policy::default(),
        ntlm_legacy: false,
        transport: commscraft_register::Transport::Tls,
        auth: commscraft_register::AuthPolicy::default(),
    };
    ClientRegistrar::new(cfg, Password::new(String::new()), ClientRng(3))
        .unwrap()
        .with_tls_dsk(Box::new(Provider {
            identity,
            roots: lab.client_roots.clone(),
        }))
}

/// Runs the client against the server until it sends nothing more; returns all client events,
/// the audit events and the status codes the server sent.
fn sign_in(
    lab: &mut Lab,
    client: &mut ClientRegistrar<ClientRng>,
) -> (Vec<Event>, Vec<AuditEvent>, Vec<u16>) {
    let t = now();
    let mut rng = Lcg(5);
    let mut next = Some(client.start(t));
    let (mut events, mut audit, mut codes) = (Vec::new(), Vec::new(), Vec::new());
    let mut rounds = 0;
    while let Some(req) = next.take() {
        rounds += 1;
        assert!(rounds < 10, "too many rounds");
        let wire =
            commscraft_sip_msg::parse(&req.to_bytes().unwrap(), &Default::default()).unwrap();
        let mut env = Env {
            acceptor: &mut NoKerberos,
            directory: &lab.dir,
            rng: &mut rng,
        };
        for o in lab.core.on_message(1, &wire, t, &mut env) {
            match o {
                Output::Send(_, m) => {
                    let m: Message =
                        commscraft_sip_msg::parse(&m.to_bytes().unwrap(), &Default::default())
                            .unwrap();
                    if let Some(c) = m.status_code() {
                        codes.push(c);
                    }
                    let ev = client.on_message(&m, t);
                    next = ev.iter().find_map(|e| match e {
                        Event::Send(m) => Some(m.clone()),
                        _ => None,
                    });
                    events.extend(ev);
                }
                Output::Audit(a) => audit.push(a),
                Output::Close(_)
                | Output::SourceBlocked { .. }
                | Output::RoomsChanged
                | Output::UsersChanged(_)
                | Output::Cluster(..)
                | Output::Persist(..)
                | Output::Quality(_)
                | Output::QualityOverBudget => {
                    panic!("closed, blocked or cluster")
                }
            }
        }
    }
    (events, audit, codes)
}

#[test]
fn the_commscraft_registrar_signs_in_with_tls_dsk() {
    let mut lab = lab();
    let id = identity(&lab.issuer, "alice@example.test");
    let mut client = client(&lab, Some(id));
    let (events, audit, codes) = sign_in(&mut lab, &mut client);
    // 401 (challenge), 401 (server flight), 401 (finished), 200 (§4.4, pp. 47–50).
    assert_eq!(codes, [401, 401, 401, 200], "{events:?}");
    assert!(
        events.iter().any(|e| matches!(e, Event::Registered(_))),
        "{events:?}"
    );
    assert!(audit.iter().any(|a| matches!(
        a,
        AuditEvent::SignedIn { principal, .. } if principal == "sip:alice@example.test"
    )));
    assert_eq!(lab.core.registrar().len(), 1);
    assert_eq!(lab.core.authenticator().pending_handshakes(), 0);

    // Sign-out with the TLS-DSK security association.
    let bye = client.unregister(now()).unwrap();
    let wire = commscraft_sip_msg::parse(&bye.to_bytes().unwrap(), &Default::default()).unwrap();
    let mut env = Env {
        acceptor: &mut NoKerberos,
        directory: &lab.dir,
        rng: &mut Lcg(9),
    };
    let out = lab.core.on_message(1, &wire, now(), &mut env);
    let ok = out
        .iter()
        .any(|o| matches!(o, Output::Send(_, m) if m.status_code() == Some(200)));
    assert!(ok);
    assert!(lab.core.registrar().is_empty());
}

#[test]
fn a_certificate_for_another_user_gets_403() {
    let mut lab = lab();
    // A valid certificate of the server's CA, but for bob: the handshake completes, the
    // directory refuses (§3.3.5.2 step 9).
    let id = identity(&lab.issuer, "bob@example.test");
    let mut client = client(&lab, Some(id));
    let (events, audit, codes) = sign_in(&mut lab, &mut client);
    assert_eq!(codes.last(), Some(&403), "{events:?}");
    assert!(events.iter().any(|e| matches!(e, Event::Failed(_))));
    assert!(audit
        .iter()
        .any(|a| matches!(a, AuditEvent::Rejected { .. })));
    assert!(lab.core.registrar().is_empty());
    assert!(lab.core.authenticator().is_empty());
}

#[test]
fn a_certificate_of_a_foreign_ca_does_not_sign_in() {
    let mut lab = lab();
    let (other, other_key, _) = ca("foreign CA");
    let foreign = CertIssuer::from_pem(&other.pem(), &other_key.serialize_pem(), 30).unwrap();
    let mut client = client(&lab, Some(identity(&foreign, "alice@example.test")));
    let (events, _, codes) = sign_in(&mut lab, &mut client);
    assert!(!codes.contains(&200), "{codes:?} {events:?}");
    assert!(lab.core.registrar().is_empty());
    assert_eq!(lab.core.authenticator().pending_handshakes(), 0);
}

#[test]
fn without_a_certificate_the_client_is_sent_to_the_certificate_service() {
    let mut lab = lab();
    let mut client = client(&lab, None);
    let (events, _, codes) = sign_in(&mut lab, &mut client);
    assert_eq!(codes, [401]);
    // The challenge names the certificate service.
    let dbg = format!("{events:?}");
    assert!(
        dbg.contains("CertProvisioningService") || dbg.contains("Certificate"),
        "{dbg}"
    );
    assert!(lab.core.registrar().is_empty());
}

#[test]
fn a_revoked_certificate_gets_403_and_a_new_one_signs_in() {
    let mut lab = lab();
    let id = identity(&lab.issuer, "alice@example.test");
    // SRV-SR-67: every certificate of alice issued until now is revoked.
    lab.dir.revoked_until = Some(now());
    let mut c = client(&lab, Some(id));
    let (events, audit, codes) = sign_in(&mut lab, &mut c);
    assert_eq!(codes.last(), Some(&403), "{events:?}");
    assert!(audit.iter().any(|a| matches!(
        a,
        AuditEvent::Rejected { principal: Some(p), .. } if p == "sip:alice@example.test"
    )));
    assert!(lab.core.registrar().is_empty());
    assert!(lab.core.authenticator().is_empty());

    // A certificate issued after the revocation signs in.
    lab.dir.revoked_until = Some(now() - 1);
    let id = identity(&lab.issuer, "alice@example.test");
    let mut c = client(&lab, Some(id));
    let (_, _, codes) = sign_in(&mut lab, &mut c);
    assert_eq!(codes.last(), Some(&200));
}

#[test]
fn revoking_the_certificate_ends_the_session() {
    let mut lab = lab();
    let id = identity(&lab.issuer, "alice@example.test");
    let mut c = client(&lab, Some(id));
    let (_, _, codes) = sign_in(&mut lab, &mut c);
    assert_eq!(codes.last(), Some(&200));
    assert_eq!(lab.core.registrar().len(), 1);
    // Nothing changed: the session stays.
    assert!(lab.core.revoke(&lab.dir, now(), &mut Lcg(1)).is_empty());
    // The certificate is revoked: the session ends and its connection closes.
    lab.dir.revoked_until = Some(now());
    let out = lab.core.revoke(&lab.dir, now(), &mut Lcg(1));
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Audit(AuditEvent::SessionRevoked { aor, .. }) if aor == "sip:alice@example.test"
    )));
    assert!(out.iter().any(|o| matches!(o, Output::Close(1))));
    assert!(lab.core.registrar().is_empty());
    assert!(lab.core.authenticator().is_empty());
}
