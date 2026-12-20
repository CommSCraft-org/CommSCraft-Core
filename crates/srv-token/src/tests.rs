#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unreachable
)]
use super::vectors::*;
use super::*;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::json;

fn p256(x: &str, y: &str) -> PublicKey {
    PublicKey::Ec {
        crv: Curve::P256,
        x: b64(x, "x").unwrap(),
        y: b64(y, "y").unwrap(),
    }
}

/// The public key of the RFC 9449 examples (Figure 4).
fn rfc9449_key() -> PublicKey {
    p256(
        "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
        "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
    )
}

/// **recomputed**: RFC 7515 Appendix A.3 – the published ES256 JWS verifies with its key, and a
/// changed payload does not.
#[test]
fn rfc7515_es256_example_verifies() {
    let jws = parse(RFC7515_A3_JWS, &[Alg::Es256]).unwrap();
    assert_eq!(jws.claims["iss"], "joe");
    jws.verify(&p256(RFC7515_A3_X, RFC7515_A3_Y)).unwrap();
    let forged = RFC7515_A3_JWS.replacen(".eyJpc3MiOiJqb2Ui", ".eyJpc3MiOiJqb2Uj", 1);
    let jws = parse(&forged, &[Alg::Es256]);
    assert!(
        jws.is_err()
            || jws
                .unwrap()
                .verify(&p256(RFC7515_A3_X, RFC7515_A3_Y))
                .is_err()
    );
    // ES256 is not allowed where only ES384 is.
    assert_eq!(
        parse(RFC7515_A3_JWS, &[Alg::Es384]).err(),
        Some(Error::Algorithm)
    );
}

/// **recomputed**: RFC 7638 §3.1 and RFC 9449 §6.1 – thumbprints of the published keys.
#[test]
fn published_thumbprints() {
    let n = b64(RFC7638_N, "n").unwrap();
    let key = PublicKey::Rsa {
        n,
        e: vec![1, 0, 1],
    };
    assert_eq!(thumbprint(&key), RFC7638_THUMBPRINT);
    assert_eq!(thumbprint(&rfc9449_key()), RFC9449_JKT);
}

/// **recomputed**: RFC 9449 Figures 5 and 13 – the published proofs pass every check of §4.3 for
/// their requests, including `ath` (Figure 14), and fail for any other request.
#[test]
fn rfc9449_proofs_pass_the_checks_of_section_4_3() {
    let token_req = Request {
        method: "POST",
        uri: "https://server.example.com/token",
        now: 1_562_262_616,
        max_age: 60,
        max_ahead: 5,
    };
    let p = proof(RFC9449_FIG5_PROOF, &token_req, None, &Alg::PROFILE).unwrap();
    assert_eq!(p.jkt, RFC9449_JKT);
    let resource = Request {
        method: "GET",
        uri: "https://resource.example.org/protectedresource",
        now: 1_562_262_618,
        ..token_req
    };
    let p = proof(
        RFC9449_FIG13_PROOF,
        &resource,
        Some(RFC9449_FIG13_TOKEN),
        &Alg::PROFILE,
    )
    .unwrap();
    assert_eq!(p.jkt, RFC9449_JKT);
    let ath = b64e(digest::digest(&digest::SHA256, RFC9449_FIG13_TOKEN.as_bytes()).as_ref());
    assert_eq!(ath, RFC9449_FIG13_ATH);
    // Scheme and host case and the default port do not matter; the path, method and token do.
    let same = Request {
        uri: "HTTPS://Resource.Example.org:443/protectedresource?x=1",
        ..resource.clone()
    };
    assert!(proof(
        RFC9449_FIG13_PROOF,
        &same,
        Some(RFC9449_FIG13_TOKEN),
        &Alg::PROFILE
    )
    .is_ok());
    for (req, token, want) in [
        (
            Request {
                method: "POST",
                ..resource.clone()
            },
            Some(RFC9449_FIG13_TOKEN),
            Error::Request("htm"),
        ),
        (
            Request {
                uri: "https://resource.example.org/other",
                ..resource.clone()
            },
            Some(RFC9449_FIG13_TOKEN),
            Error::Request("htu"),
        ),
        (
            Request {
                uri: "https://resource.example.org:8443/protectedresource",
                ..resource.clone()
            },
            Some(RFC9449_FIG13_TOKEN),
            Error::Request("htu"),
        ),
        (
            resource.clone(),
            Some("another-token"),
            Error::Request("ath"),
        ),
        (
            Request {
                now: 1_562_262_618 + 61,
                ..resource.clone()
            },
            Some(RFC9449_FIG13_TOKEN),
            Error::Replay,
        ),
        (
            Request {
                now: 1_562_262_618 - 6,
                ..resource.clone()
            },
            Some(RFC9449_FIG13_TOKEN),
            Error::Replay,
        ),
    ] {
        assert_eq!(
            proof(RFC9449_FIG13_PROOF, &req, token, &Alg::PROFILE).err(),
            Some(want)
        );
    }
}

/// A signer for our own test tokens.
struct Signer {
    pair: EcdsaKeyPair,
    public: PublicKey,
}

impl Signer {
    fn new() -> Self {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let point = pair.public_key().as_ref().to_vec();
        let public = PublicKey::Ec {
            crv: Curve::P256,
            x: point[1..33].to_vec(),
            y: point[33..65].to_vec(),
        };
        Self { pair, public }
    }

    fn jwk(&self) -> Value {
        let PublicKey::Ec { x, y, .. } = &self.public else {
            unreachable!()
        };
        json!({"kty": "EC", "crv": "P-256", "x": b64e(x), "y": b64e(y)})
    }

    fn sign(&self, header: Value, claims: Value) -> String {
        let input = format!(
            "{}.{}",
            b64e(header.to_string().as_bytes()),
            b64e(claims.to_string().as_bytes())
        );
        let sig = self
            .pair
            .sign(&SystemRandom::new(), input.as_bytes())
            .unwrap();
        format!("{input}.{}", b64e(sig.as_ref()))
    }
}

const NOW: u64 = 1_800_000_000;
const ISS: &str = "https://idp.example.test/realms/cs";
const AUD: &str = "commscraft";

fn setup() -> (Signer, Signer, Jwks, Policy) {
    let idp = Signer::new();
    let device = Signer::new();
    let jwks = Jwks::parse(
        json!({"keys": [
            {"kty": "RSA", "use": "enc", "n": "AQAB", "e": "AQAB"},
            {"kty": "OKP", "crv": "Ed25519", "x": "AA"},
            {"kid": "k1", "use": "sig", "kty": "EC", "crv": "P-256",
             "x": idp.jwk()["x"], "y": idp.jwk()["y"]},
        ]})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let mut p = Policy::new(ISS, AUD);
    p.identity_claim = "sip".into();
    p.scopes = vec!["sip".into()];
    (idp, device, jwks, p)
}

fn claims(device: &Signer) -> Value {
    json!({
        "iss": ISS, "aud": [AUD, "other"], "sub": "u-1", "sip": "sip:alice@example.test",
        "exp": NOW + 300, "nbf": NOW - 10, "iat": NOW - 10, "scope": "openid sip",
        "cnf": {"jkt": thumbprint(&device.public)},
    })
}

/// SRV-SR-31: a well-formed, bound token passes; every deviation of RFC 9068 §4 fails.
#[test]
fn access_tokens_are_checked_as_rfc_9068_says() {
    let (idp, device, jwks, p) = setup();
    assert_eq!(
        jwks.keys.len(),
        1,
        "keys for encryption and other types are skipped"
    );
    let header = json!({"alg": "ES256", "typ": "at+jwt", "kid": "k1"});
    let good = idp.sign(header.clone(), claims(&device));
    let at = access_token(&good, &jwks, &p, NOW).unwrap();
    assert_eq!(at.identity, "sip:alice@example.test");
    assert_eq!(at.jkt.as_deref(), Some(thumbprint(&device.public).as_str()));
    assert_eq!(at.expires, NOW + 300);
    let with = |f: &dyn Fn(&mut Value)| {
        let mut c = claims(&device);
        f(&mut c);
        idp.sign(header.clone(), c)
    };
    let cases: Vec<(String, Error)> = vec![
        (
            idp.sign(
                json!({"alg": "ES256", "typ": "JWT", "kid": "k1"}),
                claims(&device),
            ),
            Error::Type,
        ),
        (
            idp.sign(json!({"alg": "ES256", "kid": "k1"}), claims(&device)),
            Error::Type,
        ),
        (
            idp.sign(json!({"alg": "none", "typ": "at+jwt"}), claims(&device)),
            Error::Algorithm,
        ),
        (
            idp.sign(json!({"alg": "HS256", "typ": "at+jwt"}), claims(&device)),
            Error::Algorithm,
        ),
        (
            idp.sign(json!({"alg": "RS256", "typ": "at+jwt"}), claims(&device)),
            Error::Algorithm,
        ),
        (
            idp.sign(
                json!({"alg": "ES256", "typ": "at+jwt", "kid": "k1", "crit": ["exp"]}),
                claims(&device),
            ),
            Error::Critical,
        ),
        (
            idp.sign(
                json!({"alg": "ES256", "typ": "at+jwt", "kid": "k9"}),
                claims(&device),
            ),
            Error::NoKey,
        ),
        (
            device.sign(header.clone(), claims(&device)),
            Error::Signature,
        ),
        (
            with(&|c| c["iss"] = json!("https://idp.example.test/realms/cs/")),
            Error::Issuer,
        ),
        (with(&|c| c["aud"] = json!("other")), Error::Audience),
        (with(&|c| c["exp"] = json!(NOW - 61)), Error::Expired),
        (with(&|c| c["nbf"] = json!(NOW + 61)), Error::NotYetValid),
        (
            with(&|c| {
                c.as_object_mut().unwrap().remove("exp");
            }),
            Error::Claim("exp"),
        ),
        (with(&|c| c["exp"] = json!("soon")), Error::Claim("exp")),
        (
            with(&|c| {
                c.as_object_mut().unwrap().remove("sip");
            }),
            Error::Claim("identity"),
        ),
        (
            with(&|c| c["scope"] = json!("openid")),
            Error::Claim("scope"),
        ),
        (
            with(&|c| {
                c.as_object_mut().unwrap().remove("cnf");
            }),
            Error::Binding,
        ),
    ];
    for (token, want) in cases {
        assert_eq!(access_token(&token, &jwks, &p, NOW).err(), Some(want));
    }
    // Within the leeway: still good.
    assert!(access_token(&with(&|c| c["exp"] = json!(NOW - 30)), &jwks, &p, NOW).is_ok());
    // Explicitly allowed deviations: typ JWT, RS256 is only parsed when listed.
    let mut loose = p.clone();
    loose.types.push("JWT".into());
    let jwt = idp.sign(
        json!({"alg": "ES256", "typ": "JWT", "kid": "k1"}),
        claims(&device),
    );
    assert!(access_token(&jwt, &jwks, &loose, NOW).is_ok());
}

/// SRV-SR-31: hostile encodings fail before anything is trusted.
#[test]
fn hostile_tokens_and_key_sets_fail_closed() {
    let (_, _, jwks, p) = setup();
    for t in [
        "",
        "a.b",
        "a.b.c.d",
        "eyJ.eyJ.",
        "e30=.e30.AA",
        &"a".repeat(MAX_TOKEN + 1),
        "W10.e30.AA",
    ] {
        assert!(
            matches!(access_token(t, &jwks, &p, NOW), Err(Error::Malformed(_))),
            "{t:.20}"
        );
    }
    let private = json!({"keys": [{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "d": "AA"}]});
    assert_eq!(
        Jwks::parse(private.to_string().as_bytes()),
        Err(Error::PrivateKey)
    );
    let many = json!({"keys": vec![json!({"kty": "oct"}); MAX_KEYS + 1]});
    assert_eq!(
        Jwks::parse(many.to_string().as_bytes()),
        Err(Error::Jwks("too many keys"))
    );
    assert_eq!(
        Jwks::parse(&vec![b' '; MAX_JWKS + 1]),
        Err(Error::Jwks("too large"))
    );
    let short = json!({"keys": [{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}]});
    assert!(matches!(
        Jwks::parse(short.to_string().as_bytes()),
        Err(Error::Malformed(_))
    ));
    // An RSA key below 3000 bits is never used (TR-02102-1 §5.3.1).
    let n = b64(RFC7638_N, "n").unwrap();
    assert_eq!(rsa_bits(&n), 2048);
}

/// SRV-SR-31: our own proofs – a private key in the header, a wrong type or a replayed `jti` fail.
#[test]
fn dpop_proofs_and_replays() {
    let (_, device, _, _) = setup();
    let req = Request {
        method: "GET",
        uri: "https://edge.example.test/sip",
        now: NOW,
        max_age: 60,
        max_ahead: 5,
    };
    let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": device.jwk()});
    let body = json!({"jti": "j-1", "htm": "GET", "htu": "wss://edge.example.test/sip", "iat": NOW, "ath": b64e(digest::digest(&digest::SHA256, b"tok").as_ref())});
    // htu in the wss form compares unequal to https; the server builds the https form it expects.
    assert_eq!(
        proof(
            &device.sign(header.clone(), body.clone()),
            &req,
            Some("tok"),
            &Alg::PROFILE
        )
        .err(),
        Some(Error::Request("htu"))
    );
    let mut b = body.clone();
    b["htu"] = json!("https://edge.example.test/sip");
    let good = device.sign(header.clone(), b.clone());
    let p = proof(&good, &req, Some("tok"), &Alg::PROFILE).unwrap();
    assert_eq!(p.jkt, thumbprint(&device.public));
    let mut h = header.clone();
    h["jwk"]["d"] = json!("AA");
    assert_eq!(
        proof(&device.sign(h, b.clone()), &req, Some("tok"), &Alg::PROFILE).err(),
        Some(Error::PrivateKey)
    );
    let mut h = header.clone();
    h["typ"] = json!("JWT");
    assert_eq!(
        proof(&device.sign(h, b.clone()), &req, Some("tok"), &Alg::PROFILE).err(),
        Some(Error::Type)
    );
    // Signed by another key than the one in the header.
    let other = Signer::new();
    assert_eq!(
        proof(&other.sign(header, b), &req, Some("tok"), &Alg::PROFILE).err(),
        Some(Error::Signature)
    );
    let mut cache = ReplayCache::new(2);
    assert!(cache.check("j-1", NOW, NOW + 65));
    assert!(!cache.check("j-1", NOW + 1, NOW + 66));
    assert!(cache.check("j-2", NOW, NOW + 65));
    // Full of live entries: fail closed; after they expire there is room again.
    assert!(!cache.check("j-3", NOW, NOW + 65));
    assert!(cache.check("j-3", NOW + 66, NOW + 130));
    assert!(cache.check("j-1", NOW + 66, NOW + 130));
}

/// **recomputed**: RFC 9449 Figures 8/9 – the example token's `cnf.jkt` is the thumbprint of the
/// proof key (its signing key is not published, so only the claims are read).
#[test]
fn rfc9449_token_is_bound_to_the_proof_key() {
    let jws = parse(RFC9449_FIG8_TOKEN, &[Alg::Es256]).unwrap();
    assert_eq!(jws.claims["cnf"]["jkt"], RFC9449_JKT);
    assert_eq!(jws.claims["cnf"]["jkt"], thumbprint(&rfc9449_key()));
    assert_eq!(jws.verify_with(&Jwks::default()), Err(Error::NoKey));
}
