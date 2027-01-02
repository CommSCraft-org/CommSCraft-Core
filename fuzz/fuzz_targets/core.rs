//! SIP from the network through the whole core: parser, authenticator (Kerberos, TLS-DSK and
//! NTLM entry points), registrar, provisioning. The Kerberos stand-in accepts the token `ok` and
//! its MIC verifies everything, so signed-request paths (registrar, provisioning) are reached.
//! The input is split at `\0` into several messages on two connections.
#![no_main]
use commscraft_sipae::{Error, Mic};
use commscraft_core_auth::{Accepted, Acceptor, Directory, Random};
use commscraft_core_frontend::{AuthConfig, Core, Env, RegistrarConfig};

struct Open;
impl Mic for Open {
    fn get_mic(&mut self, _: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(vec![0; 16])
    }
    fn verify_mic(&mut self, _: &[u8], _: &[u8]) -> bool {
        true
    }
}

struct Krb;
impl Acceptor for Krb {
    fn accept(&mut self, t: &[u8]) -> Result<Accepted, String> {
        if t != b"ok" {
            return Err("no".into());
        }
        Ok(Accepted {
            principal: "alice@EXAMPLE.TEST".into(),
            mic: Box::new(Open),
            lifetime: Some(3600),
            valid_from: None,
        })
    }
}

struct Dir;
impl Directory for Dir {
    fn certificate_valid(&self, _principal: &str, _valid_from: u64) -> bool {
        true
    }

    fn may_use(&self, p: &str, aor: &str) -> bool {
        p == "alice@EXAMPLE.TEST" && aor == "sip:alice@example.test"
    }
}

struct Lcg(u32);
impl Random for Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut core = Core::new(
        AuthConfig {
            realm: "SIP Communications Service".into(),
            fqdn: "cs01.example.test".into(),
            max_sas: 8,
        },
        RegistrarConfig {
            domains: vec!["example.test".into()],
            ..RegistrarConfig::default()
        },
    )
    .with_ntlm_test_mode(Box::new(commscraft_core_ntlm::NtlmTestMode::new(
        vec![commscraft_core_ntlm::TestUser {
            user: "u".into(),
            password: zeroize::Zeroizing::new("p".into()),
            principal: "alice@EXAMPLE.TEST".into(),
        }],
        commscraft_core_ntlm::Names {
            netbios_domain: "EXAMPLE".into(),
            dns_domain: "example.test".into(),
            netbios_computer: "CS01".into(),
            dns_computer: "cs01.example.test".into(),
        },
        Box::new(|b: &mut [u8]| {
            b.fill(7);
            true
        }),
    )));
    let mut core = core.with_provisioning(commscraft_core_frontend::ProvisioningConfig::default(), 5061);
    for c in [1u64, 2] {
        let _ = core.on_opened(c, std::net::IpAddr::from([192, 0, 2, c as u8]), 1_800_000_000);
    }
    let mut rng = Lcg(1);
    for (i, part) in data.split(|b| *b == 0).take(16).enumerate() {
        let Ok(msg) = commscraft_sip_msg::parse(part, &Default::default()) else {
            continue;
        };
        let now = 1_800_000_000 + i as u64;
        let mut env = Env {
            acceptor: &mut Krb,
            directory: &Dir,
            rng: &mut rng,
        };
        let _ = core.on_message((i % 2) as u64 + 1, &msg, now, &mut env);
        let _ = core.tick(now, &mut rng);
    }
});
