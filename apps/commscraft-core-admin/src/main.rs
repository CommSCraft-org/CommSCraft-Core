//! `commscraft-core-admin` – the admin API on the command line (HTTPS with mutual TLS).
//!
//! ```text
//! commscraft-core-admin [options] status | metrics | users
//! commscraft-core-admin [options] user-put <sip> <principal> [--disabled]
//! commscraft-core-admin [options] user-delete <sip>
//! commscraft-core-admin [options] user-revoke-certificates <sip>
//! commscraft-core-admin [options] rooms
//! commscraft-core-admin [options] room-put <guid> <domain> <name> [--description TEXT]
//!     [--auditorium] [--open] [--disabled] [--members SIP,…] [--managers SIP,…]
//!     [--presenters SIP,…]                (a new GUID: `uuidgen`)
//! commscraft-core-admin [options] room-delete <guid>   (with its chats)
//! commscraft-core-admin e2ee-key <file>   a new root of the Core key of end-to-end meetings
//!     (`[e2ee] key_file`; written mode 0600, never over an existing file; no server needed)
//!
//! options (or environment):
//!   --url  https://host:port   COMMSCRAFT_ADMIN_URL
//!   --ca   server CA (PEM)     COMMSCRAFT_ADMIN_CA
//!   --cert admin certificate   COMMSCRAFT_ADMIN_CERT
//!   --key  admin key (PEM)     COMMSCRAFT_ADMIN_KEY
//!   --connect host:port        connect there instead (e.g. an SSH tunnel); the certificate
//!                              is still checked against the host of --url
//! ```
//!
//! The server certificate is verified against `--ca` only (never disabled); the key file
//! should be mode 0600. Responses are printed as received (JSON or OpenMetrics).

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

const MAX_RESPONSE: usize = 4 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);

const USAGE: &str =
    "usage: commscraft-core-admin [--url URL] [--ca FILE] [--cert FILE] [--key FILE] [--connect HOST:PORT] \
status | metrics | users | user-put <sip> <principal> [--disabled] | user-delete <sip> | user-revoke-certificates <sip> | rooms | \
room-put <guid> <domain> <name> [--description TEXT] [--auditorium] [--open] [--disabled] \
[--members SIP,...] [--managers SIP,...] [--presenters SIP,...] | room-delete <guid> | \
oidc-refresh | oidc-invalidate [<kid> ...] | approvals | approve <id> | reject <id> | e2ee-key <file>";

/// The body of `room-put`.
fn room_body(domain: &str, name: &str, rest: &[&str]) -> Result<serde_json::Value, String> {
    let mut body = serde_json::Map::new();
    body.insert("domain".into(), domain.into());
    body.insert("name".into(), name.into());
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let list = |v: &str| -> serde_json::Value {
            v.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .collect::<Vec<_>>()
                .into()
        };
        let (key, value) = match *flag {
            "--auditorium" => ("behavior", "AUDITORIUM".into()),
            "--open" => ("open", true.into()),
            "--disabled" => ("disabled", true.into()),
            "--description" => ("description", (*it.next().ok_or(USAGE)?).into()),
            "--members" => ("members", list(it.next().ok_or(USAGE)?)),
            "--managers" => ("managers", list(it.next().ok_or(USAGE)?)),
            "--presenters" => ("presenters", list(it.next().ok_or(USAGE)?)),
            _ => return Err(USAGE.into()),
        };
        body.insert(key.into(), value);
    }
    Ok(body.into())
}

struct Options {
    url: String,
    ca: String,
    cert: String,
    key: String,
    connect: String,
    command: Vec<String>,
}

fn options(args: &[String]) -> Result<Options, String> {
    let env = |n: &str| std::env::var(n).unwrap_or_default();
    let mut o = Options {
        url: env("COMMSCRAFT_ADMIN_URL"),
        ca: env("COMMSCRAFT_ADMIN_CA"),
        cert: env("COMMSCRAFT_ADMIN_CERT"),
        key: env("COMMSCRAFT_ADMIN_KEY"),
        connect: String::new(),
        command: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let slot = match a.as_str() {
            "--url" => &mut o.url,
            "--ca" => &mut o.ca,
            "--cert" => &mut o.cert,
            "--key" => &mut o.key,
            "--connect" => &mut o.connect,
            _ => {
                o.command.push(a.clone());
                continue;
            }
        };
        *slot = it.next().ok_or(USAGE)?.clone();
    }
    if o.url.is_empty() || o.ca.is_empty() || o.cert.is_empty() || o.key.is_empty() {
        return Err(format!("--url, --ca, --cert and --key are needed\n{USAGE}"));
    }
    Ok(o)
}

/// Percent-encodes a path segment (RFC 3986 unreserved characters stay).
fn segment(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Method, path and body for a command.
fn request(command: &[String]) -> Result<(&'static str, String, Vec<u8>), String> {
    let c: Vec<&str> = command.iter().map(String::as_str).collect();
    Ok(match c.as_slice() {
        ["status"] => ("GET", "/v1/status".into(), Vec::new()),
        ["metrics"] => ("GET", "/metrics".into(), Vec::new()),
        ["users"] => ("GET", "/v1/users".into(), Vec::new()),
        ["user-put", sip, principal, rest @ ..] => {
            let enabled = match rest {
                [] => true,
                ["--disabled"] => false,
                _ => return Err(USAGE.into()),
            };
            let body = serde_json::json!({ "principal": principal, "enabled": enabled });
            (
                "PUT",
                format!("/v1/users/{}", segment(sip)),
                body.to_string().into_bytes(),
            )
        }
        ["user-delete", sip] => ("DELETE", format!("/v1/users/{}", segment(sip)), Vec::new()),
        // SRV-SR-67: every user certificate of the address issued until now.
        ["user-revoke-certificates", sip] => (
            "POST",
            format!("/v1/users/{}/certificates/revoke", segment(sip)),
            Vec::new(),
        ),
        ["rooms"] => ("GET", "/v1/rooms".into(), Vec::new()),
        ["room-put", guid, domain, name, rest @ ..] => (
            "PUT",
            format!("/v1/rooms/{}", segment(guid)),
            room_body(domain, name, rest)?.to_string().into_bytes(),
        ),
        ["room-delete", guid] => ("DELETE", format!("/v1/rooms/{}", segment(guid)), Vec::new()),
        // SRV-SR-44: changes waiting for a second administrator.
        ["approvals"] => ("GET", "/v1/approvals".into(), Vec::new()),
        ["approve", id] => (
            "POST",
            format!("/v1/approvals/{}/approve", segment(id)),
            Vec::new(),
        ),
        ["reject", id] => (
            "POST",
            format!("/v1/approvals/{}/reject", segment(id)),
            Vec::new(),
        ),
        // SRV-SR-42: the provider's key set (role system).
        ["oidc-refresh"] => ("POST", "/v1/oidc/keys/refresh".into(), Vec::new()),
        ["oidc-invalidate", kids @ ..] => (
            "POST",
            "/v1/oidc/keys/invalidate".into(),
            serde_json::json!({ "kids": kids }).to_string().into_bytes(),
        ),
        _ => return Err(USAGE.into()),
    })
}

/// `https://host[:port]` → (host, port).
fn parse_url(url: &str) -> Result<(String, u16), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("the URL must start with https://")?
        .trim_end_matches('/');
    if rest.contains(['/', '?', '#', '@']) {
        return Err("the URL is https://host[:port] only".into());
    }
    match rest.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => {
            let port = p.parse().map_err(|_| "bad port in the URL")?;
            Ok((h.trim_matches(['[', ']']).to_string(), port))
        }
        _ => Ok((rest.trim_matches(['[', ']']).to_string(), 443)),
    }
}

fn tls(o: &Options) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(&o.ca).map_err(|e| format!("{}: {e}", o.ca))? {
        roots
            .add(c.map_err(|e| format!("{}: {e}", o.ca))?)
            .map_err(|e| format!("{}: {e}", o.ca))?;
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&o.cert)
        .map_err(|e| format!("{}: {e}", o.cert))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", o.cert))?;
    let key =
        PrivateKeyDer::from_pem_file(Path::new(&o.key)).map_err(|e| format!("{}: {e}", o.key))?;
    // Hybrid post-quantum groups first, like the server's profile (TR-02102-2 2026-01 p. 13).
    let provider = {
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
        rustls::crypto::CryptoProvider {
            kx_groups: vec![
                kx_group::SECP384R1MLKEM1024,
                kx_group::SECP256R1MLKEM768,
                kx_group::SECP384R1,
                kx_group::SECP256R1,
            ],
            ..default_provider()
        }
    };
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(|e| e.to_string())?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

async fn call(o: &Options) -> Result<(u16, Vec<u8>), String> {
    let (method, path, body) = request(&o.command)?;
    let (host, port) = parse_url(&o.url)?;
    let name = ServerName::try_from(host.clone()).map_err(|_| "bad host in the URL")?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls(o)?));
    let (to_host, to_port) = if o.connect.is_empty() {
        (host.clone(), port)
    } else {
        parse_url(&format!("https://{}", o.connect))?
    };
    let tcp = tokio::net::TcpStream::connect((to_host.as_str(), to_port))
        .await
        .map_err(|e| format!("{to_host}:{to_port}: {e}"))?;
    let stream = connector
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS: {e}"))?;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    let req = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("host", host.as_str())
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| e.to_string())?;
    let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let body = Limited::new(resp.into_body(), MAX_RESPONSE)
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes()
        .to_vec();
    Ok((status, body))
}

/// SRV-SR-53: a new 256-bit root from the operating system's random source (through
/// aws-lc-rs), as 64 hex digits, in a new file only the owner may read.
fn e2ee_key(path: &Path) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut root = [0u8; 32];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut root)
        .map_err(|_| "no random source".to_string())?;
    let hex: String = root.iter().map(|b| format!("{b:02x}")).collect();
    root.fill(0);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(format!("{hex}\n").as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") || args.is_empty() {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if let [cmd, file] = args.as_slice() {
        if cmd == "e2ee-key" {
            return match e2ee_key(Path::new(file)) {
                Ok(()) => {
                    println!(
                        "written {file} (mode 0600); copy it to every front end as [e2ee] key_file"
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            };
        }
    }
    let o = match options(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("runtime: {e}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(async { tokio::time::timeout(TIMEOUT, call(&o)).await }) {
        Ok(Ok((status, body))) => {
            let text = String::from_utf8_lossy(&body);
            if (200..300).contains(&status) {
                if !text.is_empty() {
                    println!("{}", text.trim_end());
                }
                ExitCode::SUCCESS
            } else {
                eprintln!("HTTP {status}: {}", text.trim_end());
                ExitCode::from(1)
            }
        }
        Ok(Err(e)) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
        Err(_) => {
            eprintln!("no answer within {} s", TIMEOUT.as_secs());
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn commands_map_to_requests() {
        let (m, p, b) = request(&s(&["user-put", "sip:a@example.org", "a@EXAMPLE.ORG"])).unwrap();
        assert_eq!((m, p.as_str()), ("PUT", "/v1/users/sip%3Aa%40example.org"));
        assert_eq!(
            String::from_utf8(b).unwrap(),
            r#"{"enabled":true,"principal":"a@EXAMPLE.ORG"}"#
        );
        let (_, _, b) = request(&s(&["user-put", "sip:a@x", "a@X", "--disabled"])).unwrap();
        assert!(String::from_utf8(b).unwrap().contains("false"));
        assert_eq!(request(&s(&["users"])).unwrap().1, "/v1/users");
        assert!(request(&s(&["user-put", "sip:a@x", "a@X", "--root"])).is_err());
        assert!(request(&s(&["drop"])).is_err());
        // A path in a SIP address cannot escape its segment.
        let (_, p, _) = request(&s(&["user-delete", "../../metrics"])).unwrap();
        assert_eq!(p, "/v1/users/..%2F..%2Fmetrics");
        let (m, p, _) = request(&s(&["user-revoke-certificates", "sip:a@example.org"])).unwrap();
        assert_eq!(
            (m, p.as_str()),
            (
                "POST",
                "/v1/users/sip%3Aa%40example.org/certificates/revoke"
            )
        );
    }

    #[test]
    fn room_commands_map_to_requests() {
        let g = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let (m, p, b) = request(&s(&[
            "room-put",
            g,
            "example.org",
            "Team",
            "--members",
            "sip:b@example.org, sip:c@example.org",
            "--managers",
            "sip:a@example.org",
            "--auditorium",
            "--description",
            "für alle",
        ]))
        .unwrap();
        assert_eq!(
            (m, p.as_str()),
            ("PUT", "/v1/rooms/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        );
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(
            v["members"],
            serde_json::json!(["sip:b@example.org", "sip:c@example.org"])
        );
        assert_eq!(v["behavior"], "AUDITORIUM");
        assert_eq!(v["description"], "für alle");
        assert_eq!(v["name"], "Team");
        assert!(request(&s(&["room-put", g, "example.org", "Team", "--owner", "x"])).is_err());
        assert!(request(&s(&["room-put", g, "example.org", "Team", "--members"])).is_err());
        assert_eq!(request(&s(&["rooms"])).unwrap().1, "/v1/rooms");
        let (m, p, _) = request(&s(&["room-delete", "../x"])).unwrap();
        assert_eq!(m, "DELETE");
        assert_eq!(p, "/v1/rooms/..%2Fx", "the slash is escaped");
    }

    #[test]
    fn approval_commands_map_to_requests() {
        assert_eq!(
            request(&s(&["approvals"])).unwrap(),
            ("GET", "/v1/approvals".to_string(), Vec::new())
        );
        let id = "0a".repeat(16);
        let (m, p, _) = request(&s(&["approve", &id])).unwrap();
        assert_eq!((m, p), ("POST", format!("/v1/approvals/{id}/approve")));
        let (_, p, _) = request(&s(&["reject", "../x"])).unwrap();
        assert_eq!(p, "/v1/approvals/..%2Fx/reject", "the slash is escaped");
    }

    #[test]
    fn oidc_commands_map_to_requests() {
        assert_eq!(
            request(&s(&["oidc-refresh"])).unwrap(),
            ("POST", "/v1/oidc/keys/refresh".to_string(), Vec::new())
        );
        let (m, p, b) = request(&s(&["oidc-invalidate", "k1", "k2"])).unwrap();
        assert_eq!((m, p.as_str()), ("POST", "/v1/oidc/keys/invalidate"));
        assert_eq!(String::from_utf8(b).unwrap(), r#"{"kids":["k1","k2"]}"#);
        let (_, _, b) = request(&s(&["oidc-invalidate"])).unwrap();
        assert_eq!(String::from_utf8(b).unwrap(), r#"{"kids":[]}"#);
    }

    #[test]
    fn only_https_urls_are_used() {
        assert_eq!(
            parse_url("https://cs01.example.org:8443").unwrap(),
            ("cs01.example.org".into(), 8443)
        );
        assert_eq!(
            parse_url("https://cs01.example.org/").unwrap(),
            ("cs01.example.org".into(), 443)
        );
        assert_eq!(
            parse_url("https://[::1]:8443").unwrap(),
            ("::1".into(), 8443)
        );
        assert!(parse_url("http://cs01.example.org").is_err());
        assert!(parse_url("https://user@cs01.example.org").is_err());
        assert!(parse_url("https://cs01.example.org/v1").is_err());
    }

    /// SRV-SR-53: a new root is 64 hex digits, mode 0600, never written over a file, and
    /// another one each time.
    #[test]
    fn an_e2ee_root_is_new_private_and_random() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cc-admin-e2ee-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a.key"), dir.join("b.key"));
        e2ee_key(&a).unwrap();
        e2ee_key(&b).unwrap();
        let text = std::fs::read_to_string(&a).unwrap();
        assert_eq!(text.trim().len(), 64);
        assert!(text.trim().bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(text, std::fs::read_to_string(&b).unwrap());
        let mode = std::fs::metadata(&a).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(e2ee_key(&a).is_err());
        assert_eq!(std::fs::read_to_string(&a).unwrap(), text);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
