//! CommSCraft Core – entry point.
//!
//! `commscraft-core --version`
//! `commscraft-core --check-config <file>`  (GS++ KONF.10.5.1)
//! `commscraft-core --check-ldap <file>`    read the directory once, print counts only
//! `commscraft-core --verify-audit <file|->` check the audit chain (SRV-SR-14), e.g.
//!     `journalctl -u commscraft-core -o cat | commscraft-core --verify-audit -`;
//!     with `--anchors <config> [--node ID]` also against the anchors in the store (SRV-SR-45)
//! `commscraft-core --check-relay <file> [--node ID]` self-check of this node's TURN relay (SRV-SR-25)
//! `commscraft-core <file>`                  run

mod admission;
mod audit;
mod avmcu;
mod cluster;
mod config;
mod directory;
mod edge;
mod ldap;
mod medialink;
mod meetings;
mod oidc;
mod relay;
#[cfg(test)]
mod secrets_tests;
mod server;
mod syslog;
mod tls;
mod web;
mod ws;

use std::process::ExitCode;

/// Capacity work only: counts every allocation (dhat), see the `heap-profile` feature.
#[cfg(feature = "heap-profile")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The program's version, as built.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn load(path: &str) -> Result<config::Config, String> {
    load_for(path, None)
}

fn load_for(path: &str, node: Option<&str>) -> Result<config::Config, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    config::Config::parse_for(&text, node).map_err(|e| format!("{path}: {e}"))
}

/// SRV-SR-45: the anchors of `node` (default: the configuration's) from the log's first time on.
fn anchors_for(
    config: &str,
    node: Option<&str>,
    since: u64,
) -> Result<Vec<commscraft_core_audit::Anchor>, String> {
    let cfg = load_for(config, node)?;
    let node = node.map_or_else(|| cfg.node_id(), str::to_string);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    rt.block_on(async {
        let store = server::open_store(&cfg)
            .await?
            .ok_or_else(|| "the configuration has no [store]".to_string())?;
        let list = store
            .audit_anchors(&node, since)
            .await
            .map_err(|e| format!("store: {e}"))?;
        Ok(list
            .into_iter()
            .map(|(run, seq, chain, _)| commscraft_core_audit::Anchor { run, seq, chain })
            .collect())
    })
}

/// The `ts` of the first JSON line.
fn first_ts(text: &str) -> u64 {
    text.lines()
        .find(|l| l.starts_with('{'))
        .and_then(|l| l.strip_prefix("{\"ts\":"))
        .and_then(|l| l.split(',').next())
        .and_then(|t| t.parse().ok())
        .unwrap_or(0)
}

fn verify_audit(path: &str, anchors: Option<(&str, Option<&str>)>) -> ExitCode {
    let text = if path == "-" {
        let mut t = String::new();
        if let Err(e) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut t) {
            eprintln!("stdin: {e}");
            return ExitCode::from(1);
        }
        t
    } else {
        match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("{path}: {e}");
                return ExitCode::from(1);
            }
        }
    };
    let expected = match anchors {
        Some((config, node)) => match anchors_for(config, node, first_ts(&text)) {
            Ok(a) => {
                println!("{} anchor(s) from the store", a.len());
                a
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        },
        None => Vec::new(),
    };
    let r = commscraft_core_audit::verify_with(text.lines(), &expected);
    println!(
        "{} chained line(s), {} run(s), {} without predecessor, {} repeated",
        r.lines, r.runs, r.fresh_runs, r.repeated
    );
    for p in &r.problems {
        println!("problem: {p:?}");
    }
    if r.problems.is_empty() {
        println!("audit chain ok");
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Reads the directory once with the `[ldap]` settings and prints only counts (no names).
fn check_ldap(path: &str) -> ExitCode {
    let cfg = match load(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("runtime: {e}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(ldap::fetch(&cfg)) {
        Ok(b) => {
            let sip = b.people.iter().filter(|p| p.sip.is_some()).count();
            let enabled = b.people.iter().filter(|p| p.enabled).count();
            let members: usize = b.groups.iter().map(|g| g.members.len()).sum();
            println!(
                "ldap ok: {} people ({enabled} enabled, {sip} with a SIP address), {} groups with {members} member(s)",
                b.people.len(),
                b.groups.len()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ldap: {e}");
            ExitCode::from(1)
        }
    }
}

/// Runs the relay self-check against the running relay of `[relay]` (needs the secret).
fn check_relay(path: &str, node: Option<&str>) -> ExitCode {
    let cfg = match load_for(path, node) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let Some(r) = cfg.relay else {
        eprintln!("{path}: no [relay]");
        return ExitCode::from(1);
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
    match rt.block_on(relay::check(&r)) {
        Ok(m) => {
            println!("{m}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] | ["--version"] => {
            println!("commscraft-core {VERSION}");
            ExitCode::SUCCESS
        }
        ["--check-relay", path] => check_relay(path, None),
        ["--check-relay", path, "--node", node] => check_relay(path, Some(node)),
        ["--check-config", path] | ["--check-config", path, "--node", _] => {
            match load_for(path, args.get(3).copied()) {
                Ok(c) => {
                    let r = c.roles();
                    let roles = r.names();
                    let sip = if r.frontend {
                        format!(" on {}", c.server.listen)
                    } else {
                        String::new()
                    };
                    println!(
                        "configuration ok: {}{sip}, roles {}, {} domain(s), {} user(s)",
                        c.server.fqdn,
                        roles.join(", "),
                        c.server.domains.len(),
                        c.users.len()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        ["--verify-audit", path] => verify_audit(path, None),
        ["--verify-audit", path, "--anchors", config] => verify_audit(path, Some((config, None))),
        ["--verify-audit", path, "--anchors", config, "--node", node] => {
            verify_audit(path, Some((config, Some(node))))
        }
        ["--check-ldap", path] => check_ldap(path),
        [path] | [path, "--node", _] if !path.starts_with('-') => {
            // Written when the server ends (Ctrl-C): the heap at its largest, by call site.
            #[cfg(feature = "heap-profile")]
            let _profiler = dhat::Profiler::new_heap();
            // The configuration first, so that the chain's first line names the node too.
            let cfg = match load_for(path, args.get(2).copied()) {
                Ok(c) => c,
                Err(e) => {
                    audit::init();
                    audit::fatal(&e);
                    return ExitCode::from(1);
                }
            };
            audit::set_node(&cfg.node_id());
            audit::init();
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    audit::fatal(&format!("runtime: {e}"));
                    return ExitCode::from(1);
                }
            };
            let ok = rt.block_on(async {
                let r = server::run(cfg).await;
                if let Err(e) = &r {
                    audit::fatal(e);
                }
                // SRV-SR-64: the last lines to the SIEM too.
                syslog::stop().await;
                r.is_ok()
            });
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        _ => {
            eprintln!("usage: commscraft-core [--version | --check-config <file> [--node ID] | --check-ldap <file> | --verify-audit <file|-> [--anchors <file> [--node ID]] | <file> [--node ID]]");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn the_version_comes_from_the_package() {
        assert_eq!(VERSION, "0.1.3");
    }
}
