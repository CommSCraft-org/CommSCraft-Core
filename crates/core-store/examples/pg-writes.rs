//! Measures a PostgreSQL failover through the store (test labs only): writes one user every
//! 100 ms for the given seconds, prints each outage (first failed write to the next good one)
//! and afterwards checks that every acknowledged write is there (RPO). Removes its users.
//!
//! `COMMSCRAFT_TEST_POSTGRES` (conninfo, every host of the cluster), `…_CA`, `…_CERT`, `…_KEY`
//! as for the store's tests; trigger the failover (e.g. `patronictl switchover`, or stop the
//! primary) while it runs: `cargo run --example pg-writes -p commscraft-core-store -- 120`.

use commscraft_core_store::{PgTls, Store, User};
use std::path::Path;
use std::time::{Duration, Instant};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let secs: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let Ok(conninfo) = std::env::var("COMMSCRAFT_TEST_POSTGRES") else {
        eprintln!("COMMSCRAFT_TEST_POSTGRES is not set");
        std::process::exit(2);
    };
    let (ca, cert, key) = (
        std::env::var("COMMSCRAFT_TEST_POSTGRES_CA").ok(),
        std::env::var("COMMSCRAFT_TEST_POSTGRES_CERT").ok(),
        std::env::var("COMMSCRAFT_TEST_POSTGRES_KEY").ok(),
    );
    let tls = PgTls {
        ca: ca.as_deref().map(Path::new),
        client: cert
            .as_deref()
            .zip(key.as_deref())
            .map(|(c, k)| (Path::new(c), Path::new(k))),
    };
    let store = match Store::connect_postgres(&conninfo, tls).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("connect: {e}");
            std::process::exit(1);
        }
    };
    let start = Instant::now();
    let mut acked = Vec::new();
    let (mut failed, mut outage_since, mut longest) = (0u32, None::<Instant>, Duration::ZERO);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut n = 0u64;
    while start.elapsed() < Duration::from_secs(secs) {
        tick.tick().await;
        n += 1;
        let u = User {
            sip: format!("sip:pgw{n:06}@failover.test"),
            principal: format!("pgw{n:06}@FAILOVER.TEST"),
            enabled: true,
            updated: 1_800_000_000,
        };
        let t = Instant::now();
        match store.put_user(&u).await {
            Ok(()) => {
                if let Some(since) = outage_since.take() {
                    let gap = since.elapsed();
                    longest = longest.max(gap);
                    println!(
                        "t={:>6.1} s  writes back after {:.1} s",
                        start.elapsed().as_secs_f64(),
                        gap.as_secs_f64()
                    );
                }
                if t.elapsed() > Duration::from_secs(1) {
                    println!(
                        "t={:>6.1} s  one write took {:.1} s",
                        start.elapsed().as_secs_f64(),
                        t.elapsed().as_secs_f64()
                    );
                }
                acked.push(u.sip);
            }
            Err(e) => {
                failed += 1;
                if outage_since.is_none() {
                    outage_since = Some(t);
                    println!(
                        "t={:>6.1} s  write failed: {e}",
                        start.elapsed().as_secs_f64()
                    );
                }
            }
        }
    }
    let present: std::collections::HashSet<String> = match store.users().await {
        Ok(us) => us.into_iter().map(|u| u.sip).collect(),
        Err(e) => {
            eprintln!("read back: {e}");
            std::process::exit(1);
        }
    };
    let lost = acked.iter().filter(|s| !present.contains(*s)).count();
    println!(
        "writes: {n}, acknowledged {}, failed {failed}, longest outage {:.1} s, acknowledged but lost {lost}",
        acked.len(),
        longest.as_secs_f64()
    );
    for s in &acked {
        let _ = store.delete_user(s).await;
    }
    if lost > 0 {
        std::process::exit(1);
    }
}
