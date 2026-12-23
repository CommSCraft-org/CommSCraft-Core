//! Periodic address book import from the directory (`commscraft-core-ldap`).
//!
//! Each run opens a new TLS connection, binds with Kerberos as the server's own account, reads
//! people and groups and replaces the stored address book in one transaction; the services read
//! the in-memory copy. A failed run keeps the last good address book and is retried sooner.
//! The GSSAPI calls of the bind block briefly (ticket requests to the KDC); they run on a worker
//! of the multi-threaded runtime, once per interval.

use crate::audit;
use crate::web::Shared;
use commscraft_core_gssapi::KerberosInitiator;
use commscraft_core_ldap::{import, Connection};
use std::sync::Arc;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(30);
const RETRY: u64 = 300;

/// Connects, binds and reads the directory once.
pub async fn fetch(
    cfg: &crate::config::Config,
) -> Result<commscraft_core_store::AddressBook, String> {
    let l = cfg.ldap.as_ref().ok_or("no [ldap]")?;
    let (target, settings) = cfg.ldap_settings()?;
    let ca = std::fs::read(&l.ca).map_err(|e| format!("{}: {e}", l.ca.display()))?;
    let tls = commscraft_core_ldap::tls_config(&ca).map_err(|e| e.to_string())?;
    let mut conn = Connection::open(&target, tls, TIMEOUT)
        .await
        .map_err(|e| e.to_string())?;
    let mut gss = KerberosInitiator::ldap(&l.principal, &target.host)?;
    conn.bind_gssapi(&mut gss)
        .await
        .map_err(|e| e.to_string())?;
    let book = import::run(&mut conn, &settings, crate::server::now())
        .await
        .map_err(|e| e.to_string())?;
    conn.close().await;
    commscraft_core_store::check_address_book(&book).map_err(|e| e.to_string())?;
    Ok(book)
}

async fn import_once(shared: &Shared) -> Result<(usize, usize), String> {
    let store = shared.store.as_ref().ok_or("ldap needs a [store]")?;
    let book = fetch(&shared.cfg).await?;
    store
        .replace_address_book(&book)
        .await
        .map_err(|e| format!("store: {e}"))?;
    let counts = (book.people.len(), book.groups.len());
    shared.set_address_book(book);
    Ok(counts)
}

/// Runs the import now and then every `ldap.interval` seconds.
pub async fn import_task(shared: Shared) {
    let Some(interval) = shared.cfg.ldap.as_ref().map(|l| l.interval) else {
        return;
    };
    loop {
        let wait = match import_once(&shared).await {
            Ok((people, groups)) => {
                audit::info(&format!("ldap import: {people} people, {groups} groups"));
                interval
            }
            Err(e) => {
                audit::warn(&format!(
                    "ldap import failed, keeping the last address book: {e}"
                ));
                interval.min(RETRY)
            }
        };
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}

/// The address book stored by an earlier import (empty without a store).
pub async fn load(shared: &Shared) -> Result<usize, String> {
    let Some(store) = &shared.store else {
        return Ok(0);
    };
    let book = store.address_book().await.map_err(|e| e.to_string())?;
    let n = book.people.len();
    shared.set_address_book(book);
    Ok(n)
}

pub type SharedAddressBook = Arc<std::sync::RwLock<Arc<commscraft_core_store::AddressBook>>>;
