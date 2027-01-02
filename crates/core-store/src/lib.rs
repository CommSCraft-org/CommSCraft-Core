//! Storage of the CommSCraft Core behind one interface: SQLite for development and small
//! installations, PostgreSQL for production (plan §5; Kompendium APP.4.3 for the database
//! operation). The data model is our own (`docs/architecture/data-model.md`), not Microsoft's.
//!
//! Phase P1 stores the SIP users: which Kerberos principal may use which SIP address; P2 the
//! address book; P4 the scheduled and static meetings of the focus factory and the persistent
//! chat rooms with their sealed chats.
//!
//! Security by design: only parameterised statements (no SQL built from input); every value is
//! checked for length and characters before it is stored; a TCP connection to PostgreSQL is
//! always TLS with a verified server certificate (SRV-SR-01) – only a local Unix socket goes
//! without TLS; migrations run in one transaction and a newer schema than known stops the start.

use std::path::Path;
use std::sync::{Arc, Mutex};

/// The schema, one step per version. Never change a released step; add a new one.
const MIGRATIONS: &[&str] = &[
    "CREATE TABLE sip_users (
        sip TEXT PRIMARY KEY,
        principal TEXT NOT NULL,
        enabled BOOLEAN NOT NULL,
        updated BIGINT NOT NULL
    );
    CREATE INDEX sip_users_principal ON sip_users (principal);",
    // 2: the address book imported from the directory (DLX and ABS read it).
    "CREATE TABLE ab_people (
        id TEXT PRIMARY KEY,
        dn TEXT NOT NULL,
        principal TEXT,
        sip TEXT,
        display_name TEXT,
        given_name TEXT,
        surname TEXT,
        mail TEXT,
        title TEXT,
        department TEXT,
        company TEXT,
        office TEXT,
        phone TEXT,
        mobile TEXT,
        enabled BOOLEAN NOT NULL
    );
    CREATE TABLE ab_groups (
        id TEXT PRIMARY KEY,
        dn TEXT NOT NULL,
        name TEXT NOT NULL,
        mail TEXT,
        sip TEXT
    );
    CREATE TABLE ab_members (
        group_id TEXT NOT NULL REFERENCES ab_groups (id) ON DELETE CASCADE,
        member_dn TEXT NOT NULL,
        PRIMARY KEY (group_id, member_dn)
    );
    CREATE TABLE ab_meta (imported BIGINT NOT NULL);",
    // 3: scheduled and static meetings of the focus factory (P4; [MS-CONFPRO] §3.2.1).
    "CREATE TABLE meetings (
        organizer TEXT NOT NULL,
        conference_key TEXT NOT NULL,
        conference_id TEXT NOT NULL,
        uri_id TEXT NOT NULL,
        is_static BOOLEAN NOT NULL,
        version BIGINT NOT NULL,
        created BIGINT NOT NULL,
        updated BIGINT NOT NULL,
        activated BIGINT,
        expiry BIGINT,
        subject TEXT,
        admission TEXT NOT NULL,
        autopromote BIGINT NOT NULL,
        locked BOOLEAN NOT NULL,
        roaming TEXT,
        notification TEXT,
        PRIMARY KEY (organizer, conference_key),
        UNIQUE (organizer, uri_id)
    );
    CREATE TABLE meeting_users (
        organizer TEXT NOT NULL,
        conference_key TEXT NOT NULL,
        position BIGINT NOT NULL,
        aor TEXT NOT NULL,
        presenter BOOLEAN NOT NULL,
        PRIMARY KEY (organizer, conference_key, position),
        FOREIGN KEY (organizer, conference_key) REFERENCES meetings (organizer, conference_key)
            ON DELETE CASCADE
    );
    CREATE TABLE meeting_views (
        organizer TEXT NOT NULL,
        conference_key TEXT NOT NULL,
        position BIGINT NOT NULL,
        mcu TEXT NOT NULL,
        settings TEXT,
        PRIMARY KEY (organizer, conference_key, position),
        FOREIGN KEY (organizer, conference_key) REFERENCES meetings (organizer, conference_key)
            ON DELETE CASCADE
    );",
    // 4: persistent chat rooms and their sealed chats (P4; [MS-XCCOSIP]; SRV-SR-16).
    "CREATE TABLE chat_rooms (
        guid TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        name TEXT NOT NULL,
        name_key TEXT NOT NULL,
        description TEXT NOT NULL,
        behavior TEXT NOT NULL,
        is_open BOOLEAN NOT NULL,
        disabled BOOLEAN NOT NULL,
        created BIGINT NOT NULL,
        updated BIGINT NOT NULL,
        UNIQUE (domain, name_key)
    );
    CREATE TABLE chat_room_users (
        guid TEXT NOT NULL REFERENCES chat_rooms (guid) ON DELETE CASCADE,
        role TEXT NOT NULL,
        aor TEXT NOT NULL,
        PRIMARY KEY (guid, role, aor)
    );
    CREATE TABLE chat_messages (
        guid TEXT NOT NULL REFERENCES chat_rooms (guid) ON DELETE CASCADE,
        chat_id BIGINT NOT NULL,
        at BIGINT NOT NULL,
        nonce BYTEA NOT NULL,
        sealed BYTEA NOT NULL,
        PRIMARY KEY (guid, chat_id)
    );
    CREATE INDEX chat_messages_at ON chat_messages (at);",
    // 5: the directory's revision (SRV-SR-34): one counter, raised in the same transaction as
    // every change of `sip_users`, so each node sees when it must load the users again.
    "CREATE TABLE directory_revision (id BIGINT PRIMARY KEY, revision BIGINT NOT NULL);
    INSERT INTO directory_revision (id, revision) VALUES (1, 0);",
    // 6: DPoP proofs seen by any node until they expire (SRV-SR-43): the key is a digest.
    "CREATE TABLE dpop_proofs (id BYTEA PRIMARY KEY, expires BIGINT NOT NULL);
    CREATE INDEX dpop_proofs_expires ON dpop_proofs (expires);",
    // 7: administrator changes waiting for a second administrator (SRV-SR-44).
    "CREATE TABLE admin_approvals (
        id TEXT PRIMARY KEY,
        requester TEXT NOT NULL,
        area TEXT NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        body BYTEA NOT NULL,
        created BIGINT NOT NULL,
        expires BIGINT NOT NULL
    );",
    // 8: where each node's audit chain stood, outside the log host (SRV-SR-45).
    "CREATE TABLE audit_anchors (
        node TEXT NOT NULL,
        run TEXT NOT NULL,
        seq BIGINT NOT NULL,
        chain TEXT NOT NULL,
        ts BIGINT NOT NULL,
        PRIMARY KEY (node, run, seq)
    );
    CREATE INDEX audit_anchors_ts ON audit_anchors (node, ts);",
    // 9: SRV-SR-67: the user certificates of an address issued until `revoked_until` are
    // revoked (one row per address, the latest revocation; changes raise the revision).
    "CREATE TABLE certificate_revocations (
        sip TEXT PRIMARY KEY,
        revoked_until BIGINT NOT NULL
    );",
];

/// Raises the directory's revision (in the transaction of a change of `sip_users`).
const RAISE_REVISION: &str = "UPDATE directory_revision SET revision = revision + 1 WHERE id = 1";

/// The schema version this program needs.
pub const SCHEMA_VERSION: i64 = MIGRATIONS.len() as i64;

const MAX_SIP: usize = 256;
const MAX_PRINCIPAL: usize = 256;

/// SRV-SR-44: an administrator's change that waits for a second administrator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// 32 lower-case hex digits (128 random bits).
    pub id: String,
    /// The administrator who asked for the change (their configured name).
    pub requester: String,
    /// The kind of change (`users`, `rooms`, `oidc`).
    pub area: String,
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
    pub created: u64,
    pub expires: u64,
}

const MAX_APPROVAL_BODY: usize = 64 * 1024;

fn check_approval(a: &Approval) -> Result<(), Error> {
    if !approval_ok(&a.id) {
        return Err(Error::Invalid("approval id"));
    }
    if a.requester.is_empty() || a.requester.len() > 256 || a.area.len() > 16 {
        return Err(Error::Invalid("approval requester"));
    }
    if a.method.len() > 8 || a.path.len() > 1024 || a.body.len() > MAX_APPROVAL_BODY {
        return Err(Error::Invalid("approval request"));
    }
    Ok(())
}

fn approval_ok(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// Normalised SIP address, `sip:user@domain` in lower case.
    pub sip: String,
    /// Kerberos principal, `name@REALM`.
    pub principal: String,
    pub enabled: bool,
    /// Unix time of the last change.
    pub updated: u64,
}

#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    /// The database holds a newer schema than this program knows.
    NewerSchema(i64),
    Sqlite(rusqlite::Error),
    Postgres(tokio_postgres::Error),
    Tls(String),
    Poisoned,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Invalid(w) => write!(f, "invalid value: {w}"),
            Error::NewerSchema(v) => write!(
                f,
                "the database has schema version {v}, this program knows {SCHEMA_VERSION}"
            ),
            Error::Sqlite(e) => write!(f, "sqlite: {e}"),
            Error::Postgres(e) => write!(f, "postgresql: {e}"),
            Error::Tls(e) => write!(f, "postgresql tls: {e}"),
            Error::Poisoned => f.write_str("store lock poisoned"),
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Sqlite(e)
    }
}

impl From<tokio_postgres::Error> for Error {
    fn from(e: tokio_postgres::Error) -> Self {
        Error::Postgres(e)
    }
}

pub mod address_book;
pub use address_book::{check_address_book, AddressBook, Group, Person, MAX_GROUP_MEMBERS};
pub mod meetings;
pub use meetings::{check_meeting, Meeting};
pub mod chat;
pub use chat::{check_room, Chat, ChatKey, Room};

fn plain(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_graphic() && !b"<>\"'\\;,".contains(&b))
}

/// A normalised SIP address: `sip:user@domain`, lower case, no separators.
pub fn sip_ok(sip: &str) -> bool {
    sip.len() <= MAX_SIP
        && sip.starts_with("sip:")
        && sip.matches('@').count() == 1
        && !sip.ends_with('@')
        && !sip.starts_with("sip:@")
        && plain(sip)
        && sip == sip.to_ascii_lowercase()
}

/// Checks a user before it is stored.
pub fn check_user(u: &User) -> Result<(), Error> {
    if !sip_ok(&u.sip) {
        return Err(Error::Invalid("sip"));
    }
    let mut parts = u.principal.split('@');
    let principal_ok = u.principal.len() <= MAX_PRINCIPAL
        && matches!((parts.next(), parts.next(), parts.next()), (Some(a), Some(b), None) if !a.is_empty() && !b.is_empty())
        && plain(&u.principal)
        // The `sip:` namespace belongs to TLS-DSK certificate principals.
        && !u.principal.to_ascii_lowercase().starts_with("sip:");
    if !principal_ok {
        return Err(Error::Invalid("principal"));
    }
    if i64::try_from(u.updated).is_err() {
        return Err(Error::Invalid("updated"));
    }
    Ok(())
}

#[derive(Clone)]
enum Backend {
    Sqlite(Arc<Mutex<rusqlite::Connection>>),
    Postgres(Arc<Pg>),
}

/// One PostgreSQL connection per node behind a lock (transactions need it exclusively),
/// rebuilt on demand: after a failover it reaches the new primary.
struct Pg {
    cfg: tokio_postgres::Config,
    /// `None`: Unix socket (no TLS).
    tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
    client: tokio::sync::Mutex<Option<tokio_postgres::Client>>,
}

/// Connection guard: the live client.
type PgClient<'a> = tokio::sync::MappedMutexGuard<'a, tokio_postgres::Client>;

/// Bounds for reaching and watching a database host (HA: a dead primary must be noticed
/// within seconds, then the next host is tried).
const PG_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const PG_KEEPALIVE_IDLE: std::time::Duration = std::time::Duration::from_secs(10);
const PG_TCP_USER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

impl Pg {
    async fn connect(&self) -> Result<tokio_postgres::Client, Error> {
        Ok(match &self.tls {
            None => {
                let (client, conn) = self.cfg.connect(tokio_postgres::NoTls).await?;
                tokio::spawn(conn);
                client
            }
            Some(tls) => {
                let (client, conn) = self.cfg.connect(tls.clone()).await?;
                tokio::spawn(conn);
                client
            }
        })
    }

    /// The client, connected anew if there is none or it was closed.
    async fn client(&self) -> Result<PgClient<'_>, Error> {
        let mut guard = self.client.lock().await;
        if guard.as_ref().is_none_or(tokio_postgres::Client::is_closed) {
            *guard = None;
            *guard = Some(self.connect().await?);
        }
        tokio::sync::MutexGuard::try_map(guard, Option::as_mut)
            .map_err(|_| Error::Invalid("postgresql connection"))
    }

    /// Drops the client after an error that means "this is no (longer the) primary": the
    /// connection is gone, the server shuts down, or it accepts only reads (a demoted primary).
    async fn lost(&self, e: &Error) -> bool {
        let Error::Postgres(e) = e else {
            return false;
        };
        use tokio_postgres::error::SqlState;
        let failover = e.is_closed()
            || e.code().is_some_and(|c| {
                [
                    SqlState::READ_ONLY_SQL_TRANSACTION,
                    SqlState::ADMIN_SHUTDOWN,
                    SqlState::CRASH_SHUTDOWN,
                    SqlState::CANNOT_CONNECT_NOW,
                ]
                .contains(c)
                    || c.code().starts_with("08")
            });
        if failover {
            *self.client.lock().await = None;
        }
        failover
    }
}

/// The store; cheap to clone.
#[derive(Clone)]
pub struct Store {
    backend: Backend,
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn version_of(index: usize) -> i64 {
    i64::try_from(index).unwrap_or(i64::MAX).saturating_add(1)
}

impl Store {
    /// Opens (or creates) an SQLite database and brings its schema up to date. `:memory:` gives
    /// a database for tests.
    pub fn open_sqlite(path: &Path) -> Result<Self, Error> {
        let conn = rusqlite::Connection::open(path)?;
        // WAL for concurrent readers (the result row is the new mode); deleted content is
        // overwritten (APP.4.3: no residues).
        let _: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        conn.execute_batch("PRAGMA secure_delete = ON; PRAGMA foreign_keys = ON;")?;
        let store = Self {
            backend: Backend::Sqlite(Arc::new(Mutex::new(conn))),
        };
        store.migrate_sqlite()?;
        Ok(store)
    }

    fn sqlite(&self) -> Result<std::sync::MutexGuard<'_, rusqlite::Connection>, Error> {
        match &self.backend {
            Backend::Sqlite(c) => c.lock().map_err(|_| Error::Poisoned),
            Backend::Postgres(_) => Err(Error::Invalid("backend")),
        }
    }

    fn migrate_sqlite(&self) -> Result<(), Error> {
        let mut c = self.sqlite()?;
        let tx = c.transaction()?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS schema_version (version BIGINT NOT NULL)")?;
        let current: i64 = tx.query_row(
            "SELECT coalesce(max(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )?;
        if current > SCHEMA_VERSION {
            return Err(Error::NewerSchema(current));
        }
        for (i, step) in MIGRATIONS.iter().enumerate() {
            let v = version_of(i);
            if v > current {
                tx.execute_batch(step)?;
                tx.execute("INSERT INTO schema_version (version) VALUES (?1)", [v])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Connects to PostgreSQL. `conninfo` is a libpq-style string (`host=… dbname=… user=…`).
    /// A Unix-socket host needs no TLS; every TCP host needs `tls.ca` (PEM) and is verified.
    /// The server signs in with its client certificate (`tls.client`, pg_hba `cert`) or, on a
    /// Unix socket, as its system user (`peer`); a password in the string is refused, so
    /// that none is stored in the configuration.
    pub async fn connect_postgres(conninfo: &str, tls: PgTls<'_>) -> Result<Self, Error> {
        let mut cfg: tokio_postgres::Config = conninfo.parse()?;
        if cfg.get_password().is_some() {
            return Err(Error::Invalid(
                "no password in the connection string: use a client certificate (TCP) or a Unix socket",
            ));
        }
        let hosts = cfg.get_hosts();
        let local = !hosts.is_empty()
            && hosts
                .iter()
                .all(|h| matches!(h, tokio_postgres::config::Host::Unix(_)));
        // HA: several hosts may be named (`host=db1,db2,db3`); only the writable primary is
        // used, whatever the string says.
        cfg.target_session_attrs(tokio_postgres::config::TargetSessionAttrs::ReadWrite);
        if cfg.get_connect_timeout().is_none() {
            cfg.connect_timeout(PG_CONNECT_TIMEOUT);
        }
        cfg.keepalives(true);
        cfg.keepalives_idle(PG_KEEPALIVE_IDLE);
        cfg.tcp_user_timeout(PG_TCP_USER_TIMEOUT);
        let tls = if local {
            None
        } else {
            let ca = tls.ca.ok_or(Error::Tls(
                "a TCP connection needs store.ca (TLS is required)".into(),
            ))?;
            cfg.ssl_mode(tokio_postgres::config::SslMode::Require);
            Some(tokio_postgres_rustls::MakeRustlsConnect::new(client_tls(
                ca, tls.client,
            )?))
        };
        let pg = Pg {
            cfg,
            tls,
            client: tokio::sync::Mutex::new(None),
        };
        let first = pg.connect().await?;
        *pg.client.lock().await = Some(first);
        let store = Self {
            backend: Backend::Postgres(Arc::new(pg)),
        };
        store.retry(|| store.migrate_postgres()).await?;
        Ok(store)
    }

    /// The PostgreSQL client (reconnecting if needed).
    async fn pg(&self) -> Result<PgClient<'_>, Error> {
        match &self.backend {
            Backend::Postgres(p) => p.client().await,
            Backend::Sqlite(_) => Err(Error::Invalid("backend")),
        }
    }

    /// Runs `f` once more on a fresh connection when it failed because the primary went away
    /// (failover). Safe here: every operation is idempotent or one whole transaction.
    async fn retry<T, F, Fut>(&self, f: F) -> Result<T, Error>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T, Error>>,
    {
        match f().await {
            Err(e) => match &self.backend {
                Backend::Postgres(p) if p.lost(&e).await => f().await,
                _ => Err(e),
            },
            ok => ok,
        }
    }

    async fn migrate_postgres(&self) -> Result<(), Error> {
        let c = self.pg().await?;
        c.batch_execute("CREATE TABLE IF NOT EXISTS schema_version (version BIGINT NOT NULL)")
            .await?;
        // One migration at a time across nodes (P3): a transaction-level advisory lock.
        c.batch_execute("BEGIN; SELECT pg_advisory_xact_lock(4711);")
            .await?;
        let result = async {
            let current: i64 = c
                .query_one("SELECT coalesce(max(version), 0) FROM schema_version", &[])
                .await?
                .get(0);
            if current > SCHEMA_VERSION {
                return Err(Error::NewerSchema(current));
            }
            for (i, step) in MIGRATIONS.iter().enumerate() {
                let v = version_of(i);
                if v > current {
                    c.batch_execute(step).await?;
                    c.execute("INSERT INTO schema_version (version) VALUES ($1)", &[&v])
                        .await?;
                }
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) => Ok(c.batch_execute("COMMIT").await?),
            Err(e) => {
                let _ = c.batch_execute("ROLLBACK").await;
                Err(e)
            }
        }
    }

    /// `sqlite` or `postgresql`.
    pub fn kind(&self) -> &'static str {
        match self.backend {
            Backend::Sqlite(_) => "sqlite",
            Backend::Postgres(_) => "postgresql",
        }
    }

    pub async fn schema_version(&self) -> Result<i64, Error> {
        let sql = "SELECT coalesce(max(version), 0) FROM schema_version";
        match &self.backend {
            Backend::Sqlite(_) => Ok(self.sqlite()?.query_row(sql, [], |r| r.get(0))?),
            Backend::Postgres(_) => {
                self.retry(|| async { Ok(self.pg().await?.query_one(sql, &[]).await?.get(0)) })
                    .await
            }
        }
    }

    pub async fn users(&self) -> Result<Vec<User>, Error> {
        Ok(self.users_at().await?.0)
    }

    /// The directory's revision (SRV-SR-34): raised by every change of the users.
    pub async fn directory_revision(&self) -> Result<u64, Error> {
        let sql = "SELECT revision FROM directory_revision WHERE id = 1";
        match &self.backend {
            Backend::Sqlite(_) => Ok(to_u64(self.sqlite()?.query_row(sql, [], |r| r.get(0))?)),
            Backend::Postgres(_) => Ok(to_u64(
                self.retry(|| async { Ok(self.pg().await?.query_one(sql, &[]).await?.get(0)) })
                    .await?,
            )),
        }
    }

    /// The users and the revision they belong to, read in one transaction (a change between
    /// the two reads cannot pair old users with a new revision).
    pub async fn users_at(&self) -> Result<(Vec<User>, u64), Error> {
        let sql = "SELECT sip, principal, enabled, updated FROM sip_users ORDER BY sip";
        let rev = "SELECT revision FROM directory_revision WHERE id = 1";
        match &self.backend {
            Backend::Sqlite(_) => {
                let mut c = self.sqlite()?;
                let tx = c.transaction()?;
                let revision: i64 = tx.query_row(rev, [], |r| r.get(0))?;
                let users = {
                    let mut st = tx.prepare(sql)?;
                    let rows = st.query_map([], |r| {
                        Ok(User {
                            sip: r.get(0)?,
                            principal: r.get(1)?,
                            enabled: r.get(2)?,
                            updated: to_u64(r.get(3)?),
                        })
                    })?;
                    rows.collect::<Result<Vec<_>, _>>()?
                };
                tx.commit()?;
                Ok((users, to_u64(revision)))
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    let mut c = self.pg().await?;
                    let tx = c
                        .build_transaction()
                        .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
                        .read_only(true)
                        .start()
                        .await?;
                    let revision: i64 = tx.query_one(rev, &[]).await?.get(0);
                    let users = tx
                        .query(sql, &[])
                        .await?
                        .iter()
                        .map(|r| User {
                            sip: r.get(0),
                            principal: r.get(1),
                            enabled: r.get(2),
                            updated: to_u64(r.get(3)),
                        })
                        .collect();
                    tx.commit().await?;
                    Ok((users, to_u64(revision)))
                })
                .await
            }
        }
    }

    /// Adds or replaces the user with this SIP address.
    pub async fn put_user(&self, u: &User) -> Result<(), Error> {
        check_user(u)?;
        let updated = to_i64(u.updated);
        match &self.backend {
            Backend::Sqlite(_) => {
                let mut c = self.sqlite()?;
                let tx = c.transaction()?;
                tx.execute(
                    "INSERT INTO sip_users (sip, principal, enabled, updated) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (sip) DO UPDATE SET principal = excluded.principal,
                     enabled = excluded.enabled, updated = excluded.updated",
                    rusqlite::params![u.sip, u.principal, u.enabled, updated],
                )?;
                tx.execute(RAISE_REVISION, [])?;
                tx.commit()?;
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    let mut c = self.pg().await?;
                    let tx = c.transaction().await?;
                    tx.execute(
                        "INSERT INTO sip_users (sip, principal, enabled, updated) VALUES ($1, $2, $3, $4)
                         ON CONFLICT (sip) DO UPDATE SET principal = excluded.principal,
                         enabled = excluded.enabled, updated = excluded.updated",
                        &[&u.sip, &u.principal, &u.enabled, &updated],
                    )
                    .await?;
                    tx.execute(RAISE_REVISION, &[]).await?;
                    Ok(tx.commit().await?)
                })
                .await?;
            }
        }
        Ok(())
    }

    /// SRV-SR-43: records the proof `id` (a 32-byte digest) until `expires`; `true` if no node
    /// recorded it before (or only an expired record of it is left), `false` for a replay. One
    /// statement, so atomic across nodes. Not retried: a lost answer would make the retry look
    /// like a replay – the sign-in fails, closed.
    pub async fn claim_proof(&self, id: &[u8], expires: u64, now: u64) -> Result<bool, Error> {
        if id.len() != 32 {
            return Err(Error::Invalid("proof id"));
        }
        let (exp, now) = (
            i64::try_from(expires).map_err(|_| Error::Invalid("expires"))?,
            i64::try_from(now).map_err(|_| Error::Invalid("now"))?,
        );
        Ok(match &self.backend {
            Backend::Sqlite(_) => {
                self.sqlite()?.execute(
                    "INSERT INTO dpop_proofs (id, expires) VALUES (?1, ?2) \
                     ON CONFLICT (id) DO UPDATE SET expires = excluded.expires \
                     WHERE dpop_proofs.expires < ?3",
                    rusqlite::params![id, exp, now],
                )? == 1
            }
            Backend::Postgres(_) => {
                self.pg()
                    .await?
                    .execute(
                        "INSERT INTO dpop_proofs (id, expires) VALUES ($1, $2) \
                         ON CONFLICT (id) DO UPDATE SET expires = EXCLUDED.expires \
                         WHERE dpop_proofs.expires < $3",
                        &[&id, &exp, &now],
                    )
                    .await?
                    == 1
            }
        })
    }

    /// SRV-SR-43: removes the proofs expired before `now`; returns how many are left.
    pub async fn purge_proofs(&self, now: u64) -> Result<u64, Error> {
        let now = i64::try_from(now).map_err(|_| Error::Invalid("now"))?;
        let left: i64 = match &self.backend {
            Backend::Sqlite(_) => {
                let c = self.sqlite()?;
                c.execute("DELETE FROM dpop_proofs WHERE expires < ?1", [now])?;
                c.query_row("SELECT count(*) FROM dpop_proofs", [], |r| r.get(0))?
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    let c = self.pg().await?;
                    c.execute("DELETE FROM dpop_proofs WHERE expires < $1", &[&now])
                        .await?;
                    Ok(c.query_one("SELECT count(*) FROM dpop_proofs", &[])
                        .await?
                        .get(0))
                })
                .await?
            }
        };
        Ok(u64::try_from(left).unwrap_or(0))
    }

    /// SRV-SR-44: stores a change to approve; `false` when `max` live ones wait already
    /// (expired ones are removed first).
    pub async fn put_approval(&self, a: &Approval, now: u64, max: u64) -> Result<bool, Error> {
        check_approval(a)?;
        let (now, max) = (to_i64(now), to_i64(max));
        let (created, expires) = (to_i64(a.created), to_i64(a.expires));
        let purge = "DELETE FROM admin_approvals WHERE expires < ";
        let count = "SELECT count(*) FROM admin_approvals";
        match &self.backend {
            Backend::Sqlite(_) => {
                let mut c = self.sqlite()?;
                let tx = c.transaction()?;
                tx.execute(&format!("{purge}?1"), [now])?;
                let n: i64 = tx.query_row(count, [], |r| r.get(0))?;
                if n >= max {
                    return Ok(false);
                }
                tx.execute(
                    "INSERT INTO admin_approvals \
                     (id, requester, area, method, path, body, created, expires) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    rusqlite::params![
                        a.id,
                        a.requester,
                        a.area,
                        a.method,
                        a.path,
                        a.body,
                        created,
                        expires
                    ],
                )?;
                tx.commit()?;
                Ok(true)
            }
            Backend::Postgres(_) => {
                let mut c = self.pg().await?;
                let tx = c.transaction().await?;
                // One writer at a time, so the count holds (SRV-SR-44 budget).
                tx.execute("LOCK TABLE admin_approvals IN EXCLUSIVE MODE", &[])
                    .await?;
                tx.execute(&format!("{purge}$1"), &[&now]).await?;
                let n: i64 = tx.query_one(count, &[]).await?.get(0);
                if n >= max {
                    return Ok(false);
                }
                tx.execute(
                    "INSERT INTO admin_approvals \
                     (id, requester, area, method, path, body, created, expires) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                    &[
                        &a.id,
                        &a.requester,
                        &a.area,
                        &a.method,
                        &a.path,
                        &a.body,
                        &created,
                        &expires,
                    ],
                )
                .await?;
                tx.commit().await?;
                Ok(true)
            }
        }
    }

    /// SRV-SR-44: the changes waiting for approval (expired ones included: the caller decides).
    pub async fn approvals(&self) -> Result<Vec<Approval>, Error> {
        let sql = "SELECT id, requester, area, method, path, body, created, expires \
                   FROM admin_approvals ORDER BY created, id";
        match &self.backend {
            Backend::Sqlite(_) => {
                let c = self.sqlite()?;
                let mut st = c.prepare(sql)?;
                let rows = st.query_map([], |r| {
                    Ok(Approval {
                        id: r.get(0)?,
                        requester: r.get(1)?,
                        area: r.get(2)?,
                        method: r.get(3)?,
                        path: r.get(4)?,
                        body: r.get(5)?,
                        created: to_u64(r.get(6)?),
                        expires: to_u64(r.get(7)?),
                    })
                })?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    Ok(self
                        .pg()
                        .await?
                        .query(sql, &[])
                        .await?
                        .iter()
                        .map(|r| Approval {
                            id: r.get(0),
                            requester: r.get(1),
                            area: r.get(2),
                            method: r.get(3),
                            path: r.get(4),
                            body: r.get(5),
                            created: to_u64(r.get(6)),
                            expires: to_u64(r.get(7)),
                        })
                        .collect())
                })
                .await
            }
        }
    }

    /// SRV-SR-44: removes the change `id` and returns it – once: of two administrators who
    /// decide at the same time, only one gets it.
    pub async fn take_approval(&self, id: &str) -> Result<Option<Approval>, Error> {
        if !approval_ok(id) {
            return Err(Error::Invalid("approval id"));
        }
        let sql = "DELETE FROM admin_approvals WHERE id = ID \
                   RETURNING id, requester, area, method, path, body, created, expires";
        match &self.backend {
            Backend::Sqlite(_) => {
                let c = self.sqlite()?;
                let mut st = c.prepare(&sql.replace("ID", "?1"))?;
                let mut rows = st.query_map([id], |r| {
                    Ok(Approval {
                        id: r.get(0)?,
                        requester: r.get(1)?,
                        area: r.get(2)?,
                        method: r.get(3)?,
                        path: r.get(4)?,
                        body: r.get(5)?,
                        created: to_u64(r.get(6)?),
                        expires: to_u64(r.get(7)?),
                    })
                })?;
                Ok(rows.next().transpose()?)
            }
            Backend::Postgres(_) => Ok(self
                .pg()
                .await?
                .query_opt(&sql.replace("ID", "$1"), &[&id])
                .await?
                .map(|r| Approval {
                    id: r.get(0),
                    requester: r.get(1),
                    area: r.get(2),
                    method: r.get(3),
                    path: r.get(4),
                    body: r.get(5),
                    created: to_u64(r.get(6)),
                    expires: to_u64(r.get(7)),
                })),
        }
    }

    /// SRV-SR-45: records where `node`'s audit chain stood at `ts` (an anchor once written is
    /// kept until [`Store::purge_audit_anchors`]).
    pub async fn put_audit_anchor(
        &self,
        node: &str,
        run: &str,
        seq: u64,
        chain: &str,
        ts: u64,
    ) -> Result<(), Error> {
        let hex = |v: &str| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit());
        if node.is_empty() || node.len() > 255 || !hex(run) || !hex(chain) {
            return Err(Error::Invalid("audit anchor"));
        }
        let (seq, ts) = (to_i64(seq), to_i64(ts));
        let sql =
            "INSERT INTO audit_anchors (node, run, seq, chain, ts) VALUES (P1, P2, P3, P4, P5) \
                   ON CONFLICT (node, run, seq) DO NOTHING";
        match &self.backend {
            Backend::Sqlite(_) => {
                self.sqlite()?.execute(
                    &sql.replace('P', "?"),
                    rusqlite::params![node, run, seq, chain, ts],
                )?;
                Ok(())
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    self.pg()
                        .await?
                        .execute(&sql.replace('P', "$"), &[&node, &run, &seq, &chain, &ts])
                        .await?;
                    Ok(())
                })
                .await
            }
        }
    }

    /// SRV-SR-45: `node`'s anchors from `since` on, oldest first: (run, seq, chain, ts).
    pub async fn audit_anchors(
        &self,
        node: &str,
        since: u64,
    ) -> Result<Vec<(String, u64, String, u64)>, Error> {
        let since = to_i64(since);
        let sql = "SELECT run, seq, chain, ts FROM audit_anchors \
                   WHERE node = P1 AND ts >= P2 ORDER BY ts, seq";
        match &self.backend {
            Backend::Sqlite(_) => {
                let c = self.sqlite()?;
                let mut st = c.prepare(&sql.replace('P', "?"))?;
                let rows = st.query_map(rusqlite::params![node, since], |r| {
                    Ok((r.get(0)?, to_u64(r.get(1)?), r.get(2)?, to_u64(r.get(3)?)))
                })?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    Ok(self
                        .pg()
                        .await?
                        .query(&sql.replace('P', "$"), &[&node, &since])
                        .await?
                        .iter()
                        .map(|r| (r.get(0), to_u64(r.get(1)), r.get(2), to_u64(r.get(3))))
                        .collect())
                })
                .await
            }
        }
    }

    /// SRV-SR-45: removes anchors older than `before` (retention).
    pub async fn purge_audit_anchors(&self, before: u64) -> Result<u64, Error> {
        let before = to_i64(before);
        let sql = "DELETE FROM audit_anchors WHERE ts < P1";
        Ok(match &self.backend {
            Backend::Sqlite(_) => self.sqlite()?.execute(&sql.replace('P', "?"), [before])? as u64,
            Backend::Postgres(_) => {
                self.retry(|| async {
                    Ok(self
                        .pg()
                        .await?
                        .execute(&sql.replace('P', "$"), &[&before])
                        .await?)
                })
                .await?
            }
        })
    }

    /// Removes a user; `false` if there was none.
    pub async fn delete_user(&self, sip: &str) -> Result<bool, Error> {
        if sip.len() > MAX_SIP {
            return Err(Error::Invalid("sip"));
        }
        Ok(match &self.backend {
            Backend::Sqlite(_) => {
                let mut c = self.sqlite()?;
                let tx = c.transaction()?;
                let n = tx.execute("DELETE FROM sip_users WHERE sip = ?1", [sip])?;
                if n > 0 {
                    tx.execute(RAISE_REVISION, [])?;
                }
                tx.commit()?;
                n > 0
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    let mut c = self.pg().await?;
                    let tx = c.transaction().await?;
                    let n = tx
                        .execute("DELETE FROM sip_users WHERE sip = $1", &[&sip])
                        .await?;
                    if n > 0 {
                        tx.execute(RAISE_REVISION, &[]).await?;
                    }
                    tx.commit().await?;
                    Ok(n)
                })
                .await?
                    > 0
            }
        })
    }

    /// SRV-SR-67: revokes every user certificate of `sip` issued until `until` (Unix seconds).
    /// A later revocation of the same address replaces an earlier one, never the other way
    /// round; rows older than any certificate can be (`forget_before`) are removed. Raises the
    /// directory's revision, so every node ends the sessions of those certificates.
    pub async fn revoke_certificates(
        &self,
        sip: &str,
        until: u64,
        forget_before: u64,
    ) -> Result<(), Error> {
        if !sip_ok(sip) {
            return Err(Error::Invalid("sip"));
        }
        let (until, forget) = (to_i64(until), to_i64(forget_before));
        match &self.backend {
            Backend::Sqlite(_) => {
                let mut c = self.sqlite()?;
                let tx = c.transaction()?;
                tx.execute(
                    "INSERT INTO certificate_revocations (sip, revoked_until) VALUES (?1, ?2)
                     ON CONFLICT (sip) DO UPDATE SET
                     revoked_until = max(certificate_revocations.revoked_until, excluded.revoked_until)",
                    rusqlite::params![sip, until],
                )?;
                tx.execute(
                    "DELETE FROM certificate_revocations WHERE revoked_until < ?1",
                    [forget],
                )?;
                tx.execute(RAISE_REVISION, [])?;
                tx.commit()?;
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    let mut c = self.pg().await?;
                    let tx = c.transaction().await?;
                    tx.execute(
                        "INSERT INTO certificate_revocations (sip, revoked_until) VALUES ($1, $2)
                         ON CONFLICT (sip) DO UPDATE SET revoked_until =
                         GREATEST(certificate_revocations.revoked_until, EXCLUDED.revoked_until)",
                        &[&sip, &until],
                    )
                    .await?;
                    tx.execute(
                        "DELETE FROM certificate_revocations WHERE revoked_until < $1",
                        &[&forget],
                    )
                    .await?;
                    tx.execute(RAISE_REVISION, &[]).await?;
                    Ok(tx.commit().await?)
                })
                .await?;
            }
        }
        Ok(())
    }

    /// SRV-SR-67: every address whose certificates issued until a time are revoked, with that
    /// time.
    pub async fn certificate_revocations(&self) -> Result<Vec<(String, u64)>, Error> {
        let sql = "SELECT sip, revoked_until FROM certificate_revocations ORDER BY sip";
        match &self.backend {
            Backend::Sqlite(_) => {
                let c = self.sqlite()?;
                let mut st = c.prepare(sql)?;
                let rows = st.query_map([], |r| Ok((r.get(0)?, to_u64(r.get(1)?))))?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    Ok(self
                        .pg()
                        .await?
                        .query(sql, &[])
                        .await?
                        .iter()
                        .map(|r| (r.get(0), to_u64(r.get(1))))
                        .collect())
                })
                .await
            }
        }
    }
}

/// TLS for PostgreSQL over TCP.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgTls<'a> {
    /// PEM: the CA that issued the database server's certificate (only this one is trusted).
    pub ca: Option<&'a Path>,
    /// PEM: the server's client certificate chain and its private key, for certificate
    /// authentication (pg_hba `cert`; the certificate's CN is the database user).
    pub client: Option<(&'a Path, &'a Path)>,
}

/// rustls client configuration for PostgreSQL: the server's BSI provider, the given CA only,
/// and the client certificate if one is given.
fn client_tls(ca: &Path, client: Option<(&Path, &Path)>) -> Result<rustls::ClientConfig, Error> {
    use rustls::pki_types::pem::PemObject;
    let pem = std::fs::read(ca).map_err(|e| Error::Tls(format!("{}: {e}", ca.display())))?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|e| Error::Tls(format!("{}: {e:?}", ca.display())))?;
        roots
            .add(cert)
            .map_err(|e| Error::Tls(format!("{}: {e}", ca.display())))?;
    }
    if roots.is_empty() {
        return Err(Error::Tls(format!("{}: no certificate", ca.display())));
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(tls_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| Error::Tls(e.to_string()))
        .map(|b| b.with_root_certificates(roots))?;
    match client {
        None => Ok(builder.with_no_client_auth()),
        Some((cert, key)) => {
            let chain: Vec<_> = rustls::pki_types::CertificateDer::pem_file_iter(cert)
                .map_err(|e| Error::Tls(format!("{}: {e:?}", cert.display())))?
                .collect::<Result<_, _>>()
                .map_err(|e| Error::Tls(format!("{}: {e:?}", cert.display())))?;
            if chain.is_empty() {
                return Err(Error::Tls(format!("{}: no certificate", cert.display())));
            }
            let key = rustls::pki_types::PrivateKeyDer::from_pem_file(key)
                .map_err(|e| Error::Tls(format!("{}: {e:?}", key.display())))?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| Error::Tls(e.to_string()))
        }
    }
}

/// The TLS profile of every connection of the server (SIP, HTTPS, WebSocket, PostgreSQL, LDAP):
/// rustls on aws-lc-rs narrowed to [BSI TR-02102-2] 2026-01: TLS 1.3 with AES-GCM, TLS 1.2 with
/// ECDHE and AES-GCM (Tables 3 and 13, pp. 7 and 14). Key exchange: the hybrid post-quantum
/// group SecP384r1MLKEM1024 first (announced for TLS, p. 13), then secp384r1 (p. 13) for peers
/// without it (PostgreSQL, LDAP, syslog collectors with older TLS libraries). No group under
/// 384 bits: NIST deprecates them for key establishment now and disallows them after
/// 2027-12-31 (Crypto Transitions timelines, SP 800-131A Rev. 3; NIST IR 8547), so neither
/// SecP256r1MLKEM768 nor secp256r1. ChaCha20-Poly1305 and X25519 are not listed in TR-02102-2
/// and are therefore not offered.
pub fn tls_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{cipher_suite as cs, default_provider, kx_group};
    rustls::crypto::CryptoProvider {
        cipher_suites: vec![
            cs::TLS13_AES_256_GCM_SHA384,
            cs::TLS13_AES_128_GCM_SHA256,
            cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![kx_group::SECP384R1MLKEM1024, kx_group::SECP384R1],
        ..default_provider()
    }
}

#[cfg(test)]
mod tests;
