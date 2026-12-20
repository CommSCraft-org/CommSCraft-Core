//! Scheduled and static meetings of the focus factory ([MS-CONFPRO] 20250520 §3.2.1, p. 37:
//! the Conference Table, indexed by organizer and Conference-Id). Our own data model
//! (`docs/architecture/data-model.md`): one row per meeting, its invitees and its MCU views in
//! child tables. A meeting is written with its children in one transaction, and only if the
//! stored version is the one the writer expects (no lost update between nodes).
//!
//! Security by design: every value is checked before it is stored (lengths, characters, the
//! conference URI ID as 32 hex digits from the server); the stored XML fragments
//! (organizer-roaming-data, notification-data, entity-settings) are bounded and were written by
//! the server from a parsed document, never taken over as raw client text.

use crate::{sip_ok, to_i64, to_u64, Backend, Error, Store};

/// Bounds of one meeting (SRV-SR-09; [MS-CONFPRO] §2.2.1.2, p. 15 and §2.2.1.5, p. 17 ask for
/// at least 4096 bytes of roaming and notification data and 2048 bytes of entity-settings).
pub const MAX_SUBJECT: usize = 256;
pub const MAX_DATA: usize = 8192;
pub const MAX_SETTINGS: usize = 4096;
pub const MAX_MEETING_USERS: usize = 250;
pub const MAX_VIEWS: usize = 16;
const MAX_MCU: usize = 64;

/// One meeting of an organizer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Meeting {
    /// `sip:user@domain`, lower case.
    pub organizer: String,
    /// The organizer's Conference-Id as sent (8–32 ASCII alphanumerics); unique per organizer
    /// without regard to case.
    pub conference_id: String,
    /// The ID in the conference URIs: 32 hex digits chosen by the server (SRV-SR-09).
    pub uri_id: String,
    pub is_static: bool,
    /// Starts at 1, one higher with every modifyConference (§2.2.1.1, p. 14).
    pub version: u32,
    pub created: u64,
    /// last-update (§2.2.1.2, p. 14).
    pub updated: u64,
    /// last-activate: when someone last joined while it was not active.
    pub activated: Option<u64>,
    /// expiry-time; `None` for a static meeting.
    pub expiry: Option<u64>,
    pub subject: Option<String>,
    /// `openAuthenticated` or `closedAuthenticated`.
    pub admission: String,
    pub autopromote: u32,
    pub locked: bool,
    /// Invitees with their role (`true` = presenter), in the order given.
    pub users: Vec<(String, bool)>,
    /// MCU types of the conference-view with their entity-settings fragment.
    pub views: Vec<(String, Option<String>)>,
    /// organizer-roaming-data and notification-data as XML fragments.
    pub roaming: Option<String>,
    pub notification: Option<String>,
}

/// Lower-case form of a Conference-Id: the key that makes it unique per organizer.
pub fn conference_key(conference_id: &str) -> String {
    conference_id.to_ascii_lowercase()
}

fn conference_id_ok(id: &str) -> bool {
    (8..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn fragment_ok(x: Option<&String>, max: usize) -> bool {
    x.is_none_or(|x| {
        !x.is_empty()
            && x.len() <= max
            && x.starts_with('<')
            && !x.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
    })
}

/// Checks a meeting before it is stored.
pub fn check_meeting(m: &Meeting) -> Result<(), Error> {
    let times_ok = [Some(m.created), Some(m.updated), m.activated, m.expiry]
        .into_iter()
        .flatten()
        .all(|t| i64::try_from(t).is_ok());
    let ok = sip_ok(&m.organizer)
        && conference_id_ok(&m.conference_id)
        && m.uri_id.len() == 32
        && m.uri_id.bytes().all(|b| b.is_ascii_hexdigit())
        && m.version >= 1
        && times_ok
        && m.is_static == m.expiry.is_none()
        && m.subject.as_ref().is_none_or(|s| {
            !s.is_empty() && s.chars().count() <= MAX_SUBJECT && !s.chars().any(char::is_control)
        })
        && matches!(
            m.admission.as_str(),
            "openAuthenticated" | "closedAuthenticated"
        )
        && m.users.len() <= MAX_MEETING_USERS
        && m.users.iter().all(|(u, _)| sip_ok(u) && *u != m.organizer)
        && m.views.len() <= MAX_VIEWS
        && m.views.iter().all(|(t, s)| {
            !t.is_empty()
                && t.len() <= MAX_MCU
                && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && fragment_ok(s.as_ref(), MAX_SETTINGS)
        })
        && fragment_ok(m.roaming.as_ref(), MAX_DATA)
        && fragment_ok(m.notification.as_ref(), MAX_DATA);
    if !ok {
        return Err(Error::Invalid("meeting"));
    }
    let mut keys: Vec<&str> = m.users.iter().map(|(u, _)| u.as_str()).collect();
    keys.sort_unstable();
    let mut views: Vec<&str> = m.views.iter().map(|(t, _)| t.as_str()).collect();
    views.sort_unstable();
    let twice = |w: &[&str]| matches!(w, [a, b] if a == b);
    if keys.windows(2).any(twice) || views.windows(2).any(twice) {
        return Err(Error::Invalid("meeting"));
    }
    Ok(())
}

const COLUMNS: &str = "organizer, conference_key, conference_id, uri_id, is_static, version, \
     created, updated, activated, expiry, subject, admission, autopromote, locked, roaming, \
     notification";

fn opt_i64(v: Option<u64>) -> Option<i64> {
    v.map(to_i64)
}

fn opt_u64(v: Option<i64>) -> Option<u64> {
    v.map(to_u64)
}

fn version_of(v: i64) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

fn autopromote_of(v: i64) -> u32 {
    u32::try_from(v).unwrap_or(0)
}

/// A meeting row without its children, with its conference key.
type Row = (Meeting, String);
/// A child row: organizer, conference key, value, flag or fragment.
type Child<T> = (String, String, String, T);
/// What `meetings` reads before it attaches the children.
type Loaded = (Vec<Row>, Vec<Child<bool>>, Vec<Child<Option<String>>>);

impl Store {
    /// Stores a new meeting with its invitees and views (one transaction); `false` if the
    /// organizer already has a meeting with this Conference-Id.
    pub async fn insert_meeting(&self, m: &Meeting) -> Result<bool, Error> {
        self.write_meeting(m, None).await
    }

    /// Replaces a meeting with its invitees and views if the stored one has version
    /// `expected` (one transaction); `false` otherwise (changed or deleted meanwhile, e.g. by
    /// the node that owned the organizer before a partition moved).
    pub async fn replace_meeting(&self, m: &Meeting, expected: u32) -> Result<bool, Error> {
        self.write_meeting(m, Some(expected)).await
    }

    async fn write_meeting(&self, m: &Meeting, expected: Option<u32>) -> Result<bool, Error> {
        check_meeting(m)?;
        let key = conference_key(&m.conference_id);
        let version = i64::from(m.version);
        let expected = expected.map(i64::from);
        let autopromote = i64::from(m.autopromote);
        let (created, updated) = (to_i64(m.created), to_i64(m.updated));
        let (activated, expiry) = (opt_i64(m.activated), opt_i64(m.expiry));
        match &self.backend {
            Backend::Sqlite(_) => {
                let mut c = self.sqlite()?;
                let tx = c.transaction()?;
                let stored: Option<i64> = {
                    let mut st = tx.prepare(
                        "SELECT version FROM meetings WHERE organizer = ?1 AND conference_key = ?2",
                    )?;
                    let mut rows = st.query(rusqlite::params![m.organizer, key])?;
                    match rows.next()? {
                        Some(r) => Some(r.get(0)?),
                        None => None,
                    }
                };
                if stored != expected {
                    return Ok(false);
                }
                tx.execute(
                    "DELETE FROM meetings WHERE organizer = ?1 AND conference_key = ?2",
                    rusqlite::params![m.organizer, key],
                )?;
                tx.execute(
                    &format!(
                        "INSERT INTO meetings ({COLUMNS}) VALUES \
                         (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"
                    ),
                    rusqlite::params![
                        m.organizer,
                        key,
                        m.conference_id,
                        m.uri_id,
                        m.is_static,
                        version,
                        created,
                        updated,
                        activated,
                        expiry,
                        m.subject,
                        m.admission,
                        autopromote,
                        m.locked,
                        m.roaming,
                        m.notification
                    ],
                )?;
                {
                    let mut us = tx.prepare(
                        "INSERT INTO meeting_users (organizer, conference_key, position, aor, \
                         presenter) VALUES (?1, ?2, ?3, ?4, ?5)",
                    )?;
                    for (i, (aor, presenter)) in m.users.iter().enumerate() {
                        let pos = i64::try_from(i).unwrap_or(i64::MAX);
                        us.execute(rusqlite::params![m.organizer, key, pos, aor, presenter])?;
                    }
                    let mut vs = tx.prepare(
                        "INSERT INTO meeting_views (organizer, conference_key, position, mcu, \
                         settings) VALUES (?1, ?2, ?3, ?4, ?5)",
                    )?;
                    for (i, (mcu, settings)) in m.views.iter().enumerate() {
                        let pos = i64::try_from(i).unwrap_or(i64::MAX);
                        vs.execute(rusqlite::params![m.organizer, key, pos, mcu, settings])?;
                    }
                }
                tx.commit()?;
                Ok(true)
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    let mut c = self.pg().await?;
                    let tx = c.transaction().await?;
                    let stored: Option<i64> = tx
                        .query_opt(
                            "SELECT version FROM meetings WHERE organizer = $1 \
                             AND conference_key = $2 FOR UPDATE",
                            &[&m.organizer, &key],
                        )
                        .await?
                        .map(|r| r.get(0));
                    if stored != expected {
                        return Ok(false);
                    }
                    tx.execute(
                        "DELETE FROM meetings WHERE organizer = $1 AND conference_key = $2",
                        &[&m.organizer, &key],
                    )
                    .await?;
                    tx.execute(
                        &format!(
                            "INSERT INTO meetings ({COLUMNS}) VALUES \
                             ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)"
                        ),
                        &[
                            &m.organizer,
                            &key,
                            &m.conference_id,
                            &m.uri_id,
                            &m.is_static,
                            &version,
                            &created,
                            &updated,
                            &activated,
                            &expiry,
                            &m.subject,
                            &m.admission,
                            &autopromote,
                            &m.locked,
                            &m.roaming,
                            &m.notification,
                        ],
                    )
                    .await?;
                    let positions: Vec<i64> = (0..m.users.len())
                        .map(|i| i64::try_from(i).unwrap_or(i64::MAX))
                        .collect();
                    let aors: Vec<String> = m.users.iter().map(|(a, _)| a.clone()).collect();
                    let presenters: Vec<bool> = m.users.iter().map(|(_, p)| *p).collect();
                    tx.execute(
                        "INSERT INTO meeting_users (organizer, conference_key, position, aor, \
                         presenter) SELECT $1, $2, * FROM unnest($3::bigint[], $4::text[], \
                         $5::bool[])",
                        &[&m.organizer, &key, &positions, &aors, &presenters],
                    )
                    .await?;
                    let positions: Vec<i64> = (0..m.views.len())
                        .map(|i| i64::try_from(i).unwrap_or(i64::MAX))
                        .collect();
                    let mcus: Vec<String> = m.views.iter().map(|(t, _)| t.clone()).collect();
                    let settings: Vec<Option<String>> =
                        m.views.iter().map(|(_, s)| s.clone()).collect();
                    tx.execute(
                        "INSERT INTO meeting_views (organizer, conference_key, position, mcu, \
                         settings) SELECT $1, $2, * FROM unnest($3::bigint[], $4::text[], \
                         $5::text[])",
                        &[&m.organizer, &key, &positions, &mcus, &settings],
                    )
                    .await?;
                    tx.commit().await?;
                    Ok(true)
                })
                .await
            }
        }
    }

    /// Records when a meeting was last activated, if it still has version `version`.
    pub async fn set_meeting_activated(
        &self,
        organizer: &str,
        conference_id: &str,
        version: u32,
        at: u64,
    ) -> Result<bool, Error> {
        if !sip_ok(organizer) || !conference_id_ok(conference_id) || i64::try_from(at).is_err() {
            return Err(Error::Invalid("meeting"));
        }
        let key = conference_key(conference_id);
        let (version, at) = (i64::from(version), to_i64(at));
        Ok(match &self.backend {
            Backend::Sqlite(_) => {
                self.sqlite()?.execute(
                    "UPDATE meetings SET activated = ?1 WHERE organizer = ?2 \
                     AND conference_key = ?3 AND version = ?4",
                    rusqlite::params![at, organizer, key, version],
                )? > 0
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    Ok(self
                        .pg()
                        .await?
                        .execute(
                            "UPDATE meetings SET activated = $1 WHERE organizer = $2 \
                             AND conference_key = $3 AND version = $4",
                            &[&at, &organizer, &key, &version],
                        )
                        .await?)
                })
                .await?
                    > 0
            }
        })
    }

    /// Removes a meeting with its children; `false` if there was none.
    pub async fn delete_meeting(
        &self,
        organizer: &str,
        conference_id: &str,
    ) -> Result<bool, Error> {
        if !sip_ok(organizer) || !conference_id_ok(conference_id) {
            return Err(Error::Invalid("meeting"));
        }
        let key = conference_key(conference_id);
        let sql_lite = "DELETE FROM meetings WHERE organizer = ?1 AND conference_key = ?2";
        let sql_pg = "DELETE FROM meetings WHERE organizer = $1 AND conference_key = $2";
        Ok(match &self.backend {
            Backend::Sqlite(_) => {
                self.sqlite()?
                    .execute(sql_lite, rusqlite::params![organizer, key])?
                    > 0
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    Ok(self
                        .pg()
                        .await?
                        .execute(sql_pg, &[&organizer, &key])
                        .await?)
                })
                .await?
                    > 0
            }
        })
    }

    /// All stored meetings, ordered by organizer and Conference-Id key.
    pub async fn meetings(&self) -> Result<Vec<Meeting>, Error> {
        let sql = format!("SELECT {COLUMNS} FROM meetings ORDER BY organizer, conference_key");
        let users_sql = "SELECT organizer, conference_key, aor, presenter FROM meeting_users \
                         ORDER BY organizer, conference_key, position";
        let views_sql = "SELECT organizer, conference_key, mcu, settings FROM meeting_views \
                         ORDER BY organizer, conference_key, position";
        let (rows, users, views): Loaded = match &self.backend {
            Backend::Sqlite(_) => {
                let c = self.sqlite()?;
                let mut st = c.prepare(&sql)?;
                let rows = st
                    .query_map([], |r| {
                        Ok((
                            Meeting {
                                organizer: r.get(0)?,
                                conference_id: r.get(2)?,
                                uri_id: r.get(3)?,
                                is_static: r.get(4)?,
                                version: version_of(r.get(5)?),
                                created: to_u64(r.get(6)?),
                                updated: to_u64(r.get(7)?),
                                activated: opt_u64(r.get(8)?),
                                expiry: opt_u64(r.get(9)?),
                                subject: r.get(10)?,
                                admission: r.get(11)?,
                                autopromote: autopromote_of(r.get(12)?),
                                locked: r.get(13)?,
                                roaming: r.get(14)?,
                                notification: r.get(15)?,
                                users: Vec::new(),
                                views: Vec::new(),
                            },
                            r.get(1)?,
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut st = c.prepare(users_sql)?;
                let users = st
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut st = c.prepare(views_sql)?;
                let views = st
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                (rows, users, views)
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    let c = self.pg().await?;
                    let rows = c
                        .query(&sql, &[])
                        .await?
                        .iter()
                        .map(|r| {
                            (
                                Meeting {
                                    organizer: r.get(0),
                                    conference_id: r.get(2),
                                    uri_id: r.get(3),
                                    is_static: r.get(4),
                                    version: version_of(r.get(5)),
                                    created: to_u64(r.get(6)),
                                    updated: to_u64(r.get(7)),
                                    activated: opt_u64(r.get(8)),
                                    expiry: opt_u64(r.get(9)),
                                    subject: r.get(10),
                                    admission: r.get(11),
                                    autopromote: autopromote_of(r.get(12)),
                                    locked: r.get(13),
                                    roaming: r.get(14),
                                    notification: r.get(15),
                                    users: Vec::new(),
                                    views: Vec::new(),
                                },
                                r.get(1),
                            )
                        })
                        .collect();
                    let users = c
                        .query(users_sql, &[])
                        .await?
                        .iter()
                        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
                        .collect();
                    let views = c
                        .query(views_sql, &[])
                        .await?
                        .iter()
                        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
                        .collect();
                    Ok((rows, users, views))
                })
                .await?
            }
        };
        // All three lists are sorted by (organizer, key): attach the children in one pass.
        let mut users = users.into_iter().peekable();
        let mut views = views.into_iter().peekable();
        let mut out = Vec::with_capacity(rows.len());
        for (mut m, key) in rows {
            let here = (m.organizer.clone(), key);
            while let Some((o, k, _, _)) = users.peek() {
                match (o, k).cmp(&(&here.0, &here.1)) {
                    std::cmp::Ordering::Less => {
                        users.next();
                    }
                    std::cmp::Ordering::Equal => {
                        if let Some((_, _, aor, presenter)) = users.next() {
                            m.users.push((aor, presenter));
                        }
                    }
                    std::cmp::Ordering::Greater => break,
                }
            }
            while let Some((o, k, _, _)) = views.peek() {
                match (o, k).cmp(&(&here.0, &here.1)) {
                    std::cmp::Ordering::Less => {
                        views.next();
                    }
                    std::cmp::Ordering::Equal => {
                        if let Some((_, _, mcu, settings)) = views.next() {
                            m.views.push((mcu, settings));
                        }
                    }
                    std::cmp::Ordering::Greater => break,
                }
            }
            out.push(m);
        }
        Ok(out)
    }
}
