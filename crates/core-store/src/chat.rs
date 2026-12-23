//! Persistent chat rooms and their chats (schema 4; `docs/architecture/persistent-chat.md`).
//!
//! Rooms are provisioned by the administrator. A chat is stored sealed with AES-256-GCM
//! (SRV-SR-16, BSI TR-02102-1): a random 96-bit nonce per chat, the room, chat ID and time as
//! associated data, so that a sealed chat moved to another row does not open. The key comes
//! from outside the database (`ChatKey::from_bytes`, a file the program reads); only room,
//! chat ID and time stay readable, for the order of the history and for the retention.

use super::*;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};

/// Longest room name and description (design).
pub const MAX_ROOM_NAME: usize = 256;
pub const MAX_ROOM_DESCRIPTION: usize = 1024;
/// Most users in one role list of a room (design).
pub const MAX_ROOM_USERS: usize = 1000;
/// Longest chat text (the server's messageSizeLimit, [MS-XCCOSIP] §4.1, p. 73).
pub const MAX_CHAT: usize = 8000;
/// Associated data prefix: binds a sealed chat to this use and version.
const AAD_PREFIX: &str = "commscraft-chat-v1";

/// A room as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Room {
    /// Lower-case GUID, 8-4-4-4-12.
    pub guid: String,
    pub domain: String,
    pub name: String,
    pub description: String,
    /// `NORMAL` or `AUDITORIUM` ([MS-XCCOSIP] §2.2.2.1.7.1, p. 18).
    pub behavior: String,
    pub open: bool,
    pub disabled: bool,
    pub created: u64,
    pub updated: u64,
    pub members: Vec<String>,
    pub managers: Vec<String>,
    pub presenters: Vec<String>,
    /// The largest chat ID stored (read only).
    pub last_chat_id: u64,
}

/// A chat as stored (opened).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chat {
    pub room: String,
    pub chat_id: u64,
    pub author: String,
    pub author_name: String,
    pub at: u64,
    pub alert: bool,
    pub text: String,
}

/// The key that seals the chats. Never logged, never stored in the database.
pub struct ChatKey {
    key: LessSafeKey,
    rng: SystemRandom,
}

impl std::fmt::Debug for ChatKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChatKey(..)")
    }
}

impl ChatKey {
    /// A 256-bit key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let unbound =
            UnboundKey::new(&AES_256_GCM, bytes).map_err(|_| Error::Invalid("chat key"))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            rng: SystemRandom::new(),
        })
    }

    fn aad(room: &str, chat_id: u64, at: u64) -> String {
        format!("{AAD_PREFIX}|{room}|{chat_id}|{at}")
    }

    /// The sealed form of a chat: nonce and ciphertext with tag.
    fn seal(&self, c: &Chat) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let mut nonce = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce)
            .map_err(|_| Error::Invalid("random source"))?;
        let mut data = encode(c);
        let aad = Self::aad(&c.room, c.chat_id, c.at);
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.as_bytes()),
                &mut data,
            )
            .map_err(|_| Error::Invalid("seal"))?;
        Ok((nonce.to_vec(), data))
    }

    /// Opens a sealed chat; `None` if it does not open (wrong key, changed or moved row).
    fn open(&self, room: &str, chat_id: u64, at: u64, nonce: &[u8], sealed: &[u8]) -> Option<Chat> {
        let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
        let mut data = sealed.to_vec();
        let aad = Self::aad(room, chat_id, at);
        let plain = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.as_bytes()),
                &mut data,
            )
            .ok()?;
        decode(plain, room, chat_id, at)
    }
}

fn put(out: &mut Vec<u8>, s: &str) {
    let n = u32::try_from(s.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn take<'a>(input: &mut &'a [u8]) -> Option<&'a str> {
    let (len, rest) = input.split_first_chunk::<4>()?;
    let n = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    if n > MAX_CHAT.saturating_mul(4) {
        return None;
    }
    let (s, rest) = rest.split_at_checked(n)?;
    *input = rest;
    std::str::from_utf8(s).ok()
}

/// author, author name, text (each length-prefixed), alert.
fn encode(c: &Chat) -> Vec<u8> {
    let mut out = Vec::with_capacity(c.text.len().saturating_add(64));
    put(&mut out, &c.author);
    put(&mut out, &c.author_name);
    put(&mut out, &c.text);
    out.push(u8::from(c.alert));
    out
}

fn decode(mut input: &[u8], room: &str, chat_id: u64, at: u64) -> Option<Chat> {
    let author = take(&mut input)?.to_string();
    let author_name = take(&mut input)?.to_string();
    let text = take(&mut input)?.to_string();
    let alert = match input {
        [0] => false,
        [1] => true,
        _ => return None,
    };
    Some(Chat {
        room: room.to_string(),
        chat_id,
        author,
        author_name,
        at,
        alert,
        text,
    })
}

/// A room GUID as stored: lower case, 8-4-4-4-12 hexadecimal digits.
pub fn guid_ok(g: &str) -> bool {
    let groups: Vec<&str> = g.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8usize, 4, 4, 4, 12]).all(|(p, n)| {
            p.len() == n
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

fn text_ok(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(char::is_control)
}

fn domain_ok(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d == d.to_ascii_lowercase()
        && d.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Checks a room before it is stored.
pub fn check_room(r: &Room) -> Result<(), Error> {
    let lists_ok = [&r.members, &r.managers, &r.presenters].iter().all(|l| {
        let mut sorted: Vec<&String> = l.iter().collect();
        sorted.sort();
        sorted.dedup();
        l.len() <= MAX_ROOM_USERS && sorted.len() == l.len() && l.iter().all(|u| sip_ok(u))
    });
    let ok = guid_ok(&r.guid)
        && domain_ok(&r.domain)
        && !r.name.trim().is_empty()
        && text_ok(&r.name, MAX_ROOM_NAME)
        && text_ok(&r.description, MAX_ROOM_DESCRIPTION)
        && matches!(r.behavior.as_str(), "NORMAL" | "AUDITORIUM")
        && i64::try_from(r.created).is_ok()
        && i64::try_from(r.updated).is_ok()
        && lists_ok;
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid("room"))
    }
}

fn check_chat(c: &Chat) -> Result<(), Error> {
    let ok = guid_ok(&c.room)
        && c.chat_id >= 1
        && i64::try_from(c.chat_id).is_ok()
        && i64::try_from(c.at).is_ok()
        && sip_ok(&c.author)
        && text_ok(&c.author_name, MAX_ROOM_NAME)
        && !c.text.is_empty()
        && c.text.len() <= MAX_CHAT;
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid("chat"))
    }
}

const ROLES: [&str; 3] = ["member", "manager", "presenter"];

fn name_key(name: &str) -> String {
    name.trim().to_lowercase()
}

/// Child rows of the room listing: guid, role, aor.
type RoomUser = (String, String, String);

impl Store {
    /// Creates or changes a room (its users replaced). `false`: the name is taken in the
    /// domain by another room.
    pub async fn put_room(&self, r: &Room) -> Result<bool, Error> {
        check_room(r)?;
        let key = name_key(&r.name);
        let (created, updated) = (to_i64(r.created), to_i64(r.updated));
        let users: Vec<(&str, &String)> = ROLES
            .iter()
            .zip([&r.members, &r.managers, &r.presenters])
            .flat_map(|(role, l)| l.iter().map(move |u| (*role, u)))
            .collect();
        match &self.backend {
            Backend::Sqlite(_) => {
                let mut c = self.sqlite()?;
                let tx = c.transaction()?;
                let taken: i64 = tx.query_row(
                    "SELECT count(*) FROM chat_rooms WHERE domain = ?1 AND name_key = ?2 \
                     AND guid <> ?3",
                    rusqlite::params![r.domain, key, r.guid],
                    |row| row.get(0),
                )?;
                if taken > 0 {
                    return Ok(false);
                }
                tx.execute(
                    "INSERT INTO chat_rooms (guid, domain, name, name_key, description, behavior, \
                     is_open, disabled, created, updated) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, \
                     ?9, ?10) ON CONFLICT (guid) DO UPDATE SET domain = excluded.domain, \
                     name = excluded.name, name_key = excluded.name_key, \
                     description = excluded.description, behavior = excluded.behavior, \
                     is_open = excluded.is_open, disabled = excluded.disabled, \
                     updated = excluded.updated",
                    rusqlite::params![
                        r.guid,
                        r.domain,
                        r.name,
                        key,
                        r.description,
                        r.behavior,
                        r.open,
                        r.disabled,
                        created,
                        updated
                    ],
                )?;
                tx.execute(
                    "DELETE FROM chat_room_users WHERE guid = ?1",
                    rusqlite::params![r.guid],
                )?;
                {
                    let mut st = tx.prepare(
                        "INSERT INTO chat_room_users (guid, role, aor) VALUES (?1, ?2, ?3)",
                    )?;
                    for (role, aor) in &users {
                        st.execute(rusqlite::params![r.guid, role, aor])?;
                    }
                }
                tx.commit()?;
                Ok(true)
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    let mut c = self.pg().await?;
                    let tx = c.transaction().await?;
                    let taken: i64 = tx
                        .query_one(
                            "SELECT count(*) FROM chat_rooms WHERE domain = $1 AND name_key = $2 \
                             AND guid <> $3",
                            &[&r.domain, &key, &r.guid],
                        )
                        .await?
                        .get(0);
                    if taken > 0 {
                        return Ok(false);
                    }
                    tx.execute(
                        "INSERT INTO chat_rooms (guid, domain, name, name_key, description, \
                         behavior, is_open, disabled, created, updated) VALUES ($1, $2, $3, $4, \
                         $5, $6, $7, $8, $9, $10) ON CONFLICT (guid) DO UPDATE SET \
                         domain = excluded.domain, name = excluded.name, \
                         name_key = excluded.name_key, description = excluded.description, \
                         behavior = excluded.behavior, is_open = excluded.is_open, \
                         disabled = excluded.disabled, updated = excluded.updated",
                        &[
                            &r.guid,
                            &r.domain,
                            &r.name,
                            &key,
                            &r.description,
                            &r.behavior,
                            &r.open,
                            &r.disabled,
                            &created,
                            &updated,
                        ],
                    )
                    .await?;
                    tx.execute("DELETE FROM chat_room_users WHERE guid = $1", &[&r.guid])
                        .await?;
                    let roles: Vec<&str> = users.iter().map(|(role, _)| *role).collect();
                    let aors: Vec<&str> = users.iter().map(|(_, a)| a.as_str()).collect();
                    tx.execute(
                        "INSERT INTO chat_room_users (guid, role, aor) \
                         SELECT $1::text, r, a FROM unnest($2::text[], $3::text[]) AS u (r, a)",
                        &[&r.guid, &roles, &aors],
                    )
                    .await?;
                    tx.commit().await?;
                    Ok(true)
                })
                .await
            }
        }
    }

    /// Deletes a room with its chats. `false`: no such room.
    pub async fn delete_room(&self, guid: &str) -> Result<bool, Error> {
        if !guid_ok(guid) {
            return Err(Error::Invalid("room"));
        }
        Ok(match &self.backend {
            Backend::Sqlite(_) => {
                self.sqlite()?
                    .execute("DELETE FROM chat_rooms WHERE guid = ?1", [guid])?
                    > 0
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    Ok(self
                        .pg()
                        .await?
                        .execute("DELETE FROM chat_rooms WHERE guid = $1", &[&guid])
                        .await?)
                })
                .await?
                    > 0
            }
        })
    }

    /// All rooms with their users and last chat ID, by domain and name.
    pub async fn rooms(&self) -> Result<Vec<Room>, Error> {
        let sql = "SELECT r.guid, r.domain, r.name, r.description, r.behavior, r.is_open, \
                   r.disabled, r.created, r.updated, \
                   (SELECT coalesce(max(m.chat_id), 0) FROM chat_messages m WHERE m.guid = r.guid) \
                   FROM chat_rooms r ORDER BY r.domain, r.name_key";
        let users_sql = "SELECT guid, role, aor FROM chat_room_users ORDER BY guid, role, aor";
        let row = |guid: String,
                   domain: String,
                   name: String,
                   description: String,
                   behavior: String,
                   open: bool,
                   disabled: bool,
                   times: (i64, i64),
                   last: i64| Room {
            guid,
            domain,
            name,
            description,
            behavior,
            open,
            disabled,
            created: to_u64(times.0),
            updated: to_u64(times.1),
            members: Vec::new(),
            managers: Vec::new(),
            presenters: Vec::new(),
            last_chat_id: to_u64(last),
        };
        let (mut rooms, users): (Vec<Room>, Vec<RoomUser>) = match &self.backend {
            Backend::Sqlite(_) => {
                let c = self.sqlite()?;
                let mut st = c.prepare(sql)?;
                let rooms = st
                    .query_map([], |r| {
                        Ok(row(
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            (r.get(7)?, r.get(8)?),
                            r.get(9)?,
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut st = c.prepare(users_sql)?;
                let users = st
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                (rooms, users)
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    let c = self.pg().await?;
                    let rooms = c
                        .query(sql, &[])
                        .await?
                        .iter()
                        .map(|r| {
                            row(
                                r.get(0),
                                r.get(1),
                                r.get(2),
                                r.get(3),
                                r.get(4),
                                r.get(5),
                                r.get(6),
                                (r.get(7), r.get(8)),
                                r.get(9),
                            )
                        })
                        .collect();
                    let users = c
                        .query(users_sql, &[])
                        .await?
                        .iter()
                        .map(|r| (r.get(0), r.get(1), r.get(2)))
                        .collect();
                    Ok((rooms, users))
                })
                .await?
            }
        };
        for (guid, role, aor) in users {
            if let Some(r) = rooms.iter_mut().find(|r| r.guid == guid) {
                match role.as_str() {
                    "member" => r.members.push(aor),
                    "manager" => r.managers.push(aor),
                    "presenter" => r.presenters.push(aor),
                    _ => {}
                }
            }
        }
        Ok(rooms)
    }

    /// Stores a chat sealed with `key`. `false`: a chat with this ID is already stored.
    pub async fn insert_chat(&self, c: &Chat, key: &ChatKey) -> Result<bool, Error> {
        check_chat(c)?;
        let (id, at) = (to_i64(c.chat_id), to_i64(c.at));
        Ok(match &self.backend {
            Backend::Sqlite(_) => {
                let (nonce, sealed) = key.seal(c)?;
                self.sqlite()?.execute(
                    "INSERT INTO chat_messages (guid, chat_id, at, nonce, sealed) \
                     VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
                    rusqlite::params![c.room, id, at, nonce, sealed],
                )? > 0
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    let (nonce, sealed) = key.seal(c)?;
                    Ok(self
                        .pg()
                        .await?
                        .execute(
                            "INSERT INTO chat_messages (guid, chat_id, at, nonce, sealed) \
                             VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
                            &[&c.room, &id, &at, &nonce, &sealed],
                        )
                        .await?)
                })
                .await?
                    > 0
            }
        })
    }

    /// The last `per_room` chats of every room, opened with `key`, and how many did not
    /// open (a wrong key or a changed row; the caller reports it).
    pub async fn recent_chats(
        &self,
        per_room: usize,
        key: &ChatKey,
    ) -> Result<(Vec<Chat>, usize), Error> {
        let n = i64::try_from(per_room).unwrap_or(i64::MAX);
        let sql_lite = "SELECT guid, chat_id, at, nonce, sealed FROM (SELECT guid, chat_id, at, \
                        nonce, sealed, row_number() OVER (PARTITION BY guid ORDER BY chat_id DESC) \
                        AS n FROM chat_messages) WHERE n <= ?1 ORDER BY guid, chat_id";
        let sql_pg = "SELECT guid, chat_id, at, nonce, sealed FROM (SELECT guid, chat_id, at, \
                      nonce, sealed, row_number() OVER (PARTITION BY guid ORDER BY chat_id DESC) \
                      AS n FROM chat_messages) AS t WHERE n <= $1 ORDER BY guid, chat_id";
        type Sealed = (String, i64, i64, Vec<u8>, Vec<u8>);
        let rows: Vec<Sealed> = match &self.backend {
            Backend::Sqlite(_) => {
                let c = self.sqlite()?;
                let mut st = c.prepare(sql_lite)?;
                let rows = st
                    .query_map([n], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    Ok(self
                        .pg()
                        .await?
                        .query(sql_pg, &[&n])
                        .await?
                        .iter()
                        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
                        .collect())
                })
                .await?
            }
        };
        let mut failed = 0usize;
        let mut chats = Vec::with_capacity(rows.len());
        for (room, id, at, nonce, sealed) in rows {
            match key.open(&room, to_u64(id), to_u64(at), &nonce, &sealed) {
                Some(c) => chats.push(c),
                None => failed = failed.saturating_add(1),
            }
        }
        Ok((chats, failed))
    }

    /// Deletes the chats from before `before` (retention); how many.
    pub async fn purge_chats(&self, before: u64) -> Result<u64, Error> {
        let before = to_i64(before);
        let n = match &self.backend {
            Backend::Sqlite(_) => self
                .sqlite()?
                .execute("DELETE FROM chat_messages WHERE at < ?1", [before])
                .map(|n| u64::try_from(n).unwrap_or(u64::MAX))?,
            Backend::Postgres(_) => {
                self.retry(|| async {
                    Ok(self
                        .pg()
                        .await?
                        .execute("DELETE FROM chat_messages WHERE at < $1", &[&before])
                        .await?)
                })
                .await?
            }
        };
        Ok(n)
    }
}
