//! Scheduled and static meetings between the core and the store (P4; design in
//! `docs/architecture/conferencing.md`): the core keeps the meetings of the organizers at home
//! on this node in memory and reports every change; one writer task applies the changes to the
//! store in their order; a loader hands the stored meetings to the core at start and whenever
//! the partition map changed (another node may have become home of an organizer).
//!
//! The same task writes the persistent chats (sealed by the store, SRV-SR-16), loads the rooms
//! at start and after an administrator changed them, and deletes chats past the retention.

use crate::audit;
use crate::server::ToCore;
use commscraft_core_conf::{Behavior, ChatRecord, MeetingRecord, Persist, RoomRecord};
use commscraft_core_store::{Chat, ChatKey, Meeting, Room, Store};
use commscraft_core_web::admin::Status;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

/// Changes waiting for the store at most; beyond, a change is dropped and counted (the
/// meeting stays correct in memory until the node restarts).
pub const QUEUE: usize = 4096;

pub fn to_store(r: MeetingRecord) -> Meeting {
    Meeting {
        organizer: r.organizer,
        conference_id: r.conference_id,
        uri_id: r.uri_id,
        is_static: r.is_static,
        version: r.version,
        created: r.created,
        updated: r.updated,
        activated: r.activated,
        expiry: r.expiry,
        subject: r.subject,
        admission: r.admission,
        autopromote: r.autopromote,
        locked: r.locked,
        users: r.users,
        views: r.views,
        roaming: r.roaming,
        notification: r.notification,
    }
}

pub fn from_store(m: Meeting) -> MeetingRecord {
    MeetingRecord {
        organizer: m.organizer,
        conference_id: m.conference_id,
        uri_id: m.uri_id,
        is_static: m.is_static,
        version: m.version,
        created: m.created,
        updated: m.updated,
        activated: m.activated,
        expiry: m.expiry,
        subject: m.subject,
        admission: m.admission,
        autopromote: m.autopromote,
        locked: m.locked,
        users: m.users,
        views: m.views,
        roaming: m.roaming,
        notification: m.notification,
    }
}

pub fn room_from_store(r: Room) -> Option<RoomRecord> {
    Some(RoomRecord {
        behavior: Behavior::parse(&r.behavior)?,
        guid: r.guid,
        domain: r.domain,
        name: r.name,
        description: r.description,
        open: r.open,
        disabled: r.disabled,
        created: r.created,
        updated: r.updated,
        members: r.members,
        managers: r.managers,
        presenters: r.presenters,
        last_chat_id: r.last_chat_id,
    })
}

fn room_to_store(r: RoomRecord) -> Room {
    Room {
        behavior: r.behavior.as_str().to_string(),
        guid: r.guid,
        domain: r.domain,
        name: r.name,
        description: r.description,
        open: r.open,
        disabled: r.disabled,
        created: r.created,
        updated: r.updated,
        members: r.members,
        managers: r.managers,
        presenters: r.presenters,
        last_chat_id: r.last_chat_id,
    }
}

fn chat_to_store(c: ChatRecord) -> Chat {
    Chat {
        room: c.room,
        chat_id: c.chat_id,
        author: c.author,
        author_name: c.author_name,
        at: c.at,
        alert: c.alert,
        text: c.text,
    }
}

fn chat_from_store(c: Chat) -> ChatRecord {
    ChatRecord {
        room: c.room,
        chat_id: c.chat_id,
        author: c.author,
        author_name: c.author_name,
        at: c.at,
        alert: c.alert,
        text: c.text,
    }
}

fn chat_failed(status: &Mutex<Status>, n: usize) {
    if let Ok(mut s) = status.lock() {
        s.counters.chat_store_errors = s
            .counters
            .chat_store_errors
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
}

/// Stores a chat sealed; no text, author or name is logged.
async fn store_chat(store: &Store, key: Option<&ChatKey>, c: ChatRecord) -> bool {
    let (room, id) = (c.room.clone(), c.chat_id);
    let Some(key) = key else {
        audit::warn(&format!("chat {room}/{id} not stored: no chat key"));
        return false;
    };
    match store.insert_chat(&chat_to_store(c), key).await {
        Ok(true) => true,
        Ok(false) => {
            audit::warn(&format!("chat {room}/{id} not stored: the ID is taken"));
            false
        }
        Err(e) => {
            audit::warn(&format!("chat {room}/{id} not stored: {e}"));
            false
        }
    }
}

/// Hands the rooms, and on the first load the recent chats, to the core.
async fn load_rooms(
    store: &Store,
    key: &ChatKey,
    core: &mpsc::Sender<ToCore>,
    status: &Mutex<Status>,
    with_chats: bool,
    announce: bool,
) -> Result<(), ()> {
    let rooms = match store.rooms().await {
        Ok(r) => r,
        Err(e) => {
            chat_failed(status, 1);
            audit::warn(&format!("persistent chat: cannot read the rooms: {e}"));
            return Err(());
        }
    };
    let n = rooms.len();
    let records: Vec<RoomRecord> = rooms.into_iter().filter_map(room_from_store).collect();
    if records.len() != n {
        audit::warn("persistent chat: a stored room has an unknown behavior; left out");
    }
    if core.send(ToCore::Rooms(records, announce)).await.is_err() {
        return Err(());
    }
    if with_chats {
        match store
            .recent_chats(
                commscraft_core_conf::Config::default().chat_history_kept,
                key,
            )
            .await
        {
            Ok((chats, bad)) => {
                if bad > 0 {
                    chat_failed(status, bad);
                    audit::warn(&format!(
                        "persistent chat: {bad} stored chat(s) did not open (wrong key or changed rows)"
                    ));
                }
                let k = chats.len();
                let records = chats.into_iter().map(chat_from_store).collect();
                if core.send(ToCore::Chats(records)).await.is_err() {
                    return Err(());
                }
                audit::info(&format!(
                    "persistent chat: {n} room(s) and {k} recent chat(s) handed to the core"
                ));
            }
            Err(e) => {
                chat_failed(status, 1);
                audit::warn(&format!("persistent chat: cannot read the chats: {e}"));
                return Err(());
            }
        }
    } else {
        audit::info(&format!("persistent chat: {n} room(s) handed to the core"));
    }
    Ok(())
}

fn failed(status: &Mutex<Status>) {
    if let Ok(mut s) = status.lock() {
        s.counters.meeting_store_errors = s.counters.meeting_store_errors.saturating_add(1);
    }
}

/// Tells the core the store's outcome of a change with a ticket (SRV-SR-38).
async fn confirm(core: &mpsc::Sender<ToCore>, ticket: Option<u64>, stored: bool) {
    if let Some(t) = ticket {
        let _ = core.send(ToCore::Persisted(t, stored)).await;
    }
}

/// Applies one change; `false` with a log line if the store refused or failed. No subject,
/// invitee or XML content is logged.
pub async fn apply(store: &Store, p: Persist) -> bool {
    let (what, organizer, id, result) = match p {
        Persist::Insert(m) => {
            let (o, i) = (m.organizer.clone(), m.conference_id.clone());
            ("insert", o, i, store.insert_meeting(&to_store(*m)).await)
        }
        Persist::Replace {
            meeting, expected, ..
        } => {
            let (o, i) = (meeting.organizer.clone(), meeting.conference_id.clone());
            let r = store.replace_meeting(&to_store(*meeting), expected).await;
            ("replace", o, i, r)
        }
        Persist::Activated {
            organizer,
            conference_id,
            version,
            at,
        } => {
            let r = store
                .set_meeting_activated(&organizer, &conference_id, version, at)
                .await;
            ("activate", organizer, conference_id, r)
        }
        Persist::Delete {
            organizer,
            conference_id,
            ..
        } => {
            let r = store.delete_meeting(&organizer, &conference_id).await;
            // Already gone is fine (deleted by the node that was home before).
            ("delete", organizer, conference_id, r.map(|_| true))
        }
        // Chats and rooms are written by `run` (they need the key or a load after them).
        Persist::Chat(_) | Persist::Room { .. } => return false,
    };
    match result {
        Ok(true) => true,
        Ok(false) => {
            audit::warn(&format!(
                "meeting {what} for {organizer} ({id}) not stored: changed or taken meanwhile"
            ));
            false
        }
        Err(e) => {
            audit::warn(&format!(
                "meeting {what} for {organizer} ({id}) not stored: {e}"
            ));
            false
        }
    }
}

/// Work for the meetings task, in one queue so that a load reads the store only after every
/// change made before it was written.
pub enum Job {
    /// A change in the order the core made it; with a ticket the outcome goes back to the core
    /// (SRV-SR-38: the answer to the user waits for the commit).
    Change(Persist, Option<u64>),
    /// Hand all stored meetings to the core (partition map epoch).
    Load(u64),
    /// Hand the persistent chat rooms to the core again: an administrator changed them here
    /// (`announce`: tell the other nodes) or on another node, or the partition map moved or a
    /// chat failed (`chats`: the recent chats too, so that a new owner of a room continues its
    /// chat IDs and a node that missed chats has them in the history).
    Rooms { announce: bool, chats: bool },
    /// Delete the chats from before this time (retention).
    Purge(u64),
}

/// The meetings task: changes one after the other, in the order the core made them; loads in
/// between.
pub async fn run(
    store: Store,
    mut rx: mpsc::Receiver<Job>,
    core: mpsc::Sender<ToCore>,
    status: Arc<Mutex<Status>>,
    chat_key: Option<Arc<ChatKey>>,
) {
    let mut chats_loaded = false;
    while let Some(job) = rx.recv().await {
        match job {
            Job::Change(Persist::Chat(c), ticket) => {
                let stored = store_chat(&store, chat_key.as_deref(), *c).await;
                if !stored {
                    chat_failed(&status, 1);
                }
                confirm(&core, ticket, stored).await;
            }
            Job::Change(Persist::Room { room: r, .. }, ticket) => {
                let guid = r.guid.clone();
                let room = room_to_store(*r);
                let stored = match commscraft_core_store::chat::check_room(&room) {
                    Ok(()) => store.put_room(&room).await,
                    Err(e) => Err(e),
                };
                match &stored {
                    Ok(true) => {}
                    Ok(false) => audit::warn(&format!(
                        "room {guid} not stored: the name is taken in the domain"
                    )),
                    Err(e) => audit::warn(&format!("room {guid} not stored: {e}")),
                }
                if !matches!(stored, Ok(true)) {
                    chat_failed(&status, 1);
                }
                // SRV-SR-38: the answer to the manager waits for this (a refusal restores the
                // room there; the load below brings every node to the stored state).
                confirm(&core, ticket, matches!(stored, Ok(true))).await;
                // Stored or not: everybody (this node too) reads the rooms again.
                if let Some(key) = &chat_key {
                    let _ = load_rooms(&store, key, &core, &status, false, true).await;
                }
            }
            Job::Change(p, ticket) => {
                let stored = apply(&store, p).await;
                if !stored {
                    failed(&status);
                }
                confirm(&core, ticket, stored).await;
            }
            Job::Rooms { announce, chats } => {
                if let Some(key) = &chat_key {
                    let with_chats = chats || !chats_loaded;
                    if load_rooms(&store, key, &core, &status, with_chats, announce)
                        .await
                        .is_ok()
                        && with_chats
                    {
                        chats_loaded = true;
                    }
                }
            }
            Job::Purge(before) => match store.purge_chats(before).await {
                Ok(0) => {}
                Ok(n) => audit::info(&format!(
                    "persistent chat: {n} chat(s) past the retention deleted"
                )),
                Err(e) => {
                    chat_failed(&status, 1);
                    audit::warn(&format!("persistent chat: retention delete failed: {e}"));
                }
            },
            Job::Load(epoch) => match store.meetings().await {
                Ok(list) => {
                    let n = list.len();
                    let records = list.into_iter().map(from_store).collect();
                    if core.send(ToCore::Meetings(records)).await.is_err() {
                        return;
                    }
                    audit::info(&format!(
                        "meetings: {n} stored meeting(s) handed to the core (partition map {epoch})"
                    ));
                }
                Err(e) => {
                    failed(&status);
                    audit::warn(&format!("meetings: cannot read the store: {e}"));
                }
            },
        }
    }
}

/// Seconds between two retention runs.
const PURGE_EVERY: u64 = 3600;

/// Asks for a load at start and whenever the partition map changed; a failed load is asked
/// for again after a while. Rooms likewise at start, after every change by an administrator
/// (here or on another node) and after the partition map moved; chats past `retention`
/// (seconds) are deleted once an hour.
pub async fn watch(jobs: mpsc::Sender<Job>, status: Arc<Mutex<Status>>, retention: Option<u64>) {
    let mut asked: Option<(u64, u64)> = None;
    let mut rooms_asked: Option<(u64, u64, u64, u64)> = None;
    let mut next_purge = 0u64;
    let mut t = tokio::time::interval(Duration::from_secs(2));
    loop {
        t.tick().await;
        let (epoch, errors, changes, chat_errors, elsewhere) = status
            .lock()
            .map(|s| {
                (
                    s.cluster_epoch,
                    s.counters.meeting_store_errors,
                    s.counters.room_changes,
                    s.counters.chat_store_errors,
                    s.rooms_changed_elsewhere,
                )
            })
            .unwrap_or((0, 0, 0, 0, 0));
        // Again after a store error: the load may have been the one that failed.
        if asked != Some((epoch, errors)) {
            if jobs.send(Job::Load(epoch)).await.is_err() {
                return;
            }
            asked = Some((epoch, errors));
        }
        let now_rooms = (changes, chat_errors, elsewhere, epoch);
        if rooms_asked != Some(now_rooms) {
            let job = match rooms_asked {
                None => Job::Rooms {
                    announce: false,
                    chats: true,
                },
                Some((c, ce, _, e)) => Job::Rooms {
                    announce: c != changes,
                    chats: ce != chat_errors || e != epoch,
                },
            };
            if jobs.send(job).await.is_err() {
                return;
            }
            rooms_asked = Some(now_rooms);
        }
        let now = crate::server::now();
        if let Some(r) = retention {
            if now >= next_purge {
                if jobs.send(Job::Purge(now.saturating_sub(r))).await.is_err() {
                    return;
                }
                next_purge = now.saturating_add(PURGE_EVERY);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::path::Path;

    fn meeting(version: u32) -> MeetingRecord {
        MeetingRecord {
            organizer: "sip:alice@example.test".into(),
            conference_id: "MEETING1".into(),
            uri_id: "00112233445566778899AABBCCDDEEFF".into(),
            is_static: false,
            version,
            created: 1,
            updated: 1,
            activated: None,
            expiry: Some(10_000),
            subject: Some("Plan".into()),
            admission: "openAuthenticated".into(),
            autopromote: 0,
            locked: false,
            users: Vec::new(),
            views: Vec::new(),
            roaming: None,
            notification: None,
        }
    }

    /// SRV-SR-38: the store task answers every change with a ticket – committed or not – in
    /// order, and what it confirmed is in the store (it survives a restart: it is committed).
    #[tokio::test]
    async fn the_store_task_confirms_each_change_with_its_outcome() {
        let store = Store::open_sqlite(Path::new(":memory:")).unwrap();
        let (jobs, rx) = mpsc::channel(8);
        let (core, mut from) = mpsc::channel(8);
        let status = Arc::new(Mutex::new(Status::default()));
        tokio::spawn(run(store.clone(), rx, core, status, None));
        let first = Persist::Insert(Box::new(meeting(1)));
        // The same Conference-Id again: the store refuses it.
        let again = Persist::Insert(Box::new(meeting(1)));
        let change = Persist::Replace {
            meeting: Box::new(meeting(2)),
            expected: 1,
            previous: Box::new(meeting(1)),
        };
        // Over a version the store does not have: refused.
        let stale = Persist::Replace {
            meeting: Box::new(meeting(9)),
            expected: 7,
            previous: Box::new(meeting(2)),
        };
        for (i, p) in [first, again, change, stale].into_iter().enumerate() {
            jobs.send(Job::Change(p, Some(i as u64 + 1))).await.unwrap();
        }
        let mut got = Vec::new();
        for _ in 0..4 {
            match from.recv().await.unwrap() {
                ToCore::Persisted(t, ok) => got.push((t, ok)),
                _ => panic!("unexpected"),
            }
        }
        assert_eq!(got, [(1, true), (2, false), (3, true), (4, false)]);
        let stored = store.meetings().await.unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].version, 2);
    }
}
