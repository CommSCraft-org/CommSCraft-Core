//! The node-to-node protocol (our own, plan §5). It runs only inside mutual TLS with the cluster
//! CA (adapter, SRV-SR-21). Frames: `u32` length (big endian, at most [`MAX_FRAME`]), then a
//! one-byte type and the fields. Strings are `u16` length + UTF-8. Everything is bounded; any
//! error closes the connection (fail closed).
//!
//! Versions: each side sends [`Msg::Hello`] with the range it speaks; the connection uses the
//! highest common version ([`negotiate`]). New message types come with a new version, so nodes
//! of version n and n+1 can run side by side during a rolling update: a sender never sends a
//! frame above the negotiated version ([`frame_version`]), a receiver closes the link on one
//! ([`version_of`]).
//!
//! Version 2 adds the persistent chat rooms across nodes ([`Msg::ChatPost`], [`Msg::Chat`],
//! [`Msg::RoomsChanged`]); version 3 their participants ([`Msg::RoomUsers`]); version 4 the
//! directory's changes ([`Msg::UsersChanged`], SRV-SR-34; a node of version 3 learns them by
//! polling the store, within the same deadline).

/// Protocol versions this build speaks.
pub const VERSION_MIN: u16 = 1;
pub const VERSION_MAX: u16 = 4;

/// Largest frame payload.
pub const MAX_FRAME: usize = 1024 * 1024;
/// Largest string field.
const MAX_STRING: usize = 4096;
/// Bytes buffered at most (one frame plus its length).
const MAX_BUFFER: usize = MAX_FRAME + 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    /// First message on a connection, both directions.
    Hello { node: String, min: u16, max: u16 },
    /// Liveness and state; `seq` counts up per connection.
    Heartbeat {
        seq: u64,
        draining: bool,
        /// Endpoints connected to the sender (for load reports).
        endpoints: u32,
    },
    /// The sender closes the connection on purpose (shutdown).
    Bye,
    /// One SIP message proxied between the nodes (a request for a user at home on the
    /// receiver, or a response to one), as on the wire; at most [`MAX_SIP`] bytes.
    Sip(Vec<u8>),
    /// Presence across nodes: the sender has watchers of `0`, a user at home on the receiver.
    Watch(String),
    /// … no longer.
    Unwatch(String),
    /// A watcher on the sender adds itself to the subscriber list of a user at home on the
    /// receiver.
    AddSubscriber {
        publisher: String,
        subscriber: String,
    },
    /// The presence data of a user at home on the sender, for the receiver's watchers.
    State(PresenceState),
    /// (v2) A chat of a user at home on the sender for a room owned by the receiver; the owner
    /// gives it its chat ID and time (`chat_id` and `at` are 0).
    ChatPost(RoomChat),
    /// (v2) A chat the sender, the room's owner, accepted: for the history and the endpoints
    /// joined on the receiver.
    Chat(RoomChat),
    /// (v2) An administrator changed the rooms: read them from the store again.
    RoomsChanged,
    /// (v3) The users joined to a room on the sender, all of them (none: nobody any more).
    RoomUsers { room: String, users: Vec<String> },
    /// (v4) An administrator changed the users: the store's directory is at `revision` now;
    /// the receiver loads it (if it has not yet) and revokes what it no longer allows.
    UsersChanged { revision: u64 },
}

/// Users of a [`Msg::RoomUsers`], at most.
const MAX_ROOM_USERS: u32 = 10_000;

/// A chat in a persistent chat room on the link. The text may hold any characters (it is
/// never logged).
#[derive(Clone, PartialEq, Eq)]
pub struct RoomChat {
    /// The room's GUID.
    pub room: String,
    pub chat_id: u64,
    pub author: String,
    pub author_name: String,
    pub at: u64,
    pub alert: bool,
    pub text: String,
    /// envid and seqid of the author's grpchat ([MS-XCCOSIP] 20240820 §3.2.6.5 step 6,
    /// pp. 69–70).
    pub origin: (u64, u64),
}

impl std::fmt::Debug for RoomChat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Message content stays out of logs and panics (SRV-SR-16).
        f.debug_struct("RoomChat")
            .field("room", &self.room)
            .field("chat_id", &self.chat_id)
            .field("author", &self.author)
            .field("at", &self.at)
            .field("text", &format_args!("<{} bytes>", self.text.len()))
            .finish_non_exhaustive()
    }
}

/// Largest chat text on the link (the core enforces the smaller protocol limit).
const MAX_CHAT_TEXT: usize = 64 * 1024;

/// Containers and instances of one user (core-presence `Snapshot` on the wire).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PresenceState {
    pub aor: String,
    /// Container id → members (type, value).
    pub containers: Vec<(u32, Vec<(String, String)>)>,
    /// (container, category, instance, publish time, data).
    pub instances: Vec<(u32, String, u32, u64, String)>,
}

/// Bounds of a [`PresenceState`] (the frame bounds the bytes as well).
const MAX_CONTAINERS: u32 = 256;
const MAX_MEMBERS: u32 = 10_000;
const MAX_INSTANCES: u32 = 10_000;

/// Largest SIP message in a [`Msg::Sip`] frame (larger ones are not sent).
pub const MAX_SIP: usize = MAX_FRAME - 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    Truncated,
    UnknownType(u8),
    BadString,
    TrailingBytes,
    Poisoned,
}

const T_HELLO: u8 = 1;
const T_HEARTBEAT: u8 = 2;
const T_BYE: u8 = 3;
const T_SIP: u8 = 4;
const T_WATCH: u8 = 5;
const T_UNWATCH: u8 = 6;
const T_ADD_SUBSCRIBER: u8 = 7;
const T_STATE: u8 = 8;
const T_CHAT_POST: u8 = 9;
const T_CHAT: u8 = 10;
const T_ROOMS_CHANGED: u8 = 11;
const T_ROOM_USERS: u8 = 12;
const T_USERS_CHANGED: u8 = 13;

/// The protocol version that brought `msg`.
pub fn version_of(msg: &Msg) -> u16 {
    match msg {
        Msg::ChatPost(_) | Msg::Chat(_) | Msg::RoomsChanged => 2,
        Msg::RoomUsers { .. } => 3,
        Msg::UsersChanged { .. } => 4,
        _ => 1,
    }
}

/// The protocol version that brought the frame `frame` (length prefix included, as
/// [`encode`] makes it); unknown types count as the newest.
pub fn frame_version(frame: &[u8]) -> u16 {
    match frame.get(4) {
        Some(&t) if t <= T_STATE => 1,
        Some(&t) if t <= T_ROOMS_CHANGED => 2,
        Some(&T_ROOM_USERS) => 3,
        Some(&T_USERS_CHANGED) => 4,
        _ => u16::MAX,
    }
}

fn put_chat(out: &mut Vec<u8>, c: &RoomChat) {
    put_str(out, &c.room);
    out.extend_from_slice(&c.chat_id.to_be_bytes());
    put_str(out, &c.author);
    put_str(out, &c.author_name);
    out.extend_from_slice(&c.at.to_be_bytes());
    out.push(u8::from(c.alert));
    let text = c.text.get(..MAX_CHAT_TEXT).unwrap_or(&c.text);
    put_text(out, text);
    out.extend_from_slice(&c.origin.0.to_be_bytes());
    out.extend_from_slice(&c.origin.1.to_be_bytes());
}

/// Text that may hold any characters (presence data is XML): `u32` length + UTF-8.
fn put_text(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&u32::try_from(s.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn put_count(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    // Longer strings are cut at a character boundary; senders never send them (node ids).
    let mut end = s.len().min(MAX_STRING);
    while !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let bytes = s.as_bytes().get(..end).unwrap_or_default();
    out.extend_from_slice(&u16::try_from(bytes.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The frame for `msg`, length prefix included.
pub fn encode(msg: &Msg) -> Vec<u8> {
    let mut p = Vec::new();
    match msg {
        Msg::Hello { node, min, max } => {
            p.push(T_HELLO);
            put_str(&mut p, node);
            p.extend_from_slice(&min.to_be_bytes());
            p.extend_from_slice(&max.to_be_bytes());
        }
        Msg::Heartbeat {
            seq,
            draining,
            endpoints,
        } => {
            p.push(T_HEARTBEAT);
            p.extend_from_slice(&seq.to_be_bytes());
            p.push(u8::from(*draining));
            p.extend_from_slice(&endpoints.to_be_bytes());
        }
        Msg::Bye => p.push(T_BYE),
        Msg::Sip(m) => {
            p.push(T_SIP);
            let m = m.get(..MAX_SIP).unwrap_or(m);
            p.extend_from_slice(&u32::try_from(m.len()).unwrap_or(0).to_be_bytes());
            p.extend_from_slice(m);
        }
        Msg::Watch(a) => {
            p.push(T_WATCH);
            put_str(&mut p, a);
        }
        Msg::Unwatch(a) => {
            p.push(T_UNWATCH);
            put_str(&mut p, a);
        }
        Msg::AddSubscriber {
            publisher,
            subscriber,
        } => {
            p.push(T_ADD_SUBSCRIBER);
            put_str(&mut p, publisher);
            put_str(&mut p, subscriber);
        }
        Msg::State(st) => {
            p.push(T_STATE);
            put_str(&mut p, &st.aor);
            put_count(&mut p, st.containers.len());
            for (id, members) in &st.containers {
                p.extend_from_slice(&id.to_be_bytes());
                put_count(&mut p, members.len());
                for (k, v) in members {
                    put_str(&mut p, k);
                    put_str(&mut p, v);
                }
            }
            put_count(&mut p, st.instances.len());
            for (c, cat, i, t, data) in &st.instances {
                p.extend_from_slice(&c.to_be_bytes());
                put_str(&mut p, cat);
                p.extend_from_slice(&i.to_be_bytes());
                p.extend_from_slice(&t.to_be_bytes());
                put_text(&mut p, data);
            }
        }
        Msg::ChatPost(c) => {
            p.push(T_CHAT_POST);
            put_chat(&mut p, c);
        }
        Msg::Chat(c) => {
            p.push(T_CHAT);
            put_chat(&mut p, c);
        }
        Msg::RoomsChanged => p.push(T_ROOMS_CHANGED),
        Msg::UsersChanged { revision } => {
            p.push(T_USERS_CHANGED);
            p.extend_from_slice(&revision.to_be_bytes());
        }
        Msg::RoomUsers { room, users } => {
            p.push(T_ROOM_USERS);
            put_str(&mut p, room);
            let n = users.len().min(MAX_ROOM_USERS as usize);
            put_count(&mut p, n);
            for u in users.iter().take(n) {
                put_str(&mut p, u);
            }
        }
    }
    let mut out = Vec::with_capacity(p.len().saturating_add(4));
    out.extend_from_slice(&u32::try_from(p.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(&p);
    out
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        let (a, b) = self.0.split_at_checked(n).ok_or(Error::Truncated)?;
        self.0 = b;
        Ok(a)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(u8::from_be_bytes(self.arr()?))
    }
    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.arr()?))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.arr()?))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.arr()?))
    }
    fn bool(&mut self) -> Result<bool, Error> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::BadString),
        }
    }
    fn string(&mut self) -> Result<String, Error> {
        let n = usize::from(self.u16()?);
        if n > MAX_STRING {
            return Err(Error::BadString);
        }
        let b = self.take(n)?;
        let s = std::str::from_utf8(b).map_err(|_| Error::BadString)?;
        if s.chars().any(char::is_control) {
            return Err(Error::BadString);
        }
        Ok(s.to_string())
    }
    fn text(&mut self) -> Result<String, Error> {
        let n = usize::try_from(self.u32()?).map_err(|_| Error::TooLarge)?;
        if n > MAX_FRAME {
            return Err(Error::TooLarge);
        }
        let b = self.take(n)?;
        std::str::from_utf8(b)
            .map(str::to_string)
            .map_err(|_| Error::BadString)
    }
    fn count(&mut self, max: u32) -> Result<usize, Error> {
        let n = self.u32()?;
        if n > max {
            return Err(Error::TooLarge);
        }
        usize::try_from(n).map_err(|_| Error::TooLarge)
    }
}

fn state(r: &mut Reader<'_>) -> Result<PresenceState, Error> {
    let aor = r.string()?;
    let n = r.count(MAX_CONTAINERS)?;
    let mut containers = Vec::new();
    let mut members_total = 0usize;
    for _ in 0..n {
        let id = r.u32()?;
        let m = r.count(MAX_MEMBERS)?;
        members_total = members_total.saturating_add(m);
        if members_total > MAX_MEMBERS as usize {
            return Err(Error::TooLarge);
        }
        let mut members = Vec::new();
        for _ in 0..m {
            members.push((r.string()?, r.string()?));
        }
        containers.push((id, members));
    }
    let n = r.count(MAX_INSTANCES)?;
    let mut instances = Vec::new();
    for _ in 0..n {
        instances.push((r.u32()?, r.string()?, r.u32()?, r.u64()?, r.text()?));
    }
    Ok(PresenceState {
        aor,
        containers,
        instances,
    })
}

fn chat(r: &mut Reader<'_>) -> Result<RoomChat, Error> {
    let room = r.string()?;
    let chat_id = r.u64()?;
    let author = r.string()?;
    let author_name = r.string()?;
    let at = r.u64()?;
    let alert = r.bool()?;
    let text = r.text()?;
    if text.len() > MAX_CHAT_TEXT {
        return Err(Error::TooLarge);
    }
    Ok(RoomChat {
        room,
        chat_id,
        author,
        author_name,
        at,
        alert,
        text,
        origin: (r.u64()?, r.u64()?),
    })
}

/// Decodes one frame payload (without the length prefix).
pub fn decode(payload: &[u8]) -> Result<Msg, Error> {
    let mut r = Reader(payload);
    let msg = match r.u8()? {
        T_HELLO => Msg::Hello {
            node: r.string()?,
            min: r.u16()?,
            max: r.u16()?,
        },
        T_HEARTBEAT => Msg::Heartbeat {
            seq: r.u64()?,
            draining: r.bool()?,
            endpoints: r.u32()?,
        },
        T_BYE => Msg::Bye,
        T_SIP => {
            let n = usize::try_from(r.u32()?).map_err(|_| Error::TooLarge)?;
            if n == 0 || n > MAX_SIP {
                return Err(Error::TooLarge);
            }
            Msg::Sip(r.take(n)?.to_vec())
        }
        T_WATCH => Msg::Watch(r.string()?),
        T_UNWATCH => Msg::Unwatch(r.string()?),
        T_ADD_SUBSCRIBER => Msg::AddSubscriber {
            publisher: r.string()?,
            subscriber: r.string()?,
        },
        T_STATE => Msg::State(state(&mut r)?),
        T_CHAT_POST => Msg::ChatPost(chat(&mut r)?),
        T_CHAT => Msg::Chat(chat(&mut r)?),
        T_ROOMS_CHANGED => Msg::RoomsChanged,
        T_USERS_CHANGED => Msg::UsersChanged { revision: r.u64()? },
        T_ROOM_USERS => {
            let room = r.string()?;
            let n = r.count(MAX_ROOM_USERS)?;
            let mut users = Vec::new();
            for _ in 0..n {
                users.push(r.string()?);
            }
            Msg::RoomUsers { room, users }
        }
        t => return Err(Error::UnknownType(t)),
    };
    if !r.0.is_empty() {
        return Err(Error::TrailingBytes);
    }
    Ok(msg)
}

/// The highest version both sides speak.
pub fn negotiate(min: u16, max: u16) -> Option<u16> {
    let v = max.min(VERSION_MAX);
    (min <= max && v >= min.max(VERSION_MIN)).then_some(v)
}

/// Frames from a byte stream.
#[derive(Debug, Default)]
pub struct Decoder {
    buf: Vec<u8>,
    poisoned: bool,
}

impl Decoder {
    pub fn push(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if self.buf.len().saturating_add(data.len()) > MAX_BUFFER {
            self.poisoned = true;
            return Err(Error::TooLarge);
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// The next complete message; `Ok(None)` until one is there. After an error the decoder
    /// stays poisoned (the connection must be closed).
    pub fn next_message(&mut self) -> Result<Option<Msg>, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let Some(len) = self.buf.get(..4) else {
            return Ok(None);
        };
        let mut l = [0u8; 4];
        l.copy_from_slice(len);
        let n = usize::try_from(u32::from_be_bytes(l)).unwrap_or(usize::MAX);
        if n > MAX_FRAME || n == 0 {
            self.poisoned = true;
            return Err(if n == 0 {
                Error::Truncated
            } else {
                Error::TooLarge
            });
        }
        let end = n.saturating_add(4);
        let Some(payload) = self.buf.get(4..end) else {
            return Ok(None);
        };
        let r = decode(payload);
        self.buf.drain(..end);
        match r {
            Ok(m) => Ok(Some(m)),
            Err(e) => {
                self.poisoned = true;
                Err(e)
            }
        }
    }
}
