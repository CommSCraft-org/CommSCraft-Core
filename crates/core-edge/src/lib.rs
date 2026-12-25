//! The edge tunnel (SRV-SR-30): the edge in the DMZ takes client connections (SIP over secure
//! WebSocket) and carries them to the front ends over one TLS connection per front end – a
//! connection the **front end** opens, so nothing in the DMZ ever opens a connection into the
//! internal network (NIST SP 800-53 SC-7, IEC 62443-3-3 SR 5.2, ISO/IEC 27001:2022 A.8.22).
//!
//! The format is our own (**inference**: no standard multiplexes SIP connections this way); every
//! frame is bounded before it is buffered:
//!
//! ```text
//! frame = length:u32 (big endian, of what follows) kind:u8 conn:u64 body
//! Hello    (1)  conn 0, front end → edge, body: version:u8
//! Open     (2)  edge → front end, body: family:u8 (4|6) address (4|16 octets) port:u16 – the
//!               client's address
//! Data     (3)  body: one SIP message
//! Close    (4)  body empty
//! Ping     (5)  conn 0, body empty
//! Pong     (6)  conn 0, body empty
//! Announce (7)  conn 0, front end → edge, body empty (no identity provider) or
//!               issuer, client_id, scope as text (each len:u16 octets) – for the edge's
//!               `/.well-known/commscraft`
//! Site     (8)  conn 0, edge → front end, body: the edge's WebSocket URL as text
//! Auth     (9)  edge → front end, after Open: the handshake's credentials,
//!               body: count of Authorization values:u8, count of DPoP values:u8, then each
//!               value as len:u16 octets (Authorization values first)
//! Accept  (10)  front end → edge, body: until:u64 (end of the token, Unix seconds; 0: none)
//! Refuse  (11)  front end → edge, body: error:u8 (0 none, 1 invalid_request, 2 invalid_token,
//!               3 invalid_dpop_proof)
//! CoreKeys (12) conn 0, front end → edge, body: 0 … 4 SHA-384 fingerprints (48 octets each)
//!               of the keys that sign member credentials of end-to-end meetings – for the
//!               edge's `/.well-known/commscraft` (SRV-SR-53)
//! Revoke  (13)  conn 0, front end → edge, body: revoked:u16 restored:u16, then each address
//!               (len:u16 octets, visible ASCII) – users the directory disabled or allowed
//!               again, for the relay on the edge (SRV-SR-59)
//! Request (14)  edge → front end, a web request from outside (SRV-SR-60), body: the client's
//!               address (as in Open), method, path, query (may be empty; each len:u16
//!               octets), count of headers:u8, each name and value (len:u16 octets), then the
//!               request body
//! Reply   (15)  front end → edge, the answer's head, body: status:u16, count of headers:u8,
//!               each name and value (len:u16 octets), length of the answer's body:u64 – which
//!               follows in Data frames of the same connection
//! Credit  (16)  edge → front end, body: chunks:u32 – Data frames of an answer the edge takes
//!               more (flow control after the model of HTTP/2, RFC 9113 §5.2)
//! ```
//!
//! The edge never vouches for a user: it hands the credentials of the WebSocket handshake to the
//! front end, which checks them and answers with Accept or Refuse before the edge completes the
//! handshake (a Close instead: the front end cannot take the connection). A compromised edge
//! thus cannot sign anybody in (IEC 62443-3-3 SR 5.2 zones, NIST SP 800-207 §2.1 tenet 6).
//!
//! Sans-I/O: [`encode`] writes a frame, [`Decoder`] takes bytes and hands out frames.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The tunnel version this build speaks.
pub const VERSION: u8 = 5;
/// Core key fingerprints in a CoreKeys frame, at most.
pub const MAX_CORE_KEYS: usize = 4;
/// Octets before the body: kind and connection number.
const HEAD: usize = 1 + 8;
/// The largest body of a frame other than Data.
pub const MAX_CONTROL: usize = 32 * 1024;
/// Text fields (issuer, client id, scope, URL) at most.
pub const MAX_TEXT: usize = 512;
/// Credential values (of each header) at most, and the length of one.
pub const MAX_VALUES: usize = 4;
pub const MAX_VALUE: usize = 8 * 1024 + 16;
/// Headers of a Request or Reply at most, and the length of a header name.
pub const MAX_HEADERS: usize = 16;
pub const MAX_HEADER_NAME: usize = 64;
/// A method at most.
const MAX_METHOD: usize = 16;

/// A web request the edge carries in (SRV-SR-60).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebRequest {
    pub peer: SocketAddr,
    pub method: String,
    /// Starting with `/`.
    pub path: String,
    /// Without `?`; may be empty.
    pub query: String,
    /// Lowercase names.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl WebRequest {
    /// Whether it fits a Request frame ([`MAX_CONTROL`]) – measured, not encoded.
    pub fn fits(&self) -> bool {
        let texts = [&self.method, &self.path, &self.query]
            .iter()
            .map(|t| 2usize.saturating_add(t.len()))
            .chain(
                self.headers
                    .iter()
                    .map(|(n, v)| 4usize.saturating_add(n.len()).saturating_add(v.len())),
            )
            .fold(0usize, usize::saturating_add);
        // The address (at most 19 octets) and the header count.
        19usize
            .saturating_add(1)
            .saturating_add(texts)
            .saturating_add(self.body.len())
            <= MAX_CONTROL
    }
}

/// The head of the front end's answer to a [`WebRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebReply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// Octets of the body that follow in Data frames.
    pub length: u64,
}

/// The identity provider a front end names to clients of the edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Idp {
    pub issuer: String,
    pub client_id: String,
    pub scope: String,
}

impl Idp {
    /// Whether it fits an Announce frame (else the front end names none).
    pub fn fits(&self) -> bool {
        self.issuer.starts_with("https://")
            && text(self.issuer.as_bytes(), MAX_TEXT, false).is_ok()
            && text(self.client_id.as_bytes(), MAX_TEXT, false).is_ok()
            && text(self.scope.as_bytes(), MAX_TEXT, true).is_ok()
    }
}

/// The error a refused handshake names (RFC 9449 §7.1, RFC 6750 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    InvalidRequest,
    InvalidToken,
    InvalidDpopProof,
}

impl AuthError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidToken => "invalid_token",
            Self::InvalidDpopProof => "invalid_dpop_proof",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "invalid_request" => Some(Self::InvalidRequest),
            "invalid_token" => Some(Self::InvalidToken),
            "invalid_dpop_proof" => Some(Self::InvalidDpopProof),
            _ => None,
        }
    }

    fn code(e: Option<Self>) -> u8 {
        match e {
            None => 0,
            Some(Self::InvalidRequest) => 1,
            Some(Self::InvalidToken) => 2,
            Some(Self::InvalidDpopProof) => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Hello {
        version: u8,
    },
    Open {
        conn: u64,
        peer: SocketAddr,
    },
    Data {
        conn: u64,
        data: Vec<u8>,
    },
    Close {
        conn: u64,
    },
    Ping,
    Pong,
    Announce {
        idp: Option<Idp>,
    },
    Site {
        url: String,
    },
    CoreKeys {
        fingerprints: Vec<[u8; 48]>,
    },
    Revoke {
        revoked: Vec<String>,
        restored: Vec<String>,
    },
    Auth {
        conn: u64,
        authorization: Vec<String>,
        dpop: Vec<String>,
    },
    Accept {
        conn: u64,
        until: u64,
    },
    Refuse {
        conn: u64,
        error: Option<AuthError>,
    },
    Request {
        conn: u64,
        request: WebRequest,
    },
    Reply {
        conn: u64,
        reply: WebReply,
    },
    Credit {
        conn: u64,
        chunks: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A frame longer than the limit (or shorter than its head).
    Length(usize),
    /// An unknown kind.
    Kind(u8),
    /// A body that does not fit its kind.
    Body,
    /// A connection number where none belongs, or none where one does.
    Conn,
}

/// The frame as bytes.
pub fn encode(f: &Frame) -> Vec<u8> {
    let (kind, conn, body): (u8, u64, Vec<u8>) = match f {
        Frame::Hello { version } => (1, 0, vec![*version]),
        Frame::Open { conn, peer } => {
            let mut b = Vec::with_capacity(19);
            put_peer(&mut b, peer);
            (2, *conn, b)
        }
        Frame::Request { conn, request } => {
            let mut b = Vec::new();
            put_peer(&mut b, &request.peer);
            put(&mut b, &request.method);
            put(&mut b, &request.path);
            put(&mut b, &request.query);
            put_headers(&mut b, &request.headers);
            b.extend_from_slice(&request.body);
            (14, *conn, b)
        }
        Frame::Reply { conn, reply } => {
            let mut b = reply.status.to_be_bytes().to_vec();
            put_headers(&mut b, &reply.headers);
            b.extend_from_slice(&reply.length.to_be_bytes());
            (15, *conn, b)
        }
        Frame::Credit { conn, chunks } => (16, *conn, chunks.to_be_bytes().to_vec()),
        Frame::Data { conn, data } => (3, *conn, data.clone()),
        Frame::Close { conn } => (4, *conn, Vec::new()),
        Frame::Ping => (5, 0, Vec::new()),
        Frame::Pong => (6, 0, Vec::new()),
        Frame::Announce { idp } => {
            let mut b = Vec::new();
            if let Some(i) = idp {
                for t in [&i.issuer, &i.client_id, &i.scope] {
                    put(&mut b, t);
                }
            }
            (7, 0, b)
        }
        Frame::Site { url } => (8, 0, url.as_bytes().to_vec()),
        Frame::Auth {
            conn,
            authorization,
            dpop,
        } => {
            let count = |v: &Vec<String>| u8::try_from(v.len()).unwrap_or(u8::MAX);
            let mut b = vec![count(authorization), count(dpop)];
            for v in authorization.iter().chain(dpop) {
                put(&mut b, v);
            }
            (9, *conn, b)
        }
        Frame::Accept { conn, until } => (10, *conn, until.to_be_bytes().to_vec()),
        Frame::Refuse { conn, error } => (11, *conn, vec![AuthError::code(*error)]),
        Frame::CoreKeys { fingerprints } => (
            12,
            0,
            fingerprints
                .iter()
                .take(MAX_CORE_KEYS)
                .flatten()
                .copied()
                .collect(),
        ),
        Frame::Revoke { revoked, restored } => {
            let count = |v: &Vec<String>| u16::try_from(v.len()).unwrap_or(u16::MAX);
            let mut b = Vec::new();
            b.extend_from_slice(&count(revoked).to_be_bytes());
            b.extend_from_slice(&count(restored).to_be_bytes());
            for v in revoked.iter().chain(restored) {
                put(&mut b, v);
            }
            (13, 0, b)
        }
    };
    let len = HEAD.saturating_add(body.len());
    let mut out = Vec::with_capacity(4usize.saturating_add(len));
    out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
    out.push(kind);
    out.extend_from_slice(&conn.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Revocations as Revoke frames, each within [`MAX_CONTROL`]; addresses that cannot travel in
/// the tunnel (empty, longer than [`MAX_TEXT`], not visible ASCII) are left out and counted.
pub fn revoke_frames(revoked: &[String], restored: &[String]) -> (Vec<Frame>, usize) {
    let mut frames = Vec::new();
    let mut skipped = 0usize;
    let (mut rv, mut rs, mut size) = (Vec::new(), Vec::new(), 4usize);
    let all = revoked
        .iter()
        .map(|a| (true, a))
        .chain(restored.iter().map(|a| (false, a)));
    for (is_revoked, a) in all {
        if text(a.as_bytes(), MAX_TEXT, false).is_err() {
            skipped = skipped.saturating_add(1);
            continue;
        }
        let add = 2usize.saturating_add(a.len());
        // The control limit ends a frame long before its u16 counts could (≥ 3 octets each).
        if size.saturating_add(add) > MAX_CONTROL {
            frames.push(Frame::Revoke {
                revoked: std::mem::take(&mut rv),
                restored: std::mem::take(&mut rs),
            });
            size = 4;
        }
        size = size.saturating_add(add);
        if is_revoked {
            rv.push(a.clone());
        } else {
            rs.push(a.clone());
        }
    }
    if !rv.is_empty() || !rs.is_empty() {
        frames.push(Frame::Revoke {
            revoked: rv,
            restored: rs,
        });
    }
    (frames, skipped)
}

const _: () = assert!(MAX_CONTROL / 3 < u16::MAX as usize);

/// The client's address: family, octets, port.
fn put_peer(b: &mut Vec<u8>, peer: &SocketAddr) {
    match peer.ip() {
        IpAddr::V4(a) => {
            b.push(4);
            b.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            b.push(6);
            b.extend_from_slice(&a.octets());
        }
    }
    b.extend_from_slice(&peer.port().to_be_bytes());
}

fn put_headers(b: &mut Vec<u8>, headers: &[(String, String)]) {
    b.push(u8::try_from(headers.len()).unwrap_or(u8::MAX));
    for (n, v) in headers {
        put(b, n);
        put(b, v);
    }
}

/// A text with its length in front.
fn put(b: &mut Vec<u8>, t: &str) {
    b.extend_from_slice(&u16::try_from(t.len()).unwrap_or(u16::MAX).to_be_bytes());
    b.extend_from_slice(t.as_bytes());
}

/// Takes the bytes of a tunnel and hands out its frames; a frame above `max_frame` octets is an
/// error before it is buffered.
pub struct Decoder {
    buf: Vec<u8>,
    max_data: usize,
}

impl Decoder {
    /// `max_data`: the largest SIP message a Data frame may carry; other frames carry at most
    /// [`MAX_CONTROL`] octets.
    pub fn new(max_data: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_data,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// The next whole frame, `Ok(None)` if more bytes are needed. After an error the tunnel
    /// must be closed (the stream is out of step).
    pub fn next_frame(&mut self) -> Result<Option<Frame>, Error> {
        let Some(len) = self.buf.get(..4).and_then(|b| <[u8; 4]>::try_from(b).ok()) else {
            return Ok(None);
        };
        let len = usize::try_from(u32::from_be_bytes(len)).unwrap_or(usize::MAX);
        let most = self.max_data.max(MAX_CONTROL).saturating_add(HEAD);
        if !(HEAD..=most).contains(&len) {
            return Err(Error::Length(len));
        }
        // The kind decides the limit, before the body is buffered.
        let Some(&kind) = self.buf.get(4) else {
            return Ok(None);
        };
        let body_max = if kind == 3 {
            self.max_data
        } else {
            MAX_CONTROL
        };
        if len > body_max.saturating_add(HEAD) {
            return Err(Error::Length(len));
        }
        let Some(frame) = self.buf.get(4..4usize.saturating_add(len)) else {
            return Ok(None);
        };
        let f = parse(frame)?;
        self.buf.drain(..4usize.saturating_add(len));
        Ok(Some(f))
    }

    /// Bytes waiting for the rest of a frame.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}

fn parse(frame: &[u8]) -> Result<Frame, Error> {
    let (&kind, rest) = frame.split_first().ok_or(Error::Body)?;
    let (conn, body) = rest.split_at_checked(8).ok_or(Error::Body)?;
    let conn = u64::from_be_bytes(conn.try_into().map_err(|_| Error::Body)?);
    let none = |f: Frame| if conn == 0 { Ok(f) } else { Err(Error::Conn) };
    let some = |f: Frame| if conn != 0 { Ok(f) } else { Err(Error::Conn) };
    match kind {
        1 => match body {
            [version] => none(Frame::Hello { version: *version }),
            _ => Err(Error::Body),
        },
        2 => {
            let mut r = Reader(body);
            let peer = r.peer()?;
            r.end()?;
            some(Frame::Open { conn, peer })
        }
        14 => {
            let mut r = Reader(body);
            let peer = r.peer()?;
            let method = r.text(MAX_METHOD, false)?;
            if !method.bytes().all(|c| c.is_ascii_uppercase()) {
                return Err(Error::Body);
            }
            let path = r.text(MAX_TEXT, false)?;
            if !path.starts_with('/') || path.contains('?') {
                return Err(Error::Body);
            }
            let query = match r.take::<2>()? {
                [0, 0] => String::new(),
                len => {
                    let (t, rest) =
                        r.0.split_at_checked(usize::from(u16::from_be_bytes(len)))
                            .ok_or(Error::Body)?;
                    r.0 = rest;
                    text(t, MAX_TEXT, false)?
                }
            };
            let headers = r.headers()?;
            some(Frame::Request {
                conn,
                request: WebRequest {
                    peer,
                    method,
                    path,
                    query,
                    headers,
                    body: r.0.to_vec(),
                },
            })
        }
        15 => {
            let mut r = Reader(body);
            let status = u16::from_be_bytes(r.take::<2>()?);
            if !(100..=599).contains(&status) {
                return Err(Error::Body);
            }
            let headers = r.headers()?;
            let length = u64::from_be_bytes(r.take::<8>()?);
            r.end()?;
            some(Frame::Reply {
                conn,
                reply: WebReply {
                    status,
                    headers,
                    length,
                },
            })
        }
        16 => {
            let mut r = Reader(body);
            let chunks = u32::from_be_bytes(r.take::<4>()?);
            r.end()?;
            if chunks == 0 {
                return Err(Error::Body);
            }
            some(Frame::Credit { conn, chunks })
        }
        3 if !body.is_empty() => some(Frame::Data {
            conn,
            data: body.to_vec(),
        }),
        3 => Err(Error::Body),
        4 if body.is_empty() => some(Frame::Close { conn }),
        5 if body.is_empty() => none(Frame::Ping),
        6 if body.is_empty() => none(Frame::Pong),
        4..=6 => Err(Error::Body),
        7 if body.is_empty() => none(Frame::Announce { idp: None }),
        7 => {
            let mut r = Reader(body);
            let issuer = r.text(MAX_TEXT, false)?;
            let client_id = r.text(MAX_TEXT, false)?;
            let scope = r.text(MAX_TEXT, true)?;
            r.end()?;
            if !issuer.starts_with("https://") {
                return Err(Error::Body);
            }
            none(Frame::Announce {
                idp: Some(Idp {
                    issuer,
                    client_id,
                    scope,
                }),
            })
        }
        8 => {
            let url = text(body, MAX_TEXT, false)?;
            if !url.starts_with("wss://") {
                return Err(Error::Body);
            }
            none(Frame::Site { url })
        }
        9 => {
            let mut r = Reader(body);
            let na = usize::from(r.byte()?);
            let nd = usize::from(r.byte()?);
            if na > MAX_VALUES || nd > MAX_VALUES {
                return Err(Error::Body);
            }
            let authorization = (0..na)
                .map(|_| r.text(MAX_VALUE, true))
                .collect::<Result<Vec<_>, _>>()?;
            let dpop = (0..nd)
                .map(|_| r.text(MAX_VALUE, true))
                .collect::<Result<Vec<_>, _>>()?;
            r.end()?;
            some(Frame::Auth {
                conn,
                authorization,
                dpop,
            })
        }
        10 => {
            let until = u64::from_be_bytes(body.try_into().map_err(|_| Error::Body)?);
            some(Frame::Accept { conn, until })
        }
        11 => {
            let error = match body {
                [0] => None,
                [1] => Some(AuthError::InvalidRequest),
                [2] => Some(AuthError::InvalidToken),
                [3] => Some(AuthError::InvalidDpopProof),
                _ => return Err(Error::Body),
            };
            some(Frame::Refuse { conn, error })
        }
        12 => {
            let (fingerprints, rest) = body.as_chunks::<48>();
            if !rest.is_empty() || fingerprints.len() > MAX_CORE_KEYS {
                return Err(Error::Body);
            }
            none(Frame::CoreKeys {
                fingerprints: fingerprints.to_vec(),
            })
        }
        13 => {
            let mut r = Reader(body);
            let count = |r: &mut Reader<'_>| -> Result<usize, Error> {
                Ok(usize::from(u16::from_be_bytes([r.byte()?, r.byte()?])))
            };
            let (nv, ns) = (count(&mut r)?, count(&mut r)?);
            // Each address takes at least three octets: counts beyond the body are refused
            // before anything is allocated.
            if nv.saturating_add(ns).saturating_mul(3) > body.len() {
                return Err(Error::Body);
            }
            let revoked = (0..nv)
                .map(|_| r.text(MAX_TEXT, false))
                .collect::<Result<Vec<_>, _>>()?;
            let restored = (0..ns)
                .map(|_| r.text(MAX_TEXT, false))
                .collect::<Result<Vec<_>, _>>()?;
            r.end()?;
            none(Frame::Revoke { revoked, restored })
        }
        k => Err(Error::Kind(k)),
    }
}

/// Text of 1 … `max` visible ASCII characters (with `spaces`, also inner spaces): nothing that
/// could break a header or a JSON document.
fn text(b: &[u8], max: usize, spaces: bool) -> Result<String, Error> {
    let ok = !b.is_empty()
        && b.len() <= max
        && b.iter()
            .all(|&c| c.is_ascii_graphic() || (spaces && c == b' '))
        && b.first() != Some(&b' ')
        && b.last() != Some(&b' ');
    if !ok {
        return Err(Error::Body);
    }
    String::from_utf8(b.to_vec()).map_err(|_| Error::Body)
}

/// Reads the fields of a body in order.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, Error> {
        let (&b, rest) = self.0.split_first().ok_or(Error::Body)?;
        self.0 = rest;
        Ok(b)
    }

    fn text(&mut self, max: usize, spaces: bool) -> Result<String, Error> {
        let (len, rest) = self.0.split_at_checked(2).ok_or(Error::Body)?;
        let len = usize::from(u16::from_be_bytes(len.try_into().map_err(|_| Error::Body)?));
        let (t, rest) = rest.split_at_checked(len).ok_or(Error::Body)?;
        self.0 = rest;
        text(t, max, spaces)
    }

    fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (a, rest) = self.0.split_at_checked(N).ok_or(Error::Body)?;
        self.0 = rest;
        a.try_into().map_err(|_| Error::Body)
    }

    fn peer(&mut self) -> Result<SocketAddr, Error> {
        let ip = match self.byte()? {
            4 => IpAddr::V4(Ipv4Addr::from(self.take::<4>()?)),
            6 => IpAddr::V6(Ipv6Addr::from(self.take::<16>()?)),
            _ => return Err(Error::Body),
        };
        Ok(SocketAddr::new(ip, u16::from_be_bytes(self.take::<2>()?)))
    }

    /// Header names: lowercase token characters (RFC 9110 §5.1); values: visible ASCII and
    /// inner spaces (§5.5, without obs-text).
    fn headers(&mut self) -> Result<Vec<(String, String)>, Error> {
        let n = usize::from(self.byte()?);
        if n > MAX_HEADERS {
            return Err(Error::Body);
        }
        (0..n)
            .map(|_| {
                let name = self.text(MAX_HEADER_NAME, false)?;
                let token = name.bytes().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&c)
                });
                if !token {
                    return Err(Error::Body);
                }
                Ok((name, self.text(MAX_VALUE, true)?))
            })
            .collect()
    }

    fn end(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Body)
        }
    }
}

#[cfg(test)]
mod tests;
