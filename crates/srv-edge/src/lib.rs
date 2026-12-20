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
//! Hello  (1)  conn 0, body: version:u8
//! Open   (2)  body: family:u8 (4|6) address (4|16 octets) port:u16 – the client's address
//! Data   (3)  body: one SIP message
//! Close  (4)  body empty
//! Ping   (5)  conn 0, body empty
//! Pong   (6)  conn 0, body empty
//! ```
//!
//! Sans-I/O: [`encode`] writes a frame, [`Decoder`] takes bytes and hands out frames.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The tunnel version this build speaks.
pub const VERSION: u8 = 1;
/// Octets before the body: kind and connection number.
const HEAD: usize = 1 + 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Hello { version: u8 },
    Open { conn: u64, peer: SocketAddr },
    Data { conn: u64, data: Vec<u8> },
    Close { conn: u64 },
    Ping,
    Pong,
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
            (2, *conn, b)
        }
        Frame::Data { conn, data } => (3, *conn, data.clone()),
        Frame::Close { conn } => (4, *conn, Vec::new()),
        Frame::Ping => (5, 0, Vec::new()),
        Frame::Pong => (6, 0, Vec::new()),
    };
    let len = HEAD.saturating_add(body.len());
    let mut out = Vec::with_capacity(4usize.saturating_add(len));
    out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
    out.push(kind);
    out.extend_from_slice(&conn.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Takes the bytes of a tunnel and hands out its frames; a frame above `max_frame` octets is an
/// error before it is buffered.
pub struct Decoder {
    buf: Vec<u8>,
    max_frame: usize,
}

impl Decoder {
    /// `max_data`: the largest SIP message a Data frame may carry.
    pub fn new(max_data: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_frame: max_data.saturating_add(HEAD),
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
        if !(HEAD..=self.max_frame).contains(&len) {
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
            let (&family, rest) = body.split_first().ok_or(Error::Body)?;
            let ip = match (family, rest.len()) {
                (4, 6) => {
                    let o: [u8; 4] = rest
                        .get(..4)
                        .and_then(|s| s.try_into().ok())
                        .ok_or(Error::Body)?;
                    IpAddr::V4(Ipv4Addr::from(o))
                }
                (6, 18) => {
                    let o: [u8; 16] = rest
                        .get(..16)
                        .and_then(|s| s.try_into().ok())
                        .ok_or(Error::Body)?;
                    IpAddr::V6(Ipv6Addr::from(o))
                }
                _ => return Err(Error::Body),
            };
            let p = rest
                .get(rest.len().saturating_sub(2)..)
                .ok_or(Error::Body)?;
            let port = u16::from_be_bytes(p.try_into().map_err(|_| Error::Body)?);
            some(Frame::Open {
                conn,
                peer: SocketAddr::new(ip, port),
            })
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
        k => Err(Error::Kind(k)),
    }
}

#[cfg(test)]
mod tests;
