//! BER as restricted by LDAP (RFC 4511 §5.1, X.690): definite lengths only, single-byte tags,
//! lengths of at most four bytes. Every read is bounds-checked; nothing here panics.

/// One element: identifier octet and contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
}

/// Universal and context tags used by LDAP.
pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const ENUMERATED: u8 = 0x0a;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

/// An encoding LDAP does not allow (indefinite length, high tag numbers, oversized lengths).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadBer;

/// Header of the first element in `buf`: `Ok(Some((tag, header length, content length)))`,
/// `Ok(None)` if more bytes are needed, `Err` if the encoding is not allowed.
pub fn header(buf: &[u8]) -> Result<Option<(u8, usize, usize)>, BadBer> {
    let Some(&tag) = buf.first() else {
        return Ok(None);
    };
    // High tag numbers (0x1f) never occur in LDAP.
    if tag & 0x1f == 0x1f {
        return Err(BadBer);
    }
    let Some(&first) = buf.get(1) else {
        return Ok(None);
    };
    if first < 0x80 {
        return Ok(Some((tag, 2, usize::from(first))));
    }
    let n = usize::from(first & 0x7f);
    // 0x80 is the indefinite form (forbidden); more than four length bytes is never needed.
    if n == 0 || n > 4 {
        return Err(BadBer);
    }
    let Some(bytes) = buf.get(2..2 + n) else {
        return Ok(None);
    };
    let mut len: usize = 0;
    for &b in bytes {
        len = len
            .checked_mul(256)
            .ok_or(BadBer)?
            .checked_add(usize::from(b))
            .ok_or(BadBer)?;
    }
    Ok(Some((tag, 2 + n, len)))
}

/// Total length of the first complete element, `Ok(None)` if incomplete.
pub fn frame_len(buf: &[u8]) -> Result<Option<usize>, BadBer> {
    match header(buf)? {
        Some((_, h, l)) => Ok(Some(h.checked_add(l).ok_or(BadBer)?)),
        None => Ok(None),
    }
}

/// Reads consecutive elements from a slice.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    /// The next element; `None` if the rest is truncated or malformed.
    pub fn read(&mut self) -> Option<Tlv<'a>> {
        let (tag, h, l) = header(self.buf).ok()??;
        let end = h.checked_add(l)?;
        let value = self.buf.get(h..end)?;
        self.buf = self.buf.get(end..)?;
        Some(Tlv { tag, value })
    }

    /// The next element if it has this tag.
    pub fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        if self.peek_tag()? != tag {
            return None;
        }
        self.read().map(|t| t.value)
    }

    /// The next element if it has this tag, otherwise nothing is consumed.
    pub fn optional(&mut self, tag: u8) -> Option<&'a [u8]> {
        if self.peek_tag() == Some(tag) {
            self.read().map(|t| t.value)
        } else {
            None
        }
    }
}

/// A signed INTEGER or ENUMERATED of at most eight bytes.
pub fn int(value: &[u8]) -> Option<i64> {
    if value.is_empty() || value.len() > 8 {
        return None;
    }
    let negative = value.first().is_some_and(|b| b & 0x80 != 0);
    let mut v: i64 = if negative { -1 } else { 0 };
    for &b in value {
        v = (v << 8) | i64::from(b);
    }
    Some(v)
}

/// BOOLEAN: one byte, zero is false.
pub fn boolean(value: &[u8]) -> Option<bool> {
    match value {
        [b] => Some(*b != 0),
        _ => None,
    }
}

/// Appends a length in the shortest definite form.
fn put_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes = len.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    let used = bytes.get(skip..).unwrap_or(&[]);
    out.push(0x80 | used.len() as u8);
    out.extend_from_slice(used);
}

/// Appends a primitive element.
pub fn put(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    put_len(out, value.len());
    out.extend_from_slice(value);
}

/// Appends a constructed element whose contents `f` writes.
pub fn put_with(out: &mut Vec<u8>, tag: u8, f: impl FnOnce(&mut Vec<u8>)) {
    let mut inner = Vec::new();
    f(&mut inner);
    put(out, tag, &inner);
}

/// Appends an INTEGER (or, with another tag, an ENUMERATED) in minimal two's complement.
pub fn put_int(out: &mut Vec<u8>, tag: u8, v: i64) {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let (Some(&a), Some(&b)) = (bytes.get(start), bytes.get(start + 1)) else {
            break;
        };
        if (a == 0 && b & 0x80 == 0) || (a == 0xff && b & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    put(out, tag, bytes.get(start..).unwrap_or(&[0]));
}

pub fn put_bool(out: &mut Vec<u8>, v: bool) {
    put(out, BOOLEAN, &[if v { 0xff } else { 0 }]);
}

/// Dotted text of an OBJECT IDENTIFIER (X.690 §8.19), `None` if malformed.
pub fn oid_text(value: &[u8]) -> Option<String> {
    let mut arcs: Vec<u64> = Vec::new();
    let mut cur: u64 = 0;
    let mut pending = false;
    for &b in value {
        cur = cur.checked_mul(128)?.checked_add(u64::from(b & 0x7f))?;
        pending = b & 0x80 != 0;
        if !pending {
            arcs.push(cur);
            cur = 0;
        }
    }
    if pending || arcs.len() > 64 {
        return None;
    }
    let first = *arcs.first()?;
    let (a, b) = match first {
        0..=39 => (0, first),
        40..=79 => (1, first - 40),
        _ => (2, first - 80),
    };
    let mut s = format!("{a}.{b}");
    for arc in arcs.iter().skip(1) {
        s.push('.');
        s.push_str(&arc.to_string());
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_round_trip_in_minimal_form() {
        for v in [
            0i64,
            1,
            127,
            128,
            255,
            256,
            -1,
            -128,
            -129,
            65535,
            i64::MAX,
            i64::MIN,
        ] {
            let mut out = Vec::new();
            put_int(&mut out, INTEGER, v);
            let mut r = Reader::new(&out);
            let t = r.read().unwrap_or(Tlv { tag: 0, value: &[] });
            assert_eq!(t.tag, INTEGER);
            assert_eq!(int(t.value), Some(v), "{v}");
        }
        let mut out = Vec::new();
        put_int(&mut out, INTEGER, 128);
        assert_eq!(out, [2, 2, 0, 128]);
    }

    #[test]
    fn long_lengths_and_truncation() {
        let mut out = Vec::new();
        put(&mut out, OCTET_STRING, &[7u8; 300]);
        assert_eq!(out.get(..4), Some(&[4u8, 0x82, 1, 44][..]));
        assert_eq!(frame_len(&out), Ok(Some(304)));
        assert_eq!(frame_len(out.get(..3).unwrap_or(&[])), Ok(None));
        assert!(Reader::new(out.get(..303).unwrap_or(&[])).read().is_none());
        // Indefinite length and five length bytes are refused.
        assert_eq!(header(&[0x30, 0x80]), Err(BadBer));
        assert_eq!(header(&[0x04, 0x85, 0, 0, 0, 0, 1]), Err(BadBer));
        assert_eq!(header(&[0x1f, 1]), Err(BadBer));
    }

    #[test]
    fn exact_minimal_encodings() {
        let enc = |v: i64| {
            let mut o = Vec::new();
            put_int(&mut o, INTEGER, v);
            o
        };
        assert_eq!(enc(0), [2, 1, 0]);
        assert_eq!(enc(127), [2, 1, 127]);
        assert_eq!(enc(-128), [2, 1, 0x80]);
        assert_eq!(enc(-129), [2, 2, 0xff, 0x7f]);
        assert_eq!(enc(255), [2, 2, 0, 0xff]);
        let mut o = Vec::new();
        put_bool(&mut o, true);
        put_bool(&mut o, false);
        assert_eq!(o, [1, 1, 0xff, 1, 1, 0]);
        let mut o = Vec::new();
        put(&mut o, OCTET_STRING, &[0; 127]);
        assert_eq!(o.get(..2), Some(&[4u8, 127][..]));
        let mut o = Vec::new();
        put(&mut o, OCTET_STRING, &[0; 128]);
        assert_eq!(o.get(..3), Some(&[4u8, 0x81, 0x80][..]));
        assert_eq!(boolean(&[0]), Some(false));
        assert_eq!(boolean(&[0xff]), Some(true));
        assert_eq!(boolean(&[1]), Some(true));
        assert_eq!(boolean(&[1, 1]), None);
        assert_eq!(boolean(&[]), None);
        assert_eq!(int(&[]), None);
        assert_eq!(int(&[0; 9]), None);
        assert_eq!(int(&[1, 0]), Some(256));
    }

    #[test]
    fn oids() {
        assert_eq!(oid_text(&[0x09, 0x92, 0x26]).as_deref(), Some("0.9.2342"));
        assert_eq!(oid_text(&[0x55, 0x04, 0x03]).as_deref(), Some("2.5.4.3"));
        assert_eq!(oid_text(&[0x2b, 0x06]).as_deref(), Some("1.3.6"));
        assert!(oid_text(&[1u8; 64]).is_some());
        assert_eq!(oid_text(&[1u8; 65]), None);
        assert_eq!(
            oid_text(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]).as_deref(),
            Some("1.2.840.113549.1.1.11")
        );
        assert_eq!(oid_text(&[0x2a, 0x86]), None);
    }
}
