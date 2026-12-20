//! LDAPv3 messages used by the import (RFC 4511 §4): bind (SASL only), search with the simple
//! paged results control (RFC 2696), StartTLS (RFC 4511 §4.14) and unbind. Filters are parsed
//! from their string form (RFC 4515). Decoding is bounded and fails closed (SRV-SR-05).

use crate::ber::{self, Reader};

/// Paged results control (RFC 2696 §2; also in [MS-ADTS] as LDAP_PAGED_RESULT_OID_STRING).
pub const PAGED_RESULTS: &str = "1.2.840.113556.1.4.319";
/// StartTLS extended operation (RFC 4511 §4.14.1).
pub const START_TLS: &str = "1.3.6.1.4.1.1466.20037";
/// Notice of Disconnection (RFC 4511 §4.4.1).
pub const NOTICE_OF_DISCONNECTION: &str = "1.3.6.1.4.1.1466.20036";

/// resultCode values (RFC 4511 §4.1.9 and Appendix A).
pub const SUCCESS: i64 = 0;
pub const SIZE_LIMIT_EXCEEDED: i64 = 4;
pub const SASL_BIND_IN_PROGRESS: i64 = 14;

const MAX_FILTER_TEXT: usize = 4096;
const MAX_FILTER_DEPTH: usize = 16;
const MAX_ATTRIBUTES: usize = 1024;
const MAX_VALUES: usize = 100_000;

/// LDAPResult (RFC 4511 §4.1.9). The diagnostic message stays out of logs unless bounded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapResult {
    pub code: i64,
    pub diagnostic: String,
}

/// A search entry: DN and attributes with their raw values.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Entry {
    pub dn: String,
    pub attrs: Vec<(String, Vec<Vec<u8>>)>,
}

impl Entry {
    /// Values of an attribute; the name compares case-insensitively (RFC 4512 §2.5), options
    /// such as `;range=` are not stripped here.
    pub fn values(&self, name: &str) -> Option<&[Vec<u8>]> {
        self.attrs
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    /// The first value as UTF-8 text.
    pub fn text(&self, name: &str) -> Option<&str> {
        self.values(name)?
            .first()
            .and_then(|v| std::str::from_utf8(v).ok())
    }
}

/// A server message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Bind {
        result: LdapResult,
        sasl_creds: Option<Vec<u8>>,
    },
    Entry(Entry),
    /// Continuation references are not followed (the import reads one domain).
    Reference,
    Done {
        result: LdapResult,
        /// Cookie of the paged results control; empty when the last page was sent.
        cookie: Option<Vec<u8>>,
    },
    Extended {
        result: LdapResult,
        name: Option<String>,
    },
}

/// One received LDAPMessage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: i64,
    pub op: Response,
}

/// Search scope (RFC 4511 §4.5.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Base = 0,
    Subtree = 2,
}

/// A search filter (RFC 4511 §4.5.1.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
    Equal(String, Vec<u8>),
    Substrings {
        attr: String,
        initial: Option<Vec<u8>>,
        any: Vec<Vec<u8>>,
        last: Option<Vec<u8>>,
    },
    GreaterOrEqual(String, Vec<u8>),
    LessOrEqual(String, Vec<u8>),
    Present(String),
    Approx(String, Vec<u8>),
    Extensible {
        rule: Option<String>,
        attr: Option<String>,
        value: Vec<u8>,
        dn: bool,
    },
}

fn envelope(id: i32, op: impl FnOnce(&mut Vec<u8>), controls: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    ber::put_with(&mut out, ber::SEQUENCE, |m| {
        ber::put_int(m, ber::INTEGER, i64::from(id));
        op(m);
        if let Some(c) = controls {
            ber::put(m, 0xa0, c);
        }
    });
    out
}

/// BindRequest with SASL credentials (RFC 4511 §4.2; mechanism e.g. `GSSAPI`).
pub fn bind_sasl(id: i32, mechanism: &str, creds: Option<&[u8]>) -> Vec<u8> {
    envelope(
        id,
        |m| {
            ber::put_with(m, 0x60, |b| {
                ber::put_int(b, ber::INTEGER, 3);
                ber::put(b, ber::OCTET_STRING, b"");
                ber::put_with(b, 0xa3, |s| {
                    ber::put(s, ber::OCTET_STRING, mechanism.as_bytes());
                    if let Some(c) = creds {
                        ber::put(s, ber::OCTET_STRING, c);
                    }
                });
            });
        },
        None,
    )
}

/// UnbindRequest (RFC 4511 §4.3).
pub fn unbind(id: i32) -> Vec<u8> {
    envelope(id, |m| ber::put(m, 0x42, &[]), None)
}

/// ExtendedRequest StartTLS (RFC 4511 §4.14.1).
pub fn start_tls(id: i32) -> Vec<u8> {
    envelope(
        id,
        |m| ber::put_with(m, 0x77, |e| ber::put(e, 0x80, START_TLS.as_bytes())),
        None,
    )
}

/// SearchRequest (RFC 4511 §4.5.1) with the paged results control when `page` is given.
pub fn search(
    id: i32,
    base: &str,
    scope: Scope,
    filter: &Filter,
    attrs: &[&str],
    page: Option<(i32, &[u8])>,
) -> Vec<u8> {
    let controls = page.map(|(size, cookie)| {
        let mut c = Vec::new();
        ber::put_with(&mut c, ber::SEQUENCE, |ctl| {
            ber::put(ctl, ber::OCTET_STRING, PAGED_RESULTS.as_bytes());
            let mut value = Vec::new();
            ber::put_with(&mut value, ber::SEQUENCE, |v| {
                ber::put_int(v, ber::INTEGER, i64::from(size));
                ber::put(v, ber::OCTET_STRING, cookie);
            });
            ber::put(ctl, ber::OCTET_STRING, &value);
        });
        c
    });
    envelope(
        id,
        |m| {
            ber::put_with(m, 0x63, |s| {
                ber::put(s, ber::OCTET_STRING, base.as_bytes());
                ber::put_int(s, ber::ENUMERATED, scope as i64);
                // neverDerefAliases
                ber::put_int(s, ber::ENUMERATED, 0);
                ber::put_int(s, ber::INTEGER, 0);
                ber::put_int(s, ber::INTEGER, 0);
                ber::put_bool(s, false);
                put_filter(s, filter);
                ber::put_with(s, ber::SEQUENCE, |a| {
                    for attr in attrs {
                        ber::put(a, ber::OCTET_STRING, attr.as_bytes());
                    }
                });
            });
        },
        controls.as_deref(),
    )
}

fn put_filter(out: &mut Vec<u8>, f: &Filter) {
    match f {
        Filter::And(v) => ber::put_with(out, 0xa0, |o| v.iter().for_each(|f| put_filter(o, f))),
        Filter::Or(v) => ber::put_with(out, 0xa1, |o| v.iter().for_each(|f| put_filter(o, f))),
        Filter::Not(f) => ber::put_with(out, 0xa2, |o| put_filter(o, f)),
        Filter::Equal(a, v) => ava(out, 0xa3, a, v),
        Filter::Substrings {
            attr,
            initial,
            any,
            last,
        } => ber::put_with(out, 0xa4, |o| {
            ber::put(o, ber::OCTET_STRING, attr.as_bytes());
            ber::put_with(o, ber::SEQUENCE, |s| {
                if let Some(i) = initial {
                    ber::put(s, 0x80, i);
                }
                for a in any {
                    ber::put(s, 0x81, a);
                }
                if let Some(l) = last {
                    ber::put(s, 0x82, l);
                }
            });
        }),
        Filter::GreaterOrEqual(a, v) => ava(out, 0xa5, a, v),
        Filter::LessOrEqual(a, v) => ava(out, 0xa6, a, v),
        Filter::Present(a) => ber::put(out, 0x87, a.as_bytes()),
        Filter::Approx(a, v) => ava(out, 0xa8, a, v),
        Filter::Extensible {
            rule,
            attr,
            value,
            dn,
        } => ber::put_with(out, 0xa9, |o| {
            if let Some(r) = rule {
                ber::put(o, 0x81, r.as_bytes());
            }
            if let Some(a) = attr {
                ber::put(o, 0x82, a.as_bytes());
            }
            ber::put(o, 0x83, value);
            if *dn {
                ber::put(o, 0x84, &[0xff]);
            }
        }),
    }
}

fn ava(out: &mut Vec<u8>, tag: u8, attr: &str, value: &[u8]) {
    ber::put_with(out, tag, |o| {
        ber::put(o, ber::OCTET_STRING, attr.as_bytes());
        ber::put(o, ber::OCTET_STRING, value);
    });
}

fn utf8(v: &[u8]) -> Option<String> {
    String::from_utf8(v.to_vec()).ok()
}

fn ldap_result(r: &mut Reader<'_>) -> Option<LdapResult> {
    let code = ber::int(r.expect(ber::ENUMERATED)?)?;
    let _matched = r.expect(ber::OCTET_STRING)?;
    let diag = r.expect(ber::OCTET_STRING)?;
    // Referral [3]: not followed.
    let _ = r.optional(0xa3);
    // Diagnostic text is for the operator; keep it short and printable.
    let diagnostic: String = String::from_utf8_lossy(diag)
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    Some(LdapResult { code, diagnostic })
}

fn paged_cookie(controls: &[u8]) -> Option<Vec<u8>> {
    let mut list = Reader::new(controls);
    while let Some(c) = list.expect(ber::SEQUENCE) {
        let mut ctl = Reader::new(c);
        let oid = ctl.expect(ber::OCTET_STRING)?;
        let _ = ctl.optional(ber::BOOLEAN);
        let value = ctl.optional(ber::OCTET_STRING).unwrap_or(&[]);
        if oid == PAGED_RESULTS.as_bytes() {
            let mut v = Reader::new(value);
            let mut seq = Reader::new(v.expect(ber::SEQUENCE)?);
            let _size = seq.expect(ber::INTEGER)?;
            return Some(seq.expect(ber::OCTET_STRING)?.to_vec());
        }
    }
    None
}

fn entry(body: &[u8]) -> Option<Entry> {
    let mut r = Reader::new(body);
    let dn = utf8(r.expect(ber::OCTET_STRING)?)?;
    let mut list = Reader::new(r.expect(ber::SEQUENCE)?);
    let mut attrs = Vec::new();
    let mut total = 0usize;
    while !list.is_empty() {
        let mut a = Reader::new(list.expect(ber::SEQUENCE)?);
        let name = utf8(a.expect(ber::OCTET_STRING)?)?;
        let mut vals = Reader::new(a.expect(ber::SET)?);
        let mut values = Vec::new();
        while !vals.is_empty() {
            values.push(vals.expect(ber::OCTET_STRING)?.to_vec());
            total += 1;
            if total > MAX_VALUES {
                return None;
            }
        }
        attrs.push((name, values));
        if attrs.len() > MAX_ATTRIBUTES {
            return None;
        }
    }
    Some(Entry { dn, attrs })
}

/// Decodes one complete LDAPMessage; `None` for anything malformed or not expected by a client.
pub fn decode(frame: &[u8]) -> Option<Message> {
    let mut outer = Reader::new(frame);
    let mut m = Reader::new(outer.expect(ber::SEQUENCE)?);
    if !outer.is_empty() {
        return None;
    }
    let id = ber::int(m.expect(ber::INTEGER)?)?;
    let op = m.read()?;
    let controls = m.optional(0xa0);
    if !m.is_empty() {
        return None;
    }
    let mut body = Reader::new(op.value);
    let op = match op.tag {
        0x61 => {
            let result = ldap_result(&mut body)?;
            let sasl_creds = body.optional(0x87).map(<[u8]>::to_vec);
            Response::Bind { result, sasl_creds }
        }
        0x64 => Response::Entry(entry(op.value)?),
        0x73 => Response::Reference,
        0x65 => Response::Done {
            result: ldap_result(&mut body)?,
            cookie: controls.and_then(paged_cookie),
        },
        0x78 => {
            let result = ldap_result(&mut body)?;
            let name = body.optional(0x8a).and_then(utf8);
            Response::Extended { result, name }
        }
        _ => return None,
    };
    Some(Message { id, op })
}

/// Parses a filter in its string form (RFC 4515 §3).
pub fn parse_filter(s: &str) -> Option<Filter> {
    if s.len() > MAX_FILTER_TEXT {
        return None;
    }
    let mut p = FilterParser {
        s: s.as_bytes(),
        pos: 0,
    };
    let f = p.filter(0)?;
    (p.pos == s.len()).then_some(f)
}

struct FilterParser<'a> {
    s: &'a [u8],
    pos: usize,
}

impl FilterParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn eat(&mut self, b: u8) -> Option<()> {
        (self.peek()? == b).then(|| self.pos += 1)
    }

    fn filter(&mut self, depth: usize) -> Option<Filter> {
        if depth > MAX_FILTER_DEPTH {
            return None;
        }
        self.eat(b'(')?;
        let f = match self.peek()? {
            b'&' => {
                self.pos += 1;
                Filter::And(self.list(depth)?)
            }
            b'|' => {
                self.pos += 1;
                Filter::Or(self.list(depth)?)
            }
            b'!' => {
                self.pos += 1;
                Filter::Not(Box::new(self.filter(depth + 1)?))
            }
            _ => self.item()?,
        };
        self.eat(b')')?;
        Some(f)
    }

    fn list(&mut self, depth: usize) -> Option<Vec<Filter>> {
        let mut v = Vec::new();
        while self.peek()? == b'(' {
            v.push(self.filter(depth + 1)?);
        }
        (!v.is_empty()).then_some(v)
    }

    /// Attribute description or OID with options: ALPHA/DIGIT/'-'/'.'/';'.
    fn word(&mut self) -> String {
        let start = self.pos;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b';')
        {
            self.pos += 1;
        }
        String::from_utf8_lossy(self.s.get(start..self.pos).unwrap_or(&[])).into_owned()
    }

    fn item(&mut self) -> Option<Filter> {
        let attr = self.word();
        if self.peek()? == b':' {
            return self.extensible(attr);
        }
        if attr.is_empty() {
            return None;
        }
        let op = self.peek()?;
        match op {
            b'=' => {
                self.pos += 1;
                let parts = self.value_parts()?;
                match parts.as_slice() {
                    [only] => Some(Filter::Equal(attr, only.clone())),
                    [a, b] if a.is_empty() && b.is_empty() => Some(Filter::Present(attr)),
                    [first, middle @ .., last] => Some(Filter::Substrings {
                        attr,
                        initial: (!first.is_empty()).then(|| first.clone()),
                        any: middle.iter().filter(|m| !m.is_empty()).cloned().collect(),
                        last: (!last.is_empty()).then(|| last.clone()),
                    }),
                    [] => None,
                }
            }
            b'>' | b'<' | b'~' => {
                self.pos += 1;
                self.eat(b'=')?;
                let v = self.value()?;
                Some(match op {
                    b'>' => Filter::GreaterOrEqual(attr, v),
                    b'<' => Filter::LessOrEqual(attr, v),
                    _ => Filter::Approx(attr, v),
                })
            }
            _ => None,
        }
    }

    fn extensible(&mut self, attr: String) -> Option<Filter> {
        let mut dn = false;
        let mut rule = None;
        loop {
            self.eat(b':')?;
            if self.peek()? == b'=' {
                self.pos += 1;
                break;
            }
            let w = self.word();
            if w.eq_ignore_ascii_case("dn") {
                // `:dn` once and before the rule; a rule named "dn" is refused as ambiguous.
                if dn || rule.is_some() {
                    return None;
                }
                dn = true;
            } else if !w.is_empty() && rule.is_none() {
                rule = Some(w);
            } else {
                return None;
            }
        }
        let attr = (!attr.is_empty()).then_some(attr);
        if attr.is_none() && rule.is_none() {
            return None;
        }
        Some(Filter::Extensible {
            rule,
            attr,
            value: self.value()?,
            dn,
        })
    }

    /// A value without wildcards.
    fn value(&mut self) -> Option<Vec<u8>> {
        match self.value_parts()?.as_slice() {
            [only] => Some(only.clone()),
            _ => None,
        }
    }

    /// A value split at unescaped `*`, with `\XX` escapes resolved.
    fn value_parts(&mut self) -> Option<Vec<Vec<u8>>> {
        let mut parts = vec![Vec::new()];
        loop {
            match self.peek()? {
                b')' => return Some(parts),
                b'(' => return None,
                b'*' => {
                    self.pos += 1;
                    parts.push(Vec::new());
                }
                b'\\' => {
                    let hex = self.s.get(self.pos + 1..self.pos + 3)?;
                    let hex = std::str::from_utf8(hex).ok()?;
                    let b = u8::from_str_radix(hex, 16).ok()?;
                    parts.last_mut()?.push(b);
                    self.pos += 3;
                }
                b => {
                    parts.last_mut()?.push(b);
                    self.pos += 1;
                }
            }
        }
    }
}

/// Escapes a value for use inside a filter string (RFC 4515 §3).
pub fn escape(value: &str) -> String {
    let mut s = String::with_capacity(value.len());
    for b in value.bytes() {
        if matches!(b, b'*' | b'(' | b')' | b'\\' | 0) || b >= 0x80 {
            s.push_str(&format!("\\{b:02x}"));
        } else {
            s.push(char::from(b));
        }
    }
    s
}

#[cfg(test)]
mod tests;
