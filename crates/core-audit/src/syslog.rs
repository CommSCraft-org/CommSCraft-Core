//! Syslog messages of the log lines for a SIEM (SRV-SR-64), sans I/O: the format of
//! [RFC 5424] §6 and the octet-counting frame of [RFC 5425] §4.3 (TLS transport, port 6514).
//!
//! A message is `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID - MSG` ([RFC 5424] §6, p. 8):
//! - PRI = facility × 8 + severity (§6.2.1, p. 9–11);
//! - TIMESTAMP in UTC with milliseconds, `2026-12-28T17:00:00.123Z` (§6.2.3, p. 12–13);
//! - HOSTNAME, APP-NAME, PROCID and MSGID printable US-ASCII without spaces, at most 255, 48,
//!   128 and 32 characters (§6, p. 9; §6.2.4–6.2.7); the MSGID is the line's type;
//! - no structured data (`-`, §6.3);
//! - MSG the sealed JSON line as it is, without a BOM (`MSG-ANY`, §6.4, p. 19): the SIEM gets
//!   the same bytes as the journal, so the hash chain verifies on either copy.
//!
//! The frame is `MSG-LEN SP SYSLOG-MSG` with MSG-LEN the decimal octet count ([RFC 5425] §4.3,
//! p. 9). (All documented; the mapping of the line types to severities is our own choice.)

/// Facilities an operator may choose ([RFC 5424] §6.2.1, table 1, p. 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facility(u8);

impl Facility {
    /// By name: `daemon` (3), `auth` (4), `authpriv` (10), `audit` (13, "log audit"),
    /// `local0` … `local7` (16 … 23).
    pub fn from_name(name: &str) -> Option<Facility> {
        let code = match name {
            "daemon" => 3,
            "auth" => 4,
            "authpriv" => 10,
            "audit" => 13,
            _ => {
                let n: u8 = name.strip_prefix("local")?.parse().ok()?;
                if name.len() != 6 || n > 7 {
                    return None;
                }
                16 + n
            }
        };
        Some(Facility(code))
    }

    pub fn code(self) -> u8 {
        self.0
    }
}

/// The severity of a line type ([RFC 5424] §6.2.1, table 2, p. 11): `fatal` critical (2),
/// `warn` warning (4), `audit` notice (5), anything else informational (6).
pub fn severity(kind: &str) -> u8 {
    match kind {
        "fatal" => 2,
        "warn" => 4,
        "audit" => 5,
        _ => 6,
    }
}

/// A header field: printable US-ASCII (33 … 126) and 1 … `max` characters, else `None`.
fn field(s: &str, max: usize) -> Option<&str> {
    (!s.is_empty() && s.len() <= max && s.bytes().all(|b| (33..=126).contains(&b))).then_some(s)
}

/// The fixed part of every message from this program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    facility: Facility,
    hostname: String,
    app_name: String,
    procid: String,
}

impl Header {
    /// Checked: `None` if a field is not printable US-ASCII or too long.
    pub fn new(facility: Facility, hostname: &str, app_name: &str, procid: u32) -> Option<Header> {
        Some(Header {
            facility,
            hostname: field(hostname, 255)?.to_string(),
            app_name: field(app_name, 48)?.to_string(),
            procid: procid.to_string(),
        })
    }

    /// One framed message: `MSG-LEN SP SYSLOG-MSG`. A `kind` that is no valid MSGID becomes `-`
    /// (the NILVALUE); `unix_millis` is the time of the line.
    pub fn frame(&self, kind: &str, unix_millis: u64, msg: &str) -> Vec<u8> {
        let mut out = Vec::new();
        self.frame_into(&mut out, kind, unix_millis, msg);
        out
    }

    /// [`Header::frame`] appended to `out`.
    pub fn frame_into(&self, out: &mut Vec<u8>, kind: &str, unix_millis: u64, msg: &str) {
        let pri = u16::from(self.facility.code()) * 8 + u16::from(severity(kind));
        let msgid = field(kind, 32).unwrap_or("-");
        let head = format!(
            "<{pri}>1 {} {} {} {} {msgid} - ",
            timestamp(unix_millis),
            self.hostname,
            self.app_name,
            self.procid
        );
        let len = head.len().saturating_add(msg.len());
        out.extend_from_slice(format!("{len} ").as_bytes());
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(msg.as_bytes());
    }
}

/// RFC 3339 UTC time with milliseconds ([RFC 5424] §6.2.3), from Unix milliseconds. Days to
/// the civil date by H. Hinnant's `civil_from_days` (proleptic Gregorian calendar, recomputed
/// against known dates in the tests); times past year 9999 are given as 9999-12-31T23:59:59.999Z.
pub fn timestamp(unix_millis: u64) -> String {
    const MAX: u64 = 253_402_300_799_999; // 9999-12-31T23:59:59.999Z
    let t = unix_millis.min(MAX);
    let (secs, ms) = (t / 1000, t % 1000);
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (h, m, s) = (rem / 3600, rem % 3600 / 60, rem % 60);
    // Days since 0000-03-01 (era arithmetic on non-negative numbers only).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}.{ms:03}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_rfc_3339_utc() {
        // Recomputed with `date -u -d @SECONDS`.
        assert_eq!(timestamp(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(timestamp(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(timestamp(1_798_477_200_123), "2026-12-28T17:00:00.123Z");
        assert_eq!(timestamp(4_107_542_399_999), "2100-02-28T23:59:59.999Z");
        assert_eq!(timestamp(u64::MAX), "9999-12-31T23:59:59.999Z");
    }

    #[test]
    fn a_message_is_framed_as_the_rfcs_say() {
        let h = Header::new(
            Facility::from_name("audit").unwrap(),
            "pool01.example.test",
            "commscraft-core",
            42,
        )
        .unwrap();
        let line = r#"{"ts":1798477200,"type":"audit","event":"sign-in","seq":7,"chain":"ab"}"#;
        let f = String::from_utf8(h.frame("audit", 1_798_477_200_123, line)).unwrap();
        // 13 × 8 + 5 = 109.
        let msg = format!(
            "<109>1 2026-12-28T17:00:00.123Z pool01.example.test commscraft-core 42 audit - {line}"
        );
        assert_eq!(f, format!("{} {msg}", msg.len()));
        // Severities: fatal 2, warn 4, info 6, with local0 (16).
        let h = Header::new(Facility::from_name("local0").unwrap(), "h", "a", 1).unwrap();
        for (kind, pri) in [("fatal", "<130>"), ("warn", "<132>"), ("info", "<134>")] {
            let f = String::from_utf8(h.frame(kind, 0, "{}")).unwrap();
            assert!(f.split_once(' ').unwrap().1.starts_with(pri), "{f}");
        }
        // A type that is no MSGID: NILVALUE; the length counts octets, not characters.
        let f = h.frame("a type", 0, "ä");
        let s = String::from_utf8(f).unwrap();
        let (len, rest) = s.split_once(' ').unwrap();
        assert_eq!(len.parse::<usize>().unwrap(), rest.len());
        assert!(rest.contains(" 1 - - ä"), "{rest}");
    }

    #[test]
    fn header_fields_and_facilities_are_checked() {
        let f = Facility::from_name("local7").unwrap();
        assert_eq!(f.code(), 23);
        for bad in ["local8", "local", "local01", "kern", "LOCAL0", ""] {
            assert!(Facility::from_name(bad).is_none(), "{bad}");
        }
        assert!(Header::new(f, "has space", "a", 1).is_none());
        assert!(Header::new(f, "", "a", 1).is_none());
        assert!(Header::new(f, "h", &"a".repeat(49), 1).is_none());
        assert!(Header::new(f, &"h".repeat(256), "a", 1).is_none());
        assert!(Header::new(f, "hö", "a", 1).is_none());
        assert!(Header::new(f, &"h".repeat(255), &"a".repeat(48), u32::MAX).is_some());
    }
}
