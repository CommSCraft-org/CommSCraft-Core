//! multipart/alternative for the IM MCU (sans-I/O): picks one body part a participant
//! accepts ([MS-CONFIM] 20250520 §3.3.2.5.1, p. 24; RFC 2046 §5.1.1 syntax, §5.1.4
//! alternative). Parts use the binary transfer encoding only ([MS-CONFIM] §3.3.1.4.1, p. 22).
//!
//! Security by design: the boundary and the number of parts are bounded, nothing is decoded,
//! a malformed body yields no part (the participant then gets a 415, fail closed).

/// Most parts read from one body (design).
const MAX_PARTS: usize = 16;

/// The media type of a Content-Type value, lower case, without parameters.
pub fn media_type(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// The `boundary` parameter of a Content-Type value (RFC 2046 §5.1.1: 1–70 characters).
fn boundary(content_type: &str) -> Option<String> {
    content_type.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        if !k.trim().eq_ignore_ascii_case("boundary") {
            return None;
        }
        let v = v.trim().trim_matches('"');
        (!v.is_empty() && v.len() <= 70).then(|| v.to_string())
    })
}

/// The first part (in order, RFC 2046 §5.1.4 puts the preferred last, but every part is a
/// full alternative) whose type `accepts` takes: its Content-Type value and its content.
pub fn pick(
    content_type: &str,
    body: &[u8],
    accepts: impl Fn(&str) -> bool,
) -> Option<(String, Vec<u8>)> {
    let b = boundary(content_type)?;
    let text = std::str::from_utf8(body).ok()?;
    let delim = format!("--{b}");
    let mut parts = text.split(delim.as_str());
    // Preamble before the first delimiter.
    parts.next()?;
    for (i, part) in parts.enumerate() {
        if i >= MAX_PARTS || part.starts_with("--") {
            break;
        }
        let part = part
            .strip_prefix("\r\n")
            .or_else(|| part.strip_prefix('\n'))?;
        let (head, content) = part
            .split_once("\r\n\r\n")
            .or_else(|| part.split_once("\n\n"))?;
        let mut ctype = "text/plain".to_string();
        for line in head.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("Content-Type") {
                    ctype = v.to_string();
                } else if k.eq_ignore_ascii_case("Content-Transfer-Encoding")
                    && !v.eq_ignore_ascii_case("binary")
                {
                    return None;
                }
            }
        }
        if accepts(&media_type(&ctype)) {
            let content = content
                .strip_suffix("\r\n")
                .or_else(|| content.strip_suffix('\n'))
                .unwrap_or(content);
            return Some((ctype, content.as_bytes().to_vec()));
        }
    }
    None
}

/// Every part of a multipart body (at most `MAX_PARTS`): its Content-Type value and content.
/// Parts with a transfer encoding other than 7bit, 8bit or binary (RFC 2045 §6.1: the
/// identity encodings) are left out; nothing is decoded.
pub fn parts(content_type: &str, body: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let (Some(b), Ok(text)) = (boundary(content_type), std::str::from_utf8(body)) else {
        return out;
    };
    let delim = format!("--{b}");
    let mut it = text.split(delim.as_str());
    if it.next().is_none() {
        return out;
    }
    for (i, part) in it.enumerate() {
        if i >= MAX_PARTS || part.starts_with("--") {
            break;
        }
        let Some(part) = part
            .strip_prefix("\r\n")
            .or_else(|| part.strip_prefix('\n'))
        else {
            break;
        };
        let Some((head, content)) = part
            .split_once("\r\n\r\n")
            .or_else(|| part.split_once("\n\n"))
        else {
            break;
        };
        let mut ctype = "text/plain".to_string();
        let mut identity = true;
        for line in head.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let (k, v) = (k.trim(), v.trim());
                if k.eq_ignore_ascii_case("Content-Type") {
                    ctype = v.to_string();
                } else if k.eq_ignore_ascii_case("Content-Transfer-Encoding") {
                    identity = ["7bit", "8bit", "binary"]
                        .iter()
                        .any(|e| v.eq_ignore_ascii_case(e));
                }
            }
        }
        if identity {
            let content = content
                .strip_suffix("\r\n")
                .or_else(|| content.strip_suffix('\n'))
                .unwrap_or(content);
            out.push((ctype, content.as_bytes().to_vec()));
        }
    }
    out
}
