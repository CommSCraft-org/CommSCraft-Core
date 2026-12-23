//! Address book search and distribution list expansion ([MS-DLX] 20250520) from the address
//! book imported from the directory (`commscraft-core-ldap`).
//!
//! - Endpoint [`PATH`] as SfB announces it (`dlxInternal`/`dlxExternal`, observed); POST only,
//!   SOAP 1.1 document/literal with the actions of the WSDL (§3.1.4.1, §3.1.4.2).
//! - Authentication: HTTP Negotiate with Kerberos (RFC 4559), accepted by the adapter as
//!   `HTTP/<host>`; NTLM is not offered (SRV-SR-02). Only principals that may use a SIP address
//!   get answers (the adapter checks); SRV-SR-20.
//! - SearchAbEntry (§3.1.4.2.3): BasicSearch with `Equals`/`BeginsWith`, case and accent
//!   insensitive (§3.1.4.2.3.3), `FromDialPad` mapping (§3.1.4.2.3.6), `MaxResultNum` (default 20;
//!   capped at [`MAX_RESULTS`]: inference), `ReturnList` (missing → `InvalidArgumentError`,
//!   empty → all attributes). ChangeSearch and OrgSearch are not offered yet and answer
//!   `InvalidArgumentError` (open). EntryId is the objectGUID in its registry form, AbEntryHash a
//!   hash of the returned values (§3.1.1: changes when an attribute changes). No photos yet.
//! - ExpandDistributionList (§3.1.4.1): the group is found by its mail address; direct members
//!   only, people as `Users`, groups as `NestedGroups` (the client expands those itself);
//!   more than [`MAX_MEMBERS`] members → `MemberCountLimitExceeded` (§3.1.4.1.4.1 <4>: the
//!   default limit is 100). Disabled accounts are neither found nor listed (inference).
//! - Requests are parsed with the bounded XML reader (no DTD); every value goes out escaped.

use crate::{Request, Response};
use commscraft_core_store::{AddressBook, Person};
use commscraft_xml::{escape, Element, Limits};
use std::collections::HashMap;

pub const PATH: &str = "/groupexpansion/service.svc";
pub const ACTION_SEARCH: &str = "DistributionListExpander/IAddressBook/SearchAbEntry";
pub const ACTION_EXPAND: &str = "DistributionListExpander/ExpandDistributionList";
pub const CONTENT_TYPE: &str = "text/xml; charset=utf-8";
const NS_SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const NS_DLX: &str = "DistributionListExpander";
pub const DEFAULT_RESULTS: usize = 20;
pub const MAX_RESULTS: usize = 100;
pub const MAX_MEMBERS: usize = 100;
const MAX_VALUE: usize = 256;

/// Directory attribute names served (the AD names, §3.1.1), in output order.
const ATTRIBUTES: [&str; 11] = [
    "displayName",
    "givenName",
    "sn",
    "mail",
    "title",
    "department",
    "company",
    "physicalDeliveryOfficeName",
    "telephoneNumber",
    "mobile",
    "msRTCSIP-PrimaryUserAddress",
];

/// One searchable entry: attribute values, their folded forms and the dial pad forms.
#[derive(Debug, Clone)]
struct Item {
    entry_id: String,
    values: Vec<(usize, String)>,
    folded: Vec<(usize, String)>,
    dial: Vec<(usize, String)>,
}

#[derive(Debug, Clone)]
struct Member {
    display_name: Option<String>,
    mail: Option<String>,
    sip: Option<String>,
}

/// The address book prepared for the service; rebuilt after each import.
#[derive(Debug, Clone, Default)]
pub struct Index {
    items: Vec<Item>,
    /// Group mail (lower case) → member DNs.
    groups: HashMap<String, Vec<String>>,
    people_by_dn: HashMap<String, Member>,
    groups_by_dn: HashMap<String, Member>,
}

/// objectGUID (hex of the 16 bytes as stored) in its registry form: the first three fields are
/// little-endian ([MS-DTYP] §2.3.4.2).
fn guid_text(hex: &str) -> String {
    let b: Vec<u8> = (0..hex.len() / 2)
        .filter_map(|i| hex.get(2 * i..2 * i + 2))
        .filter_map(|h| u8::from_str_radix(h, 16).ok())
        .collect();
    let at = |i: usize| b.get(i).copied().unwrap_or(0);
    let h = |idx: &[usize]| {
        idx.iter()
            .map(|&i| format!("{:02x}", at(i)))
            .collect::<String>()
    };
    format!(
        "{}-{}-{}-{}-{}",
        h(&[3, 2, 1, 0]),
        h(&[5, 4]),
        h(&[7, 6]),
        h(&[8, 9]),
        h(&[10, 11, 12, 13, 14, 15])
    )
}

/// Lower case without accents for the common Latin letters (case and accent insensitive
/// comparison, §3.1.4.2.3.3; the folding table is ours: inference).
pub fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().flat_map(char::to_lowercase) {
        let f = match c {
            'à'..='å' | 'ā' | 'ă' | 'ą' | 'ả' | 'ạ' => "a",
            'æ' => "ae",
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
            'ď' | 'đ' | 'ð' => "d",
            'è'..='ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
            'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
            'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => "i",
            'ĵ' => "j",
            'ķ' => "k",
            'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => "l",
            'ñ' | 'ń' | 'ņ' | 'ň' => "n",
            'ò'..='ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => "o",
            'œ' => "oe",
            'ŕ' | 'ŗ' | 'ř' => "r",
            'ś' | 'ŝ' | 'ş' | 'š' => "s",
            'ß' => "ss",
            'ţ' | 'ť' | 'ŧ' => "t",
            'ù'..='ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
            'ŵ' => "w",
            'ý' | 'ÿ' | 'ŷ' => "y",
            'ź' | 'ż' | 'ž' => "z",
            'þ' => "th",
            _ => {
                out.push(c);
                continue;
            }
        };
        out.push_str(f);
    }
    out
}

/// The dial pad form (§3.1.4.2.3.6): punctuation → `*`, letters → their key, digits stay,
/// everything else is dropped.
pub fn dial(s: &str) -> String {
    const STAR: &str = "*.?!,@\u{2019}-_:;()&\"~\u{b9}\u{ba}\u{bf}\u{a1}%\u{a3}$\u{a5}\u{a4}\u{a2}+\u{d7}/\\[]=<>\u{a7}";
    let mut out = String::new();
    for c in fold(s).chars() {
        let d = match c {
            '0'..='9' => c,
            'a'..='c' => '2',
            'd'..='f' => '3',
            'g'..='i' => '4',
            'j'..='l' => '5',
            'm'..='o' => '6',
            'p'..='s' => '7',
            't'..='v' => '8',
            'w'..='z' => '9',
            _ if STAR.contains(c) => '*',
            _ => continue,
        };
        out.push(d);
    }
    out
}

fn person_values(p: &Person) -> [Option<&String>; 11] {
    [
        p.display_name.as_ref(),
        p.given_name.as_ref(),
        p.surname.as_ref(),
        p.mail.as_ref(),
        p.title.as_ref(),
        p.department.as_ref(),
        p.company.as_ref(),
        p.office.as_ref(),
        p.phone.as_ref(),
        p.mobile.as_ref(),
        p.sip.as_ref(),
    ]
}

fn item(entry_id: &str, values: [Option<&String>; 11]) -> Item {
    let values: Vec<(usize, String)> = values
        .into_iter()
        .enumerate()
        .filter_map(|(i, v)| v.map(|v| (i, v.clone())))
        .collect();
    Item {
        entry_id: guid_text(entry_id),
        folded: values.iter().map(|(i, v)| (*i, fold(v))).collect(),
        dial: values.iter().map(|(i, v)| (*i, dial(v))).collect(),
        values,
    }
}

impl Index {
    pub fn build(book: &AddressBook) -> Self {
        let mut ix = Index::default();
        let mut sorted: Vec<(String, Item)> = Vec::new();
        for p in book.people.iter().filter(|p| p.enabled) {
            sorted.push((
                fold(p.display_name.as_deref().unwrap_or("")),
                item(&p.id, person_values(p)),
            ));
            ix.people_by_dn.insert(
                p.dn.to_ascii_lowercase(),
                Member {
                    display_name: p.display_name.clone(),
                    mail: p.mail.clone(),
                    sip: p.sip.clone(),
                },
            );
        }
        for g in &book.groups {
            let name = Some(g.name.clone());
            let mut v: [Option<&String>; 11] = [None; 11];
            v[0] = name.as_ref();
            v[3] = g.mail.as_ref();
            v[10] = g.sip.as_ref();
            sorted.push((fold(&g.name), item(&g.id, v)));
            ix.groups_by_dn.insert(
                g.dn.to_ascii_lowercase(),
                Member {
                    display_name: name,
                    mail: g.mail.clone(),
                    sip: g.sip.clone(),
                },
            );
            if let Some(m) = &g.mail {
                ix.groups.insert(m.to_ascii_lowercase(), g.members.clone());
            }
        }
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        ix.items = sorted.into_iter().map(|(_, i)| i).collect();
        ix
    }
}

fn soap(status: u16, inner: &str) -> Response {
    Response::new(
        status,
        CONTENT_TYPE,
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><s:Envelope xmlns:s=\"{NS_SOAP}\"><s:Body>{inner}</s:Body></s:Envelope>"
        ),
    )
}

/// SOAP 1.1 fault for a request that is not a valid message (SOAP 1.1 §4.4, HTTP 500).
fn client_fault(reason: &str) -> Response {
    soap(
        500,
        &format!(
            "<s:Fault><faultcode>s:Client</faultcode><faultstring>{}</faultstring></s:Fault>",
            escape(reason)
        ),
    )
}

fn search_answer(code: &str, items: &str) -> Response {
    soap(
        200,
        &format!(
            "<SearchAbEntryResponse xmlns=\"{NS_DLX}\"><SearchAbEntryResult><Items>{items}</Items>\
<Metadata><ResponseCode>{code}</ResponseCode></Metadata></SearchAbEntryResult></SearchAbEntryResponse>"
        ),
    )
}

/// The SOAP body's first element in the DLX namespace.
fn body_element(req: &Request) -> Result<Element, Response> {
    let text = std::str::from_utf8(&req.body).map_err(|_| client_fault("not UTF-8"))?;
    let root = commscraft_xml::parse(
        text,
        &Limits {
            max_input: 64 * 1024,
            ..Limits::default()
        },
    )
    .map_err(|_| client_fault("not XML"))?;
    if root.name != "Envelope" || root.namespace.as_deref() != Some(NS_SOAP) {
        return Err(client_fault("not a SOAP 1.1 envelope"));
    }
    let body = root
        .child("Body")
        .filter(|b| b.namespace.as_deref() == Some(NS_SOAP))
        .ok_or_else(|| client_fault("no body"))?;
    let first = body
        .elements()
        .next()
        .filter(|e| e.namespace.as_deref() == Some(NS_DLX))
        .cloned();
    first.ok_or_else(|| client_fault("no DistributionListExpander element"))
}

fn names(list: &str) -> Vec<(usize, String)> {
    list.split(',')
        .map(str::trim)
        .filter_map(|n| {
            ATTRIBUTES
                .iter()
                .position(|a| a.eq_ignore_ascii_case(n))
                .map(|i| (i, n.to_string()))
        })
        .collect()
}

fn entry_hash(values: &[(usize, String)]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    for (i, v) in values {
        h.update(ATTRIBUTES.get(*i).copied().unwrap_or("").as_bytes());
        h.update([0]);
        h.update(v.as_bytes());
        h.update([0]);
    }
    h.finalize()
        .iter()
        .take(16)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn search(req_el: &Element, ix: &Index) -> Response {
    let invalid = || search_answer("InvalidArgumentError", "");
    // Wrapped (WSDL) or bare (examples §4.4–4.6) request.
    let request = if req_el.name == "SearchAbEntry" {
        match req_el.child("AbEntryRequest") {
            Some(r) => r,
            None => return invalid(),
        }
    } else {
        req_el
    };
    let (Some(basic), Some(meta)) = (request.child("BasicSearch"), request.child("Metadata"))
    else {
        return invalid();
    };
    let Some(return_list) = meta.child("ReturnList").map(|r| r.text()) else {
        return invalid();
    };
    let mut wanted = names(&return_list);
    let wants_hash = return_list
        .split(',')
        .any(|n| n.trim().eq_ignore_ascii_case("AbEntryHash"));
    if wanted.is_empty() && !wants_hash {
        wanted = ATTRIBUTES
            .iter()
            .enumerate()
            .map(|(i, a)| (i, a.to_string()))
            .collect();
    }
    let max = match meta.child("MaxResultNum").map(|m| m.text()) {
        Some(t) => match t.trim().parse::<u32>() {
            Ok(n) => usize::try_from(n).unwrap_or(MAX_RESULTS).min(MAX_RESULTS),
            Err(_) => return invalid(),
        },
        None => DEFAULT_RESULTS,
    };
    let from_dial_pad = meta
        .child("FromDialPad")
        .is_some_and(|f| matches!(f.text().trim(), "true" | "1"));
    let value = basic.child("Value").map(|v| v.text()).unwrap_or_default();
    let value = value.trim();
    if value.is_empty() || value.chars().count() > MAX_VALUE {
        return invalid();
    }
    let prefix = match basic
        .child("Verb")
        .map(|v| v.text())
        .as_deref()
        .map(str::trim)
    {
        Some("Equals") => false,
        Some("BeginsWith") => true,
        _ => return invalid(),
    };
    let search_on: Vec<usize> = {
        let l = names(
            &basic
                .child("SearchList")
                .map(|s| s.text())
                .unwrap_or_default(),
        );
        if l.is_empty() {
            (0..ATTRIBUTES.len()).collect()
        } else {
            l.into_iter().map(|(i, _)| i).collect()
        }
    };
    let needle = if from_dial_pad {
        dial(value)
    } else {
        fold(value)
    };
    if needle.is_empty() {
        return invalid();
    }
    let mut out = String::new();
    let mut found = 0;
    for it in &ix.items {
        if found >= max {
            break;
        }
        let forms = if from_dial_pad { &it.dial } else { &it.folded };
        let hit = forms.iter().any(|(i, v)| {
            search_on.contains(i)
                && if prefix {
                    v.starts_with(&needle)
                } else {
                    *v == needle
                }
        });
        if !hit {
            continue;
        }
        found += 1;
        out.push_str("<AbEntry><Attributes>");
        for (i, name) in &wanted {
            if let Some((_, v)) = it.values.iter().find(|(j, _)| j == i) {
                out.push_str(&format!(
                    "<Attribute><Name>{}</Name><Value>{}</Value></Attribute>",
                    escape(name),
                    escape(v)
                ));
            }
        }
        if wants_hash {
            out.push_str(&format!(
                "<Attribute><Name>AbEntryHash</Name><Value>{}</Value></Attribute>",
                entry_hash(&it.values)
            ));
        }
        out.push_str(&format!(
            "</Attributes><EntryId>{}</EntryId><Position>0</Position><SourceNetwork>SameEnterprise</SourceNetwork></AbEntry>",
            it.entry_id
        ));
    }
    if found == 0 {
        search_answer("NoEntryFound", "")
    } else {
        search_answer("Succeeded", &out)
    }
}

fn object_info(m: &Member) -> String {
    let mut s = String::from("<ActiveDirectoryObjectInfo>");
    for (tag, v) in [
        ("displayName", &m.display_name),
        ("mail", &m.mail),
        ("sipUri", &m.sip),
    ] {
        if let Some(v) = v {
            s.push_str(&format!("<{tag}>{}</{tag}>", escape(v)));
        }
    }
    s.push_str("</ActiveDirectoryObjectInfo>");
    s
}

fn expand_answer(status: &str, users: &str, groups: &str) -> Response {
    soap(
        200,
        &format!(
            "<ExpandDistributionListResponse xmlns=\"{NS_DLX}\"><ExpandDistributionListResult>\
<ResponseStatus>{status}</ResponseStatus><Users>{users}</Users><NestedGroups>{groups}</NestedGroups>\
</ExpandDistributionListResult></ExpandDistributionListResponse>"
        ),
    )
}

fn expand(req_el: &Element, ix: &Index) -> Response {
    if req_el.name != "ExpandDistributionList"
        || req_el.children_named("groupMailAddress").count() != 1
    {
        return expand_answer("Invalid", "", "");
    }
    let addr = req_el
        .child("groupMailAddress")
        .map(|a| a.text())
        .unwrap_or_default();
    let addr = addr
        .trim()
        .trim_start_matches("mailto:")
        .trim_start_matches("sip:");
    if addr.is_empty() || addr.len() > MAX_VALUE || !addr.contains('@') {
        return expand_answer("Invalid", "", "");
    }
    let Some(members) = ix.groups.get(&addr.to_ascii_lowercase()) else {
        return expand_answer("NotFound", "", "");
    };
    let mut users = Vec::new();
    let mut groups = Vec::new();
    for dn in members {
        let key = dn.to_ascii_lowercase();
        if let Some(p) = ix.people_by_dn.get(&key) {
            users.push(object_info(p));
        } else if let Some(g) = ix.groups_by_dn.get(&key) {
            groups.push(object_info(g));
        }
    }
    if users.len() + groups.len() > MAX_MEMBERS {
        return expand_answer("MemberCountLimitExceeded", "", "");
    }
    expand_answer("Success", &users.concat(), &groups.concat())
}

/// Is this request for the service?
pub fn is_service(req: &Request) -> bool {
    req.path.eq_ignore_ascii_case(PATH)
}

/// Method and action check, then the Negotiate token for the adapter to accept.
pub fn begin(req: &Request) -> Result<Vec<u8>, Response> {
    accepts(req)?;
    crate::negotiate_token(req)
}

/// The request is one the service takes (method, SOAPAction), before any authentication.
pub fn accepts(req: &Request) -> Result<(), Response> {
    if req.method != "POST" {
        let mut r = Response::new(405, "text/plain", Vec::new());
        r.headers.push(("allow", "POST".into()));
        return Err(r);
    }
    let action = req
        .header("soapaction")
        .map(|a| a.trim().trim_matches('"'))
        .unwrap_or_default();
    if action != ACTION_SEARCH && action != ACTION_EXPAND {
        return Err(client_fault("unknown SOAPAction"));
    }
    Ok(())
}

/// Answers an authenticated request (the adapter has accepted the token and checked that the
/// principal may use a SIP address).
pub fn handle(req: &Request, ix: &Index) -> Response {
    let action = req
        .header("soapaction")
        .map(|a| a.trim().trim_matches('"'))
        .unwrap_or_default();
    let el = match body_element(req) {
        Ok(e) => e,
        Err(r) => return r,
    };
    match action {
        ACTION_SEARCH => search(&el, ix),
        ACTION_EXPAND => expand(&el, ix),
        _ => client_fault("unknown SOAPAction"),
    }
}

#[cfg(test)]
mod tests;
