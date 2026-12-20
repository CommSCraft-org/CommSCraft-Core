//! The roaming contact list: groups and contacts kept by the server for each user
//! ([MS-SIP] 20170601 §3.7, pp. 41–45; formats §2.2.4, pp. 17–19; schema §9, pp. 80–86;
//! examples §4.6–§4.9, pp. 60–64).
//!
//! Observed on the wire (Skype for Business lab): the list comes without a namespace, with
//! `deltaNum` and `ucsMode="disabled"` (the list is kept by the server, not in Exchange), and a
//! new user's list holds the default group `1` named `~`.
//!
//! Inference where MS-SIP names no response code: a stale `deltaNum` gets 409, a duplicate group
//! name or a non-empty group to delete 409, an unknown contact or group 404, the default group
//! or a full list 403.
//!
//! Notifications: the first document of a subscription is the full list; after a change every
//! contact list dialog of the user gets a `contactDelta` with that one change (§3.7.5.2; the
//! schema's delta is a choice of one element, §9.1, p. 83).

use super::*;

pub const EVENT_CONTACTS: &str = "vnd-microsoft-roaming-contacts";
pub const CT_CONTACTS: &str = "application/vnd-microsoft-roaming-contacts+xml";
/// `Content-Type` of the SERVICE (§4.6, p. 60), compared in lower case.
pub const CT_SOAP: &str = "application/soap+xml";
const NS_SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const NS_WINRTC: &str = "http://schemas.microsoft.com/winrtc/2002/11/sip";
/// Group IDs 1–63 (§3.7.4.4, p. 44); 1 is the default group.
const MAX_GROUP: u32 = 63;
const DEFAULT_GROUP: u32 = 1;
/// Names at most 256 bytes, external URIs and extensions at most 1024 (§9.1, pp. 81–82).
const MAX_NAME: usize = 256;
const MAX_EXTERNAL: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Group {
    name: String,
    external: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    name: String,
    groups: BTreeSet<u32>,
    subscribed: bool,
    external: String,
    /// The `contactExtension` element as written by the client (≤ 1024 bytes).
    extension: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct Book {
    delta: u64,
    groups: BTreeMap<u32, Group>,
    contacts: BTreeMap<String, Entry>,
}

impl Default for Book {
    fn default() -> Self {
        let mut groups = BTreeMap::new();
        groups.insert(
            DEFAULT_GROUP,
            Group {
                name: "~".into(),
                external: String::new(),
            },
        );
        Self {
            delta: 0,
            groups,
            contacts: BTreeMap::new(),
        }
    }
}

fn group_xml(tag: &str, id: u32, g: &Group) -> String {
    format!(
        "<{tag} id=\"{id}\" name=\"{}\" externalURI=\"{}\"/>",
        escape(&g.name),
        escape(&g.external)
    )
}

fn contact_xml(tag: &str, uri: &str, c: &Entry) -> String {
    let groups: Vec<String> = c.groups.iter().map(u32::to_string).collect();
    let head = format!(
        "<{tag} uri=\"{}\" name=\"{}\" groups=\"{}\" subscribed=\"{}\" externalURI=\"{}\"",
        escape(uri.trim_start_matches("sip:")),
        escape(&c.name),
        groups.join(" "),
        c.subscribed,
        escape(&c.external)
    );
    match &c.extension {
        Some(x) => format!("{head}><contactExtension>{x}</contactExtension></{tag}>"),
        None => format!("{head}/>"),
    }
}

impl Book {
    fn full(&self) -> String {
        let mut b = format!(
            "<contactList deltaNum=\"{}\" ucsMode=\"disabled\">",
            self.delta
        );
        for (id, g) in &self.groups {
            b.push_str(&group_xml("group", *id, g));
        }
        for (uri, c) in &self.contacts {
            b.push_str(&contact_xml("contact", uri, c));
        }
        b.push_str("</contactList>");
        b
    }
}

fn text_of(e: &Element, name: &str) -> Option<String> {
    e.child(name).map(|c| c.text().trim().to_string())
}

fn checked_name(s: &str) -> Option<String> {
    (s.len() <= MAX_NAME && !s.chars().any(char::is_control)).then(|| s.to_string())
}

type EditResult =
    Result<(Option<(&'static str, String)>, Vec<Notify>), (u16, Refusal, Option<String>)>;

impl Presence {
    /// SERVICE with a SOAP contact list change (§3.7.4.3, §3.7.4.4).
    pub(crate) fn edit_contacts(&mut self, doc: &Element, ep: &Endpoint<'_>) -> EditResult {
        let bad = || (400, Refusal::BadDocument, None);
        if doc.name != "Envelope" || doc.namespace.as_deref() != Some(NS_SOAP) {
            return Err(bad());
        }
        let body = doc.child("Body").ok_or_else(bad)?;
        let mut ops = body.elements();
        let op = ops.next().ok_or_else(bad)?;
        if ops.next().is_some() || op.namespace.as_deref() != Some(NS_WINRTC) {
            return Err(bad());
        }
        let delta: u64 = text_of(op, "deltaNum")
            .and_then(|v| v.parse().ok())
            .ok_or_else(bad)?;
        let max_contacts = self.cfg.max_contacts;
        let book = self.books.entry(ep.aor.to_string()).or_default();
        if delta != book.delta {
            return Err((409, Refusal::Conflict, None));
        }
        let external = |e: &Element| -> Result<String, (u16, Refusal, Option<String>)> {
            let x = text_of(e, "externalURI").unwrap_or_default();
            if x.len() > MAX_EXTERNAL {
                return Err(bad());
            }
            Ok(x)
        };
        let group_id = |e: &Element| -> Result<u32, (u16, Refusal, Option<String>)> {
            text_of(e, "groupID")
                .and_then(|v| v.parse().ok())
                .filter(|g| (1..=MAX_GROUP).contains(g))
                .ok_or_else(bad)
        };
        let mut reply = None;
        let change = match op.name.as_str() {
            "setContact" => {
                let uri = text_of(op, "URI")
                    .and_then(|u| normalise_aor(&u))
                    .filter(|u| u.contains('@'))
                    .ok_or_else(bad)?;
                let name = checked_name(&text_of(op, "displayName").unwrap_or_default())
                    .ok_or_else(bad)?;
                let mut groups = BTreeSet::new();
                for g in text_of(op, "groups").unwrap_or_default().split_whitespace() {
                    let id: u32 = g.parse().map_err(|_| bad())?;
                    if !book.groups.contains_key(&id) {
                        return Err(bad());
                    }
                    groups.insert(id);
                }
                // "Every contact belongs to group #1 by default" (§3.7.4.4).
                if groups.is_empty() {
                    groups.insert(DEFAULT_GROUP);
                }
                let subscribed =
                    !matches!(text_of(op, "subscribed").as_deref(), Some("false" | "0"));
                let extension = match op.child("contactExtension") {
                    Some(x) => {
                        let mut s = String::new();
                        for c in x.elements() {
                            s.push_str(&xml::write(c).ok_or_else(bad)?);
                        }
                        if s.len() > MAX_EXTERNAL {
                            return Err(bad());
                        }
                        Some(s)
                    }
                    None => None,
                };
                let entry = Entry {
                    name,
                    groups,
                    subscribed,
                    external: external(op)?,
                    extension,
                };
                let added = !book.contacts.contains_key(&uri);
                if added && book.contacts.len() >= max_contacts {
                    return Err((403, Refusal::TooLarge, None));
                }
                let x = contact_xml(
                    if added {
                        "addedContact"
                    } else {
                        "modifiedContact"
                    },
                    &uri,
                    &entry,
                );
                book.contacts.insert(uri, entry);
                x
            }
            "deleteContact" => {
                let uri = text_of(op, "URI")
                    .and_then(|u| normalise_aor(&u))
                    .ok_or_else(bad)?;
                if book.contacts.remove(&uri).is_none() {
                    return Err((404, Refusal::BadDocument, None));
                }
                format!(
                    "<deletedContact uri=\"{}\"/>",
                    escape(uri.trim_start_matches("sip:"))
                )
            }
            "addGroup" | "modifyGroup" => {
                let name = text_of(op, "name")
                    .and_then(|n| checked_name(&n))
                    .filter(|n| !n.trim().is_empty())
                    .ok_or_else(bad)?;
                let g = Group {
                    name,
                    external: external(op)?,
                };
                let id = if op.name == "addGroup" {
                    (2..=MAX_GROUP)
                        .find(|i| !book.groups.contains_key(i))
                        .ok_or((403, Refusal::TooLarge, None))?
                } else {
                    let id = group_id(op)?;
                    if !book.groups.contains_key(&id) {
                        return Err((404, Refusal::BadDocument, None));
                    }
                    id
                };
                // "A group is uniquely identified by its name" (§3.7.1).
                if book
                    .groups
                    .iter()
                    .any(|(i, x)| *i != id && x.name == g.name)
                {
                    return Err((409, Refusal::Conflict, None));
                }
                let tag = if op.name == "addGroup" {
                    // The 200 can carry the new group's ID (§4.8, p. 63).
                    reply = Some((
                        CT_SOAP_REPLY,
                        format!(
                            "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"{NS_SOAP}\"><SOAP-ENV:Body><m:addGroup xmlns:m=\"{NS_WINRTC}\"><m:groupID>{id}</m:groupID></m:addGroup></SOAP-ENV:Body></SOAP-ENV:Envelope>"
                        ),
                    ));
                    "addedGroup"
                } else {
                    "modifiedGroup"
                };
                let x = group_xml(tag, id, &g);
                book.groups.insert(id, g);
                x
            }
            "deleteGroup" => {
                let id = group_id(op)?;
                // The default group "MUST NOT be created or deleted by the user" (§3.7.4.4).
                if id == DEFAULT_GROUP {
                    return Err((403, Refusal::Forbidden, None));
                }
                if !book.groups.contains_key(&id) {
                    return Err((404, Refusal::BadDocument, None));
                }
                // Contacts must be removed from the group first (§3.7.4.4).
                if book.contacts.values().any(|c| c.groups.contains(&id)) {
                    return Err((409, Refusal::Conflict, None));
                }
                book.groups.remove(&id);
                format!("<deletedGroup id=\"{id}\"/>")
            }
            _ => return Err(bad()),
        };
        let prev = book.delta;
        book.delta = book.delta.saturating_add(1);
        let body = format!(
            "<contactDelta deltaNum=\"{}\" prevDeltaNum=\"{prev}\">{change}</contactDelta>",
            book.delta
        );
        let ids: Vec<u64> = self
            .dialogs
            .of_user(ep.aor)
            .filter(|(_, d)| matches!(d.kind, Kind::Contacts))
            .map(|(id, _)| id)
            .collect();
        let notifies = self.send_all(&ids, EVENT_CONTACTS, CT_CONTACTS, &body);
        Ok((reply, notifies))
    }

    /// SUBSCRIBE for the own contact list (§3.7.4.1): 200 with the full list.
    pub(crate) fn contacts_subscribe(
        &mut self,
        req: &Message,
        ep: &Endpoint<'_>,
        existing: Option<u64>,
        expires: u64,
        now: u64,
        rng: &mut dyn Random,
    ) -> (Message, Vec<Notify>, Option<Refusal>) {
        // Request-URI, To and From are the user's own (§3.7.4.1, note on p. 43).
        let to = req.to().ok().flatten().and_then(|t| normalise_aor(&t.uri));
        if to.as_deref() != Some(ep.aor) {
            return (
                Self::reply(req, 403, "Forbidden", rng),
                Vec::new(),
                Some(Refusal::NotSelf),
            );
        }
        let id = if expires == 0 {
            if let Some(id) = existing {
                self.dialogs.remove(&id);
            }
            None
        } else if let Some(id) = existing {
            self.dialogs.update(&id, |d| {
                d.expires_at = now.saturating_add(expires);
            });
            Some(id)
        } else {
            self.new_dialog(req, ep, Kind::Contacts, expires, now, rng)
        };
        let tag = match id.and_then(|i| self.dialogs.get(&i)) {
            Some(d) => d.local_tag.clone(),
            None => req
                .to()
                .ok()
                .flatten()
                .and_then(|t| t.param("tag").map(str::to_string))
                .unwrap_or_else(|| format!("{:08X}{:08X}", rng.next_u32(), rng.next_u32())),
        };
        let mut m = self.ok_with_tag(req, &tag, EVENT_CONTACTS, expires);
        m.push_header("Content-Type", CT_CONTACTS);
        m.body = self
            .books
            .entry(ep.aor.to_string())
            .or_default()
            .full()
            .into_bytes();
        (m, Vec::new(), None)
    }
}

/// The addGroup answer is SOAP as well (§4.8, p. 63).
const CT_SOAP_REPLY: &str = "application/SOAP+xml";
