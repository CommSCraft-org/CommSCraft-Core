//! The directory import: people and groups from Microsoft AD or Samba AD into an
//! [`AddressBook`]. Only attributes both implement are needed: objectGUID, sAMAccountName,
//! userAccountControl, member (with ranged retrieval, [MS-ADTS] §3.1.1.3.1.3.3, which Samba
//! implements as well); the SIP address comes from a configurable attribute, so the SfB schema
//! (`msRTCSIP-PrimaryUserAddress`) is optional. Nested groups are kept as member DNs and
//! resolved by the services, not with the AD-only LDAP_MATCHING_RULE_IN_CHAIN.

use crate::client::{Connection, Error};
use crate::proto::{Entry, Filter};
use commscraft_core_store::{sip_ok, AddressBook, Group, Person, MAX_GROUP_MEMBERS};

/// Further range requests of one attribute before the import is given up.
const MAX_RANGE_STEPS: usize = 1000;

/// What to import and how to map it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub base: String,
    pub user_filter: Filter,
    pub group_filter: Filter,
    /// Attribute with the SIP address (`sip:` prefix optional), e.g. `msRTCSIP-PrimaryUserAddress`,
    /// `mail` or `sAMAccountName` (the last with `sip_domain`).
    pub sip_attribute: String,
    /// Domain for values without `@`.
    pub sip_domain: Option<String>,
    /// Only addresses in these SIP domains are taken.
    pub domains: Vec<String>,
    /// Kerberos realm of the accounts (`sAMAccountName@REALM`).
    pub realm: String,
    pub page_size: i32,
    pub max_people: usize,
    pub max_groups: usize,
}

const PERSON_TEXT: [&str; 10] = [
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
];

/// objectGUID (16 bytes) as lower-case hex.
fn guid(e: &Entry) -> Option<String> {
    let v = e.values("objectGUID")?.first()?;
    (v.len() == 16).then(|| v.iter().map(|b| format!("{b:02x}")).collect())
}

/// Text attribute, trimmed, without control characters, at most 256 bytes.
fn text(e: &Entry, name: &str) -> Option<String> {
    let t = e.text(name)?.trim();
    (!t.is_empty() && t.len() <= 256 && !t.chars().any(char::is_control)).then(|| t.to_string())
}

/// The SIP address from the configured attribute, normalised; `None` if outside the domains.
pub fn sip_address(value: &str, s: &Settings) -> Option<String> {
    let v = value.trim().to_ascii_lowercase();
    let v = v.strip_prefix("sip:").unwrap_or(&v);
    let addr = if v.contains('@') {
        format!("sip:{v}")
    } else {
        format!("sip:{v}@{}", s.sip_domain.as_deref()?.to_ascii_lowercase())
    };
    let domain = addr.rsplit_once('@')?.1;
    (sip_ok(&addr) && s.domains.iter().any(|d| d.eq_ignore_ascii_case(domain))).then_some(addr)
}

/// Maps a user entry; `None` if it lacks an objectGUID.
pub fn person(e: &Entry, s: &Settings) -> Option<Person> {
    let id = guid(e)?;
    let [display_name, given_name, surname, mail, title, department, company, office, phone, mobile] =
        PERSON_TEXT.map(|a| text(e, a));
    // userAccountControl bit ACCOUNTDISABLE (0x2), [MS-ADTS] §2.2.16; absent means enabled.
    let uac: i64 = e
        .text("userAccountControl")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let principal = text(e, "sAMAccountName")
        .filter(|a| !a.contains(['@', '/', '\\']))
        .map(|a| format!("{a}@{}", s.realm));
    Some(Person {
        id,
        dn: e.dn.clone(),
        principal,
        sip: e.text(&s.sip_attribute).and_then(|v| sip_address(v, s)),
        display_name,
        given_name,
        surname,
        mail,
        title,
        department,
        company,
        office,
        phone,
        mobile,
        enabled: uac & 0x2 == 0,
    })
}

/// The `member` values of an entry and, for a ranged answer that is not the last, the first
/// index of the next range (`member;range=0-1499` → 1500; `member;range=1500-*` → none).
pub fn members(e: &Entry) -> (Vec<String>, Option<usize>) {
    let mut out = Vec::new();
    let mut next = None;
    for (name, vals) in &e.attrs {
        let lower = name.to_ascii_lowercase();
        let ranged = lower.strip_prefix("member;range=");
        if lower != "member" && ranged.is_none() {
            continue;
        }
        out.extend(
            vals.iter()
                .filter_map(|v| String::from_utf8(v.clone()).ok()),
        );
        if let Some((_, end)) = ranged.and_then(|r| r.split_once('-')) {
            if end != "*" {
                next = end.parse::<usize>().ok().and_then(|n| n.checked_add(1));
            }
        }
    }
    (out, next)
}

fn group_head(e: &Entry, s: &Settings) -> Option<Group> {
    let id = guid(e)?;
    let name = text(e, "displayName").or_else(|| text(e, "cn"))?;
    Some(Group {
        id,
        dn: e.dn.clone(),
        name,
        mail: text(e, "mail"),
        sip: e.text(&s.sip_attribute).and_then(|v| sip_address(v, s)),
        members: Vec::new(),
    })
}

/// Reads people and groups over an authenticated connection.
pub async fn run(c: &mut Connection, s: &Settings, now: u64) -> Result<AddressBook, Error> {
    let mut attrs: Vec<&str> = vec![
        "objectGUID",
        "sAMAccountName",
        "userAccountControl",
        s.sip_attribute.as_str(),
    ];
    attrs.extend(PERSON_TEXT);
    let mut people = Vec::new();
    c.search_paged(
        &s.base,
        &s.user_filter,
        &attrs,
        s.page_size,
        s.max_people,
        |e| {
            if let Some(p) = person(&e, s) {
                people.push(p);
            }
            Ok(())
        },
    )
    .await?;

    let group_attrs = [
        "objectGUID",
        "cn",
        "displayName",
        "mail",
        "member",
        s.sip_attribute.as_str(),
    ];
    let mut groups: Vec<(Group, Option<usize>)> = Vec::new();
    c.search_paged(
        &s.base,
        &s.group_filter,
        &group_attrs,
        s.page_size,
        s.max_groups,
        |e| {
            if let Some(mut g) = group_head(&e, s) {
                let (m, next) = members(&e);
                g.members = m;
                groups.push((g, next));
            }
            Ok(())
        },
    )
    .await?;

    // Ranged retrieval of large groups ([MS-ADTS] §3.1.1.3.1.3.3).
    for (g, next) in &mut groups {
        let mut steps = 0;
        while let Some(start) = *next {
            steps += 1;
            if steps > MAX_RANGE_STEPS || g.members.len() > MAX_GROUP_MEMBERS {
                return Err(Error::Limit("group members"));
            }
            let attr = format!("member;range={start}-*");
            let Some(e) = c.read(&g.dn, &[attr.as_str()]).await? else {
                break;
            };
            let (m, n) = members(&e);
            if m.is_empty() {
                break;
            }
            g.members.extend(m);
            *next = n;
        }
        if g.members.len() > MAX_GROUP_MEMBERS {
            return Err(Error::Limit("group members"));
        }
    }
    Ok(AddressBook {
        imported: now,
        people,
        groups: groups.into_iter().map(|(g, _)| g).collect(),
    })
}
