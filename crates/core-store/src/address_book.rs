//! The address book imported from the directory: people and distribution groups with the
//! attributes DLX ([MS-DLX]) and ABS ([MS-ABS]) answer with. An import replaces the whole book in
//! one transaction, so readers never see half an import.

use crate::{sip_ok, to_i64, to_u64, Backend, Error, Store};

/// Bounds of one import (SRV-SR-05/07).
pub const MAX_PEOPLE: usize = 500_000;
pub const MAX_GROUPS: usize = 100_000;
pub const MAX_GROUP_MEMBERS: usize = 100_000;
const MAX_DN: usize = 1024;
const MAX_TEXT: usize = 256;

/// A person (user object) of the directory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Person {
    /// objectGUID as 32 lower-case hex digits: stable across renames.
    pub id: String,
    pub dn: String,
    /// Kerberos principal `account@REALM`.
    pub principal: Option<String>,
    pub sip: Option<String>,
    pub display_name: Option<String>,
    pub given_name: Option<String>,
    pub surname: Option<String>,
    pub mail: Option<String>,
    pub title: Option<String>,
    pub department: Option<String>,
    pub company: Option<String>,
    pub office: Option<String>,
    pub phone: Option<String>,
    pub mobile: Option<String>,
    /// The account is not disabled in the directory.
    pub enabled: bool,
}

/// A group of the directory with the DNs of its direct members (people or groups).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Group {
    pub id: String,
    pub dn: String,
    pub name: String,
    pub mail: Option<String>,
    pub sip: Option<String>,
    pub members: Vec<String>,
}

/// One complete import.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AddressBook {
    /// Unix time of the import.
    pub imported: u64,
    pub people: Vec<Person>,
    pub groups: Vec<Group>,
}

fn id_ok(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn text_ok(t: &str, max: usize) -> bool {
    !t.is_empty() && t.len() <= max && !t.chars().any(char::is_control)
}

fn opt_ok(t: Option<&String>) -> bool {
    t.is_none_or(|t| text_ok(t, MAX_TEXT))
}

/// Checks an address book before it is stored.
pub fn check_address_book(b: &AddressBook) -> Result<(), Error> {
    if b.people.len() > MAX_PEOPLE || b.groups.len() > MAX_GROUPS {
        return Err(Error::Invalid("address book size"));
    }
    if i64::try_from(b.imported).is_err() {
        return Err(Error::Invalid("imported"));
    }
    for p in &b.people {
        let ok = id_ok(&p.id)
            && text_ok(&p.dn, MAX_DN)
            && p.sip.as_deref().is_none_or(sip_ok)
            && [
                p.principal.as_ref(),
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
            ]
            .into_iter()
            .all(opt_ok);
        if !ok {
            return Err(Error::Invalid("person"));
        }
    }
    for g in &b.groups {
        let ok = id_ok(&g.id)
            && text_ok(&g.dn, MAX_DN)
            && text_ok(&g.name, MAX_TEXT)
            && opt_ok(g.mail.as_ref())
            && g.sip.as_deref().is_none_or(sip_ok)
            && g.members.len() <= MAX_GROUP_MEMBERS
            && g.members.iter().all(|m| text_ok(m, MAX_DN));
        if !ok {
            return Err(Error::Invalid("group"));
        }
    }
    Ok(())
}

const PEOPLE_COLUMNS: &str = "id, dn, principal, sip, display_name, given_name, surname, mail, \
     title, department, company, office, phone, mobile, enabled";

impl Store {
    /// Replaces the address book with `b` in one transaction.
    pub async fn replace_address_book(&self, b: &AddressBook) -> Result<(), Error> {
        check_address_book(b)?;
        let imported = to_i64(b.imported);
        match &self.backend {
            Backend::Sqlite(_) => {
                let mut c = self.sqlite()?;
                let tx = c.transaction()?;
                tx.execute_batch(
                    "DELETE FROM ab_members; DELETE FROM ab_groups; DELETE FROM ab_people;
                     DELETE FROM ab_meta;",
                )?;
                {
                    let mut st = tx.prepare(&format!(
                        "INSERT INTO ab_people ({PEOPLE_COLUMNS}) VALUES \
                         (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)"
                    ))?;
                    for p in &b.people {
                        st.execute(rusqlite::params![
                            p.id,
                            p.dn,
                            p.principal,
                            p.sip,
                            p.display_name,
                            p.given_name,
                            p.surname,
                            p.mail,
                            p.title,
                            p.department,
                            p.company,
                            p.office,
                            p.phone,
                            p.mobile,
                            p.enabled
                        ])?;
                    }
                    let mut gs = tx.prepare(
                        "INSERT INTO ab_groups (id, dn, name, mail, sip) VALUES (?1, ?2, ?3, ?4, ?5)",
                    )?;
                    let mut ms = tx.prepare(
                        "INSERT OR IGNORE INTO ab_members (group_id, member_dn) VALUES (?1, ?2)",
                    )?;
                    for g in &b.groups {
                        gs.execute(rusqlite::params![g.id, g.dn, g.name, g.mail, g.sip])?;
                        for m in &g.members {
                            ms.execute(rusqlite::params![g.id, m])?;
                        }
                    }
                }
                tx.execute("INSERT INTO ab_meta (imported) VALUES (?1)", [imported])?;
                tx.commit()?;
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    let mut c = self.pg().await?;
                    let tx = c.transaction().await?;
                    tx.batch_execute(
                        "DELETE FROM ab_members; DELETE FROM ab_groups; DELETE FROM ab_people;
                     DELETE FROM ab_meta;",
                    )
                    .await?;
                    let col = |f: fn(&super::Person) -> Option<String>| -> Vec<Option<String>> {
                        b.people.iter().map(f).collect()
                    };
                    let ids: Vec<String> = b.people.iter().map(|p| p.id.clone()).collect();
                    let dns: Vec<String> = b.people.iter().map(|p| p.dn.clone()).collect();
                    let enabled: Vec<bool> = b.people.iter().map(|p| p.enabled).collect();
                    let cols = [
                        col(|p| p.principal.clone()),
                        col(|p| p.sip.clone()),
                        col(|p| p.display_name.clone()),
                        col(|p| p.given_name.clone()),
                        col(|p| p.surname.clone()),
                        col(|p| p.mail.clone()),
                        col(|p| p.title.clone()),
                        col(|p| p.department.clone()),
                        col(|p| p.company.clone()),
                        col(|p| p.office.clone()),
                        col(|p| p.phone.clone()),
                        col(|p| p.mobile.clone()),
                    ];
                    let [c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14] = &cols;
                    tx.execute(
                        &format!(
                            "INSERT INTO ab_people ({PEOPLE_COLUMNS}) SELECT * FROM unnest(\
                         $1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], \
                         $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], \
                         $12::text[], $13::text[], $14::text[], $15::bool[])"
                        ),
                        &[
                            &ids, &dns, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14,
                            &enabled,
                        ],
                    )
                    .await?;
                    let gid: Vec<String> = b.groups.iter().map(|g| g.id.clone()).collect();
                    let gdn: Vec<String> = b.groups.iter().map(|g| g.dn.clone()).collect();
                    let gname: Vec<String> = b.groups.iter().map(|g| g.name.clone()).collect();
                    let gmail: Vec<Option<String>> =
                        b.groups.iter().map(|g| g.mail.clone()).collect();
                    let gsip: Vec<Option<String>> =
                        b.groups.iter().map(|g| g.sip.clone()).collect();
                    tx.execute(
                        "INSERT INTO ab_groups (id, dn, name, mail, sip) SELECT * FROM \
                     unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[])",
                        &[&gid, &gdn, &gname, &gmail, &gsip],
                    )
                    .await?;
                    let (mg, mdn): (Vec<String>, Vec<String>) = b
                        .groups
                        .iter()
                        .flat_map(|g| g.members.iter().map(|m| (g.id.clone(), m.clone())))
                        .unzip();
                    tx.execute(
                        "INSERT INTO ab_members (group_id, member_dn) SELECT * FROM \
                     unnest($1::text[], $2::text[]) ON CONFLICT DO NOTHING",
                        &[&mg, &mdn],
                    )
                    .await?;
                    tx.execute("INSERT INTO ab_meta (imported) VALUES ($1)", &[&imported])
                        .await?;
                    tx.commit().await?;
                    Ok(())
                })
                .await?;
            }
        }
        Ok(())
    }

    /// The stored address book (empty before the first import).
    pub async fn address_book(&self) -> Result<AddressBook, Error> {
        let people_sql = format!("SELECT {PEOPLE_COLUMNS} FROM ab_people ORDER BY id");
        let groups_sql = "SELECT id, dn, name, mail, sip FROM ab_groups ORDER BY id";
        let members_sql = "SELECT group_id, member_dn FROM ab_members ORDER BY group_id, member_dn";
        let meta_sql = "SELECT coalesce(max(imported), 0) FROM ab_meta";
        let (imported, people, mut groups, members) = match &self.backend {
            Backend::Sqlite(_) => {
                let c = self.sqlite()?;
                let imported: i64 = c.query_row(meta_sql, [], |r| r.get(0))?;
                let mut st = c.prepare(&people_sql)?;
                let people = st
                    .query_map([], |r| {
                        Ok(Person {
                            id: r.get(0)?,
                            dn: r.get(1)?,
                            principal: r.get(2)?,
                            sip: r.get(3)?,
                            display_name: r.get(4)?,
                            given_name: r.get(5)?,
                            surname: r.get(6)?,
                            mail: r.get(7)?,
                            title: r.get(8)?,
                            department: r.get(9)?,
                            company: r.get(10)?,
                            office: r.get(11)?,
                            phone: r.get(12)?,
                            mobile: r.get(13)?,
                            enabled: r.get(14)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut st = c.prepare(groups_sql)?;
                let groups = st
                    .query_map([], |r| {
                        Ok(Group {
                            id: r.get(0)?,
                            dn: r.get(1)?,
                            name: r.get(2)?,
                            mail: r.get(3)?,
                            sip: r.get(4)?,
                            members: Vec::new(),
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut st = c.prepare(members_sql)?;
                let members = st
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                (imported, people, groups, members)
            }
            Backend::Postgres(_) => {
                self.retry(|| async {
                    let c = self.pg().await?;
                    let imported: i64 = c.query_one(meta_sql, &[]).await?.get(0);
                    let people = c
                        .query(&people_sql, &[])
                        .await?
                        .iter()
                        .map(|r| Person {
                            id: r.get(0),
                            dn: r.get(1),
                            principal: r.get(2),
                            sip: r.get(3),
                            display_name: r.get(4),
                            given_name: r.get(5),
                            surname: r.get(6),
                            mail: r.get(7),
                            title: r.get(8),
                            department: r.get(9),
                            company: r.get(10),
                            office: r.get(11),
                            phone: r.get(12),
                            mobile: r.get(13),
                            enabled: r.get(14),
                        })
                        .collect();
                    let groups = c
                        .query(groups_sql, &[])
                        .await?
                        .iter()
                        .map(|r| Group {
                            id: r.get(0),
                            dn: r.get(1),
                            name: r.get(2),
                            mail: r.get(3),
                            sip: r.get(4),
                            members: Vec::new(),
                        })
                        .collect();
                    let members = c
                        .query(members_sql, &[])
                        .await?
                        .iter()
                        .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
                        .collect();
                    Ok((imported, people, groups, members))
                })
                .await?
            }
        };
        // Both lists are sorted by group id: attach members in one pass.
        let mut it = members.into_iter().peekable();
        for g in &mut groups {
            while let Some((gid, _)) = it.peek() {
                match gid.as_str().cmp(g.id.as_str()) {
                    std::cmp::Ordering::Less => {
                        it.next();
                    }
                    std::cmp::Ordering::Equal => {
                        if let Some((_, dn)) = it.next() {
                            g.members.push(dn);
                        }
                    }
                    std::cmp::Ordering::Greater => break,
                }
            }
        }
        Ok(AddressBook {
            imported: to_u64(imported),
            people,
            groups,
        })
    }
}
