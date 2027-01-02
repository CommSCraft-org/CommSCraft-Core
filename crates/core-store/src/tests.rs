#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;

fn user(sip: &str, principal: &str) -> User {
    User {
        sip: sip.into(),
        principal: principal.into(),
        enabled: true,
        updated: 1_800_000_000,
    }
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn users_are_stored_replaced_and_deleted() {
    block_on(async {
        let s = Store::open_sqlite(Path::new(":memory:")).unwrap();
        assert_eq!(s.kind(), "sqlite");
        assert_eq!(s.schema_version().await.unwrap(), SCHEMA_VERSION);
        s.put_user(&user("sip:bob@example.org", "bob@EXAMPLE.ORG"))
            .await
            .unwrap();
        s.put_user(&user("sip:alice@example.org", "alice@EXAMPLE.ORG"))
            .await
            .unwrap();
        let mut changed = user("sip:bob@example.org", "robert@EXAMPLE.ORG");
        changed.enabled = false;
        s.put_user(&changed).await.unwrap();
        let all = s.users().await.unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].sip, "sip:alice@example.org");
        assert_eq!(all[1], changed);
        assert!(s.delete_user("sip:bob@example.org").await.unwrap());
        assert!(!s.delete_user("sip:bob@example.org").await.unwrap());
        assert_eq!(s.users().await.unwrap().len(), 1);
    });
}

/// SRV-SR-34: every change of the users raises the directory's revision in its transaction; a
/// refused change and a delete of nobody leave it; users and revision are read together.
#[test]
fn user_changes_raise_the_directory_revision() {
    block_on(async {
        let s = Store::open_sqlite(Path::new(":memory:")).unwrap();
        assert_eq!(s.directory_revision().await.unwrap(), 0);
        s.put_user(&user("sip:a@example.org", "a@EXAMPLE.ORG"))
            .await
            .unwrap();
        let mut off = user("sip:a@example.org", "a@EXAMPLE.ORG");
        off.enabled = false;
        s.put_user(&off).await.unwrap();
        assert_eq!(s.directory_revision().await.unwrap(), 2);
        assert!(s
            .put_user(&user("sip:a b@example.org", "a@R"))
            .await
            .is_err());
        assert!(!s.delete_user("sip:nobody@example.org").await.unwrap());
        assert_eq!(s.directory_revision().await.unwrap(), 2);
        assert_eq!(s.users_at().await.unwrap(), (vec![off], 2));
        assert!(s.delete_user("sip:a@example.org").await.unwrap());
        assert_eq!(s.users_at().await.unwrap(), (Vec::new(), 3));
    });
}

/// SRV-SR-67: a revocation of an address's certificates is kept with its latest time, never
/// moved back, forgotten once no certificate can be that old, and raises the revision.
#[test]
fn certificate_revocations_keep_the_latest_time() {
    block_on(async {
        let s = Store::open_sqlite(Path::new(":memory:")).unwrap();
        assert!(s.certificate_revocations().await.unwrap().is_empty());
        s.revoke_certificates("sip:a@example.org", 2_000, 0)
            .await
            .unwrap();
        s.revoke_certificates("sip:a@example.org", 1_000, 0)
            .await
            .unwrap();
        s.revoke_certificates("sip:b@example.org", 1_500, 0)
            .await
            .unwrap();
        assert_eq!(
            s.certificate_revocations().await.unwrap(),
            vec![
                ("sip:a@example.org".to_string(), 2_000),
                ("sip:b@example.org".to_string(), 1_500)
            ]
        );
        assert_eq!(s.directory_revision().await.unwrap(), 3);
        // b's revocation is older than any certificate can be: forgotten.
        s.revoke_certificates("sip:a@example.org", 3_000, 1_600)
            .await
            .unwrap();
        assert_eq!(
            s.certificate_revocations().await.unwrap(),
            vec![("sip:a@example.org".to_string(), 3_000)]
        );
        for bad in [
            "alice@example.org",
            "sip:A@example.org",
            "sip:a b@example.org",
        ] {
            assert!(s.revoke_certificates(bad, 1, 0).await.is_err(), "{bad}");
        }
        assert_eq!(s.directory_revision().await.unwrap(), 4);
    });
}

#[test]
fn a_reopened_database_keeps_data_and_schema() {
    let dir = std::env::temp_dir().join(format!("core-store-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.db");
    block_on(async {
        let s = Store::open_sqlite(&path).unwrap();
        s.put_user(&user("sip:a@example.org", "a@EXAMPLE.ORG"))
            .await
            .unwrap();
    });
    block_on(async {
        let s = Store::open_sqlite(&path).unwrap();
        assert_eq!(s.users().await.unwrap().len(), 1);
        assert_eq!(s.schema_version().await.unwrap(), SCHEMA_VERSION);
    });
    // A newer schema than known stops the start.
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute("INSERT INTO schema_version (version) VALUES (99)", [])
            .unwrap();
    }
    assert!(matches!(
        Store::open_sqlite(&path),
        Err(Error::NewerSchema(99))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hostile_values_are_refused_and_stay_data() {
    block_on(async {
        let s = Store::open_sqlite(Path::new(":memory:")).unwrap();
        for (sip, principal) in [
            ("alice@example.org", "a@R"),
            ("sip:Alice@example.org", "a@R"),
            ("sip:a@b@example.org", "a@R"),
            ("sip:a@example.org;x", "a@R"),
            ("sip:@example.org", "a@R"),
            ("sip:a@example.org", "a"),
            ("sip:a@example.org", "a@"),
            ("sip:a@example.org", "a b@R"),
            ("sip:a@example.org", "a@R@S"),
            ("sip:a@example.org", "sip:a@example.org"),
            ("sip:a@example.org", "SIP:a@R"),
        ] {
            assert!(
                s.put_user(&user(sip, principal)).await.is_err(),
                "{sip} {principal}"
            );
        }
        let long = format!("sip:{}@example.org", "a".repeat(300));
        assert!(s.put_user(&user(&long, "a@R")).await.is_err());
        // SQL in a value is only a value (parameterised statements).
        assert!(!s.delete_user("x' OR '1'='1").await.unwrap());
        s.put_user(&user("sip:a@example.org", "a@R")).await.unwrap();
        assert!(!s.delete_user("sip:a@example.org' OR '1'='1").await.unwrap());
        assert_eq!(s.users().await.unwrap().len(), 1);
    });
}

#[test]
fn postgres_over_tcp_needs_a_ca() {
    let r = block_on(Store::connect_postgres(
        "host=127.0.0.1 user=x dbname=y",
        PgTls::default(),
    ));
    assert!(matches!(r, Err(Error::Tls(_))));
}

/// No password is stored in the configuration: a connection string with one is refused
/// before any connection is made.
#[test]
fn a_password_in_the_connection_string_is_refused() {
    let r = block_on(Store::connect_postgres(
        "host=/run/postgresql user=x dbname=y password=secret",
        PgTls::default(),
    ));
    assert!(matches!(r, Err(Error::Invalid(_))));
}

/// A client certificate that cannot be read stops the start; a usable one is taken.
#[test]
fn the_client_certificate_is_loaded_or_refused() {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../apps/commscraft-core/src/testdata");
    let (ca, cert, key) = (
        dir.join("cluster-ca.pem"),
        dir.join("cluster-fe01.pem"),
        dir.join("cluster-fe01-key.pem"),
    );
    assert!(client_tls(&ca, Some((&cert, &key))).is_ok());
    assert!(client_tls(&ca, None).is_ok());
    assert!(matches!(
        client_tls(&ca, Some((&cert, &dir.join("missing.key")))),
        Err(Error::Tls(_))
    ));
    assert!(matches!(
        client_tls(&ca, Some((&ca.with_file_name("missing.pem"), &key))),
        Err(Error::Tls(_))
    ));
}

/// TLS settings for the tests against a real database: the CA and, if both are given, the
/// client certificate and key (certificate authentication).
fn pg_tls<'a>(ca: Option<&'a str>, cert: Option<&'a str>, key: Option<&'a str>) -> PgTls<'a> {
    PgTls {
        ca: ca.map(Path::new),
        client: cert.zip(key).map(|(c, k)| (Path::new(c), Path::new(k))),
    }
}

/// Runs only with `COMMSCRAFT_TEST_POSTGRES` (a conninfo string of a throwaway database) and,
/// for TCP, `COMMSCRAFT_TEST_POSTGRES_CA` (plus `_CERT` and `_KEY` for certificate
/// authentication); drops the tables it creates.
#[test]
fn postgres_when_available() {
    let Ok(conninfo) = std::env::var("COMMSCRAFT_TEST_POSTGRES") else {
        return;
    };
    let ca = std::env::var("COMMSCRAFT_TEST_POSTGRES_CA").ok();
    let cert = std::env::var("COMMSCRAFT_TEST_POSTGRES_CERT").ok();
    let key = std::env::var("COMMSCRAFT_TEST_POSTGRES_KEY").ok();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let s = Store::connect_postgres(
                &conninfo,
                pg_tls(ca.as_deref(), cert.as_deref(), key.as_deref()),
            )
            .await
            .unwrap();
            assert_eq!(s.kind(), "postgresql");
            assert_eq!(s.schema_version().await.unwrap(), SCHEMA_VERSION);
            // A second connection finds the schema in place.
            let s2 = Store::connect_postgres(
                &conninfo,
                pg_tls(ca.as_deref(), cert.as_deref(), key.as_deref()),
            )
            .await
            .unwrap();
            s.put_user(&user("sip:a@example.org", "a@R")).await.unwrap();
            let mut b = user("sip:a@example.org", "b@R");
            b.enabled = false;
            s2.put_user(&b).await.unwrap();
            assert_eq!(s.users().await.unwrap(), vec![b.clone()]);
            // SRV-SR-34: both writes raised the revision; the snapshot pairs them.
            let (users, rev) = s2.users_at().await.unwrap();
            assert_eq!(users, vec![b]);
            assert_eq!(s.directory_revision().await.unwrap(), rev);
            assert!(!s.delete_user("sip:a@example.org' OR '1'='1").await.unwrap());
            assert!(s.delete_user("sip:a@example.org").await.unwrap());
            // SRV-SR-67: the latest revocation wins across nodes and raises the revision.
            let rev = s.directory_revision().await.unwrap();
            s.revoke_certificates("sip:a@example.org", 2_000, 0)
                .await
                .unwrap();
            s2.revoke_certificates("sip:a@example.org", 1_000, 0)
                .await
                .unwrap();
            assert_eq!(
                s2.certificate_revocations().await.unwrap(),
                vec![("sip:a@example.org".to_string(), 2_000)]
            );
            assert_eq!(s.directory_revision().await.unwrap(), rev + 2);
            s.revoke_certificates("sip:b@example.org", 3_000, 2_500)
                .await
                .unwrap();
            assert_eq!(
                s.certificate_revocations().await.unwrap(),
                vec![("sip:b@example.org".to_string(), 3_000)]
            );
            // SRV-SR-43: one claim per proof across connections (nodes), concurrently too.
            let id: [u8; 32] = std::array::from_fn(|i| (i as u8) ^ (std::process::id() as u8));
            let now = 1_900_000_000 + u64::from(std::process::id() % 1000);
            let (x, y) = tokio::join!(
                s.claim_proof(&id, now + 65, now),
                s2.claim_proof(&id, now + 65, now)
            );
            assert_eq!(
                u8::from(x.unwrap()) + u8::from(y.unwrap()),
                1,
                "exactly one node takes the proof"
            );
            s.purge_proofs(now + 66).await.unwrap();
            assert!(s2.claim_proof(&id, now + 200, now + 100).await.unwrap());
            let book = AddressBook {
                imported: 7,
                people: vec![person('a', "Alice")],
                groups: vec![Group {
                    id: "c".repeat(32),
                    dn: "CN=Team,DC=example,DC=org".into(),
                    name: "Team".into(),
                    mail: None,
                    sip: None,
                    members: vec!["CN=Alice,CN=Users,DC=example,DC=org".into()],
                }],
            };
            s.replace_address_book(&book).await.unwrap();
            assert_eq!(s2.address_book().await.unwrap(), book);
            meetings_round_trip(&s, &s2).await;
            chat_round_trip(&s, &s2).await;
            s.pg()
                .await
                .unwrap()
                .batch_execute(
                    "DROP TABLE chat_messages; DROP TABLE chat_room_users; DROP TABLE chat_rooms; \
                     DROP TABLE meeting_views; DROP TABLE meeting_users; DROP TABLE meetings; \
                     DROP TABLE ab_members; DROP TABLE ab_groups; DROP TABLE ab_people; \
                     DROP TABLE ab_meta; DROP TABLE sip_users; DROP TABLE directory_revision; \
                     DROP TABLE certificate_revocations; \
                     DROP TABLE schema_version;",
                )
                .await
                .unwrap();
        });
}

fn person(id: char, name: &str) -> Person {
    Person {
        id: id.to_string().repeat(32),
        dn: format!("CN={name},CN=Users,DC=example,DC=org"),
        principal: Some(format!("{}@EXAMPLE.ORG", name.to_lowercase())),
        sip: Some(format!("sip:{}@example.org", name.to_lowercase())),
        display_name: Some(name.into()),
        mail: Some(format!("{}@example.org", name.to_lowercase())),
        enabled: true,
        ..Person::default()
    }
}

#[test]
fn the_address_book_is_replaced_as_a_whole() {
    block_on(async {
        let s = Store::open_sqlite(Path::new(":memory:")).unwrap();
        assert_eq!(s.address_book().await.unwrap(), AddressBook::default());
        let first = AddressBook {
            imported: 1_800_000_000,
            people: vec![person('a', "Alice"), person('b', "Bob")],
            groups: vec![Group {
                id: "c".repeat(32),
                dn: "CN=Team,DC=example,DC=org".into(),
                name: "Team".into(),
                mail: Some("team@example.org".into()),
                sip: None,
                members: vec![
                    "CN=Alice,CN=Users,DC=example,DC=org".into(),
                    "CN=Bob,CN=Users,DC=example,DC=org".into(),
                ],
            }],
        };
        s.replace_address_book(&first).await.unwrap();
        assert_eq!(s.address_book().await.unwrap(), first);
        let second = AddressBook {
            imported: 1_800_000_100,
            people: vec![person('b', "Bob")],
            groups: vec![],
        };
        s.replace_address_book(&second).await.unwrap();
        assert_eq!(s.address_book().await.unwrap(), second);
    });
}

#[test]
fn bad_address_book_entries_are_refused() {
    block_on(async {
        let s = Store::open_sqlite(Path::new(":memory:")).unwrap();
        let mut p = person('a', "Alice");
        p.id = "not-a-guid".into();
        let b = AddressBook {
            imported: 1,
            people: vec![p],
            groups: vec![],
        };
        assert!(s.replace_address_book(&b).await.is_err());
        let mut p = person('a', "Alice");
        p.display_name = Some("bad\u{7}".into());
        let b = AddressBook {
            imported: 1,
            people: vec![p],
            groups: vec![],
        };
        assert!(s.replace_address_book(&b).await.is_err());
        let mut p = person('a', "Alice");
        p.sip = Some("sip:Alice@example.org".into());
        let b = AddressBook {
            imported: 1,
            people: vec![p],
            groups: vec![],
        };
        assert!(s.replace_address_book(&b).await.is_err());
        // Nothing was stored.
        assert_eq!(s.address_book().await.unwrap(), AddressBook::default());
    });
}

/// Runs only with `COMMSCRAFT_TEST_POSTGRES_HA_PRIMARY` and `…_STANDBY` (conninfo strings of
/// a throwaway primary and its streaming hot standby, e.g. from `tools/pg-ha.sh up`). Fails the
/// primary over to the standby with SQL alone: the old primary is fenced (read-only, sessions
/// ended), the standby promoted. The store, given both hosts, must end up on the new primary
/// by itself and find what it wrote before.
#[test]
fn postgres_failover_when_available() {
    let (Ok(primary), Ok(standby)) = (
        std::env::var("COMMSCRAFT_TEST_POSTGRES_HA_PRIMARY"),
        std::env::var("COMMSCRAFT_TEST_POSTGRES_HA_STANDBY"),
    ) else {
        return;
    };
    let host = |c: &str| {
        c.split_whitespace()
            .find_map(|kv| kv.strip_prefix("host="))
            .unwrap()
            .to_string()
    };
    // The standby first: the store must skip it while it is read-only.
    let both = format!(
        "host={},{} user=postgres dbname=postgres",
        host(&standby),
        host(&primary)
    );
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let admin = |c: String| async move {
                let (client, conn) = tokio_postgres::connect(&c, tokio_postgres::NoTls)
                    .await
                    .unwrap();
                tokio::spawn(conn);
                client
            };
            let (a, b) = (admin(primary.clone()).await, admin(standby.clone()).await);
            let s = Store::connect_postgres(&both, PgTls::default())
                .await
                .unwrap();
            s.put_user(&user("sip:before@example.org", "before@R"))
                .await
                .unwrap();
            // The standby has replayed the write.
            let mut seen = false;
            for _ in 0..100 {
                let q = b
                    .query_opt(
                        "SELECT 1 FROM sip_users WHERE sip = 'sip:before@example.org'",
                        &[],
                    )
                    .await;
                if matches!(q, Ok(Some(_))) {
                    seen = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            assert!(seen, "the standby did not replay the write");
            // Failover: fence the old primary, promote the standby.
            for sql in [
                "ALTER SYSTEM SET default_transaction_read_only = on",
                "SELECT pg_reload_conf()",
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                 WHERE pid <> pg_backend_pid() AND backend_type = 'client backend'",
            ] {
                a.batch_execute(sql).await.unwrap();
            }
            let promoted: bool = b
                .query_one("SELECT pg_promote(true, 30)", &[])
                .await
                .unwrap()
                .get(0);
            assert!(promoted);
            // The store's connection is gone: the next write reconnects, passes over the
            // fenced node and lands on the new primary.
            s.put_user(&user("sip:after@example.org", "after@R"))
                .await
                .unwrap();
            let sips: Vec<String> = s
                .users()
                .await
                .unwrap()
                .into_iter()
                .map(|u| u.sip)
                .collect();
            assert_eq!(sips, ["sip:after@example.org", "sip:before@example.org"]);
            let on_b: i64 = b
                .query_one("SELECT count(*) FROM sip_users", &[])
                .await
                .unwrap()
                .get(0);
            assert_eq!(on_b, 2);
            // A fenced node alone is refused (no writes to a read-only server).
            let fenced = format!("host={} user=postgres dbname=postgres", host(&primary));
            assert!(Store::connect_postgres(&fenced, PgTls::default())
                .await
                .is_err());
            b.batch_execute(
                "DROP TABLE ab_members; DROP TABLE ab_groups; DROP TABLE ab_people; \
                 DROP TABLE ab_meta; DROP TABLE sip_users; DROP TABLE directory_revision; \
                     DROP TABLE schema_version;",
            )
            .await
            .unwrap();
        });
}

fn meeting(organizer: &str, id: &str) -> Meeting {
    Meeting {
        organizer: organizer.into(),
        conference_id: id.into(),
        uri_id: "0123456789ABCDEF0123456789ABCDEF".into(),
        is_static: false,
        version: 1,
        created: 1_800_000_000,
        updated: 1_800_000_000,
        activated: None,
        expiry: Some(1_800_086_400),
        subject: Some("Weekly <sync> & review".into()),
        admission: "closedAuthenticated".into(),
        autopromote: 0x8000,
        locked: true,
        users: vec![
            ("sip:bob@example.org".into(), true),
            ("sip:carol@example.org".into(), false),
        ],
        views: vec![
            ("chat".into(), None),
            (
                "data-conf".into(),
                Some("<settings xmlns=\"urn:x\"><a>1</a></settings>".into()),
            ),
        ],
        roaming: Some("<AnyOrganizerXml xmlns=\"urn:y\"/>".into()),
        notification: None,
    }
}

/// Insert, replace over the expected version, mark activated, read back with the children in
/// order, delete with cascade (both backends).
async fn meetings_round_trip(s: &Store, s2: &Store) {
    let a = meeting("sip:alice@example.org", "TPDD8VYG");
    let mut b = meeting("sip:alice@example.org", "SDFBSD12");
    b.uri_id = "FEDCBA9876543210FEDCBA9876543210".into();
    b.users.clear();
    assert!(s.insert_meeting(&a).await.unwrap());
    assert!(s.insert_meeting(&b).await.unwrap());
    // The Conference-Id is taken (whatever its case).
    let mut dup = a.clone();
    dup.conference_id = "tpdd8vyg".into();
    assert!(!s2.insert_meeting(&dup).await.unwrap());
    let mut a2 = a.clone();
    a2.version = 2;
    a2.subject = None;
    a2.users.reverse();
    // Only over the version the writer saw.
    assert!(!s2.replace_meeting(&a2, 2).await.unwrap());
    assert!(s2.replace_meeting(&a2, 1).await.unwrap());
    assert!(!s.replace_meeting(&a2, 1).await.unwrap());
    assert!(!s
        .set_meeting_activated(&a.organizer, &a.conference_id, 1, 9)
        .await
        .unwrap());
    assert!(s
        .set_meeting_activated(&a.organizer, &a.conference_id, 2, 1_800_000_100)
        .await
        .unwrap());
    a2.activated = Some(1_800_000_100);
    // Sorted by conference key: sdfbsd12 before tpdd8vyg.
    assert_eq!(s.meetings().await.unwrap(), vec![b.clone(), a2]);
    // The key ignores case.
    assert!(s
        .delete_meeting("sip:alice@example.org", "tpdd8vyg")
        .await
        .unwrap());
    assert!(!s
        .delete_meeting("sip:alice@example.org", "TPDD8VYG")
        .await
        .unwrap());
    assert_eq!(s.meetings().await.unwrap(), vec![b]);
    assert!(s
        .delete_meeting("sip:alice@example.org", "SDFBSD12")
        .await
        .unwrap());
    assert!(s.meetings().await.unwrap().is_empty());
}

#[test]
fn meetings_are_stored_replaced_and_deleted() {
    block_on(async {
        let s = Store::open_sqlite(Path::new(":memory:")).unwrap();
        meetings_round_trip(&s, &s).await;
        // No child rows are left behind (cascade).
        let c = s.sqlite().unwrap();
        let left: i64 = c
            .query_row(
                "SELECT (SELECT count(*) FROM meeting_users) + (SELECT count(*) FROM meeting_views)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(left, 0);
    });
}

#[test]
fn bad_meetings_are_refused() {
    let good = meeting("sip:alice@example.org", "TPDD8VYG");
    assert!(check_meeting(&good).is_ok());
    type Spoil = Box<dyn Fn(&mut Meeting)>;
    let bad: Vec<Spoil> = vec![
        Box::new(|m| m.organizer = "sip:Alice@example.org".into()),
        Box::new(|m| m.conference_id = "short".into()),
        Box::new(|m| m.conference_id = "TPDD8VYG'--".into()),
        Box::new(|m| m.uri_id = "0123".into()),
        Box::new(|m| m.uri_id = "Z".repeat(32)),
        Box::new(|m| m.version = 0),
        Box::new(|m| m.created = u64::MAX),
        Box::new(|m| m.expiry = None),
        Box::new(|m| m.is_static = true),
        Box::new(|m| m.subject = Some(String::new())),
        Box::new(|m| m.subject = Some("a\u{7}b".into())),
        Box::new(|m| m.subject = Some("x".repeat(257))),
        Box::new(|m| m.admission = "anonymous".into()),
        Box::new(|m| m.users.push(("sip:bob@example.org".into(), false))),
        Box::new(|m| m.users.push(("sip:alice@example.org".into(), false))),
        Box::new(|m| m.users.push(("tel:+491234".into(), false))),
        Box::new(|m| m.views.push(("chat".into(), None))),
        Box::new(|m| m.views.push(("a v".into(), None))),
        Box::new(|m| m.views.push(("x".into(), Some("no xml".into())))),
        Box::new(|m| {
            m.views
                .push(("y".into(), Some(format!("<a>{}</a>", "b".repeat(4096)))))
        }),
        Box::new(|m| m.roaming = Some(format!("<a>{}</a>", "b".repeat(8192)))),
        Box::new(|m| m.notification = Some(String::new())),
    ];
    for (i, f) in bad.iter().enumerate() {
        let mut m = good.clone();
        f(&mut m);
        assert!(check_meeting(&m).is_err(), "case {i}");
    }
    let mut stat = good.clone();
    stat.is_static = true;
    stat.expiry = None;
    assert!(check_meeting(&stat).is_ok());
    let mut many = good;
    many.users = (0..251)
        .map(|i| (format!("sip:u{i}@example.org"), false))
        .collect();
    assert!(check_meeting(&many).is_err());
}

const ROOM: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

fn room(guid: &str, name: &str) -> Room {
    Room {
        guid: guid.into(),
        domain: "example.org".into(),
        name: name.into(),
        description: "for the team".into(),
        behavior: "NORMAL".into(),
        open: false,
        disabled: false,
        created: 1_800_000_000,
        updated: 1_800_000_000,
        members: vec!["sip:bob@example.org".into(), "sip:carol@example.org".into()],
        managers: vec!["sip:alice@example.org".into()],
        presenters: Vec::new(),
        last_chat_id: 0,
    }
}

fn chat(id: u64, at: u64, text: &str) -> Chat {
    Chat {
        room: ROOM.into(),
        chat_id: id,
        author: "sip:alice@example.org".into(),
        author_name: "Alice".into(),
        at,
        alert: id == 2,
        text: text.into(),
    }
}

/// Rooms with users, names unique per domain, sealed chats, the last per room, retention,
/// delete with cascade (both backends).
async fn chat_round_trip(s: &Store, s2: &Store) {
    let key = ChatKey::from_bytes(&[7u8; 32]).unwrap();
    let a = room(ROOM, "Team");
    assert!(s.put_room(&a).await.unwrap());
    // The name is taken in the domain, whatever its case; another domain may use it.
    let mut b = room("11111111-2222-3333-4444-555555555555", " team ");
    assert!(!s2.put_room(&b).await.unwrap());
    b.domain = "other.example".into();
    assert!(s2.put_room(&b).await.unwrap());
    // Changed: users replaced.
    let mut a2 = a.clone();
    a2.members = vec!["sip:dave@example.org".into()];
    a2.behavior = "AUDITORIUM".into();
    a2.updated += 5;
    assert!(s.put_room(&a2).await.unwrap());
    for (id, at) in [(1, 100), (2, 200), (3, 300)] {
        assert!(s
            .insert_chat(&chat(id, at, &format!("Grüße <{id}> & ' --")), &key)
            .await
            .unwrap());
    }
    assert!(!s2.insert_chat(&chat(3, 301, "again"), &key).await.unwrap());
    let rooms = s2.rooms().await.unwrap();
    a2.last_chat_id = 3;
    assert_eq!(rooms, vec![a2.clone(), b.clone()]);
    let (chats, failed) = s2.recent_chats(2, &key).await.unwrap();
    assert_eq!(failed, 0);
    assert_eq!(
        chats,
        vec![
            chat(2, 200, "Grüße <2> & ' --"),
            chat(3, 300, "Grüße <3> & ' --")
        ]
    );
    // Another key opens nothing.
    let other = ChatKey::from_bytes(&[8u8; 32]).unwrap();
    assert_eq!(s.recent_chats(10, &other).await.unwrap(), (Vec::new(), 3));
    assert_eq!(s.purge_chats(250).await.unwrap(), 2);
    assert_eq!(
        s.recent_chats(10, &key).await.unwrap().0,
        vec![chat(3, 300, "Grüße <3> & ' --")]
    );
    assert!(s.delete_room(ROOM).await.unwrap());
    assert!(!s.delete_room(ROOM).await.unwrap());
    assert!(s.recent_chats(10, &key).await.unwrap().0.is_empty());
    assert!(s.delete_room(&b.guid).await.unwrap());
    assert!(s.rooms().await.unwrap().is_empty());
}

#[test]
fn rooms_and_sealed_chats_are_stored() {
    block_on(async {
        let s = Store::open_sqlite(Path::new(":memory:")).unwrap();
        chat_round_trip(&s, &s).await;
        let c = s.sqlite().unwrap();
        let left: i64 = c
            .query_row("SELECT (SELECT count(*) FROM chat_room_users) + (SELECT count(*) FROM chat_messages)", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0);
    });
}

/// SRV-SR-16: the database holds no chat text, author or name in the clear; a sealed chat
/// does not open in another row or after a change.
#[test]
fn chats_are_sealed_and_bound_to_their_row() {
    block_on(async {
        let s = Store::open_sqlite(Path::new(":memory:")).unwrap();
        let key = ChatKey::from_bytes(&[7u8; 32]).unwrap();
        assert!(format!("{key:?}") == "ChatKey(..)");
        assert!(ChatKey::from_bytes(&[7u8; 16]).is_err());
        s.put_room(&room(ROOM, "Team")).await.unwrap();
        s.insert_chat(&chat(1, 100, "secret plans"), &key)
            .await
            .unwrap();
        s.insert_chat(&chat(2, 200, "secret plans"), &key)
            .await
            .unwrap();
        {
            let c = s.sqlite().unwrap();
            let (n1, s1, s2): (Vec<u8>, Vec<u8>, Vec<u8>) = c
                .query_row(
                    "SELECT a.nonce, a.sealed, b.sealed FROM chat_messages a, chat_messages b \
                     WHERE a.chat_id = 1 AND b.chat_id = 2",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(n1.len(), 12);
            assert_ne!(s1, s2, "fresh nonce per chat");
            for needle in [&b"secret"[..], b"alice", b"Alice"] {
                assert!(!s1.windows(needle.len()).any(|w| w == needle));
            }
            // Moved to another chat ID, and one byte changed.
            c.execute("UPDATE chat_messages SET at = 101 WHERE chat_id = 1", [])
                .unwrap();
            c.execute(
                "UPDATE chat_messages SET sealed = ?1 WHERE chat_id = 2",
                [{
                    let mut x = s2.clone();
                    x[0] ^= 1;
                    x
                }],
            )
            .unwrap();
        }
        assert_eq!(s.recent_chats(10, &key).await.unwrap(), (Vec::new(), 2));
    });
}

#[test]
fn bad_rooms_and_chats_are_refused() {
    let good = room(ROOM, "Team");
    assert!(check_room(&good).is_ok());
    type SpoilRoom = Box<dyn Fn(&mut Room)>;
    let bad: Vec<SpoilRoom> = vec![
        Box::new(|r| r.guid = "AAAAAAAA-bbbb-cccc-dddd-eeeeeeeeeeee".into()),
        Box::new(|r| r.guid = "../etc".into()),
        Box::new(|r| r.domain = "Example.org".into()),
        Box::new(|r| r.name = "  ".into()),
        Box::new(|r| r.name = "a\u{1b}[2J".into()),
        Box::new(|r| r.name = "x".repeat(257)),
        Box::new(|r| r.description = "x".repeat(1025)),
        Box::new(|r| r.behavior = "normal".into()),
        Box::new(|r| r.members.push("sip:bob@example.org".into())),
        Box::new(|r| r.managers.push("sip:x@example.org;transport=tcp".into())),
        Box::new(|r| r.created = u64::MAX),
    ];
    for spoil in bad {
        let mut r = good.clone();
        spoil(&mut r);
        assert!(check_room(&r).is_err(), "{r:?}");
    }
    block_on(async {
        let s = Store::open_sqlite(Path::new(":memory:")).unwrap();
        let key = ChatKey::from_bytes(&[7u8; 32]).unwrap();
        s.put_room(&good).await.unwrap();
        for c in [
            chat(0, 1, "x"),
            chat(1, 1, ""),
            chat(1, 1, &"x".repeat(8001)),
            Chat {
                author: "alice".into(),
                ..chat(1, 1, "x")
            },
            Chat {
                room: "nope".into(),
                ..chat(1, 1, "x")
            },
            chat(u64::MAX, 1, "x"),
        ] {
            assert!(s.insert_chat(&c, &key).await.is_err(), "{c:?}");
        }
        assert!(s.delete_room("x' OR '1'='1").await.is_err());
        // A chat of an unknown room breaks the foreign key.
        let c = Chat {
            room: "11111111-2222-3333-4444-555555555555".into(),
            ..chat(1, 1, "x")
        };
        assert!(s.insert_chat(&c, &key).await.is_err());
    });
}

/// SRV-SR-43: a proof is taken once until it expires, by any node of the same database.
#[test]
fn a_proof_is_claimed_once_until_it_expires() {
    let dir = std::env::temp_dir().join(format!("cc-proofs-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("store.db");
    let _ = std::fs::remove_file(&path);
    let a = Store::open_sqlite(&path).unwrap();
    let b = Store::open_sqlite(&path).unwrap();
    block_on(async {
        let id = [7u8; 32];
        assert!(a.claim_proof(&id, 1_065, 1_000).await.unwrap());
        assert!(
            !b.claim_proof(&id, 1_070, 1_005).await.unwrap(),
            "another node: replay"
        );
        assert!(
            !a.claim_proof(&id, 1_065, 1_065).await.unwrap(),
            "still live at expiry"
        );
        assert!(b.claim_proof(&[8u8; 32], 1_070, 1_005).await.unwrap());
        assert_eq!(a.purge_proofs(1_066).await.unwrap(), 1);
        assert!(
            b.claim_proof(&id, 1_200, 1_100).await.unwrap(),
            "expired: new"
        );
        assert!(a.claim_proof(&[1u8; 31], 1, 0).await.is_err());
        assert!(a.claim_proof(&id, u64::MAX, 0).await.is_err());
    });
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(&dir);
}

/// SRV-SR-44: changes to approve are stored, bounded, listed and taken once.
#[test]
fn approvals_are_stored_bounded_and_taken_once() {
    let s = Store::open_sqlite(std::path::Path::new(":memory:")).unwrap();
    let a = |id: &str, expires: u64| Approval {
        id: id.repeat(32),
        requester: "operator".into(),
        area: "users".into(),
        method: "PUT".into(),
        path: "/v1/users/sip:bob@example.org".into(),
        body: br#"{"principal":"bob@R"}"#.to_vec(),
        created: 10,
        expires,
    };
    block_on(async {
        assert!(s.put_approval(&a("1", 100), 10, 2).await.unwrap());
        assert!(s.put_approval(&a("2", 20), 10, 2).await.unwrap());
        assert!(
            !s.put_approval(&a("3", 100), 10, 2).await.unwrap(),
            "two wait already"
        );
        assert!(
            s.put_approval(&a("3", 100), 21, 2).await.unwrap(),
            "the expired one went"
        );
        let ids: Vec<String> = s
            .approvals()
            .await
            .unwrap()
            .into_iter()
            .map(|x| x.id)
            .collect();
        assert_eq!(ids, vec!["1".repeat(32), "3".repeat(32)]);
        assert_eq!(
            s.take_approval(&"1".repeat(32)).await.unwrap(),
            Some(a("1", 100))
        );
        assert_eq!(
            s.take_approval(&"1".repeat(32)).await.unwrap(),
            None,
            "taken once"
        );
        assert!(s.take_approval("1' OR '1'='1").await.is_err());
        let mut bad = a("4", 100);
        bad.id = "X".repeat(32);
        assert!(s.put_approval(&bad, 10, 9).await.is_err());
        bad = a("4", 100);
        bad.body = vec![b'x'; 64 * 1024 + 1];
        assert!(s.put_approval(&bad, 10, 9).await.is_err());
    });
}

/// SRV-SR-45: audit anchors are kept per node, listed from a time on, and purged.
#[test]
fn audit_anchors_are_kept_per_node() {
    let s = Store::open_sqlite(std::path::Path::new(":memory:")).unwrap();
    let (run, c1, c2) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
    block_on(async {
        s.put_audit_anchor("n1", &run, 5, &c1, 100).await.unwrap();
        s.put_audit_anchor("n1", &run, 5, &c2, 101).await.unwrap(); // kept as first written
        s.put_audit_anchor("n1", &run, 9, &c2, 160).await.unwrap();
        s.put_audit_anchor("n2", &run, 1, &c1, 100).await.unwrap();
        assert_eq!(
            s.audit_anchors("n1", 0).await.unwrap(),
            vec![
                (run.clone(), 5, c1.clone(), 100),
                (run.clone(), 9, c2.clone(), 160)
            ]
        );
        assert_eq!(s.audit_anchors("n1", 150).await.unwrap().len(), 1);
        assert!(s.put_audit_anchor("n1", "x", 1, &c1, 1).await.is_err());
        assert!(s.put_audit_anchor("", &run, 1, &c1, 1).await.is_err());
        assert_eq!(s.purge_audit_anchors(150).await.unwrap(), 2);
        assert_eq!(s.audit_anchors("n1", 0).await.unwrap().len(), 1);
    });
}
