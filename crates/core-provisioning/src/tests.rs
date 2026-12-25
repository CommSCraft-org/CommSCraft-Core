#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use super::*;
use commscraft_provisioning as client;

const AOR: &str = "sip:alice@example.org";

fn local() -> Local<'static> {
    Local {
        contact: "<sip:pool.example.org:5061;transport=tls>",
        via: "SIP/2.0/TLS pool.example.org:5061;branch=z9hG4bKsrv1",
        to_tag: "5A5A5A5A",
    }
}

/// The client's own provisioning SUBSCRIBE (crate `commscraft-provisioning`).
fn client_subscribe() -> Message {
    client::subscribe(&client::Request {
        aor: AOR,
        gruu: "sip:alice@example.org;opaque=user:epid:00112233445566778899aabbccddeeff;gruu",
        epid: "0a1b2c3d4e",
        from_tag: "77399b3fb7",
        call_id: "dcb605d5e73e44ccbe84dbe4886d210f",
        cseq: 3,
        via: "SIP/2.0/TLS 192.0.2.10:53990;branch=z9hG4bKcli1",
        user_agent: "CommSCraft/test",
        subnet: None,
    })
}

fn header(m: &Message, name: &str) -> Option<String> {
    m.header_values(name).next().map(str::to_string)
}

fn status(o: &Outcome) -> u16 {
    match o {
        Outcome::Piggyback(m) | Outcome::Notify { reply: m, .. } | Outcome::Rejected(m) => {
            m.status_code().unwrap_or(0)
        }
    }
}

fn with_body(body: &str) -> Message {
    let mut m = client_subscribe();
    m.body = body.as_bytes().to_vec();
    m
}

#[test]
fn the_client_reads_the_piggybacked_document() {
    let cfg = Config {
        organization: Some("Example & Co <Lab>".into()),
        ..Config::default()
    };
    let Outcome::Piggyback(reply) = handle(&cfg, &client_subscribe(), AOR, &local()) else {
        panic!("piggyback expected");
    };
    assert_eq!(reply.status_code(), Some(200));
    assert_eq!(header(&reply, "Expires").as_deref(), Some("0"));
    assert_eq!(header(&reply, "ms-piggyback-cseq").as_deref(), Some("3"));
    assert_eq!(
        header(&reply, "subscription-state").as_deref(),
        Some("terminated;expires=0")
    );
    assert!(header(&reply, "To").is_some_and(|t| t.ends_with(";tag=5A5A5A5A")));
    let doc = client::from_message(&reply)
        .expect("parses")
        .expect("document");
    let names: Vec<&str> = doc.groups.iter().map(|g| g.name.as_str()).collect();
    // Order of the request (§2.2.2.4), unsupported groups left out.
    let mut expected: Vec<&str> = client::GROUPS
        .iter()
        .copied()
        .filter(|g| SERVED.iter().any(|s| s.eq_ignore_ascii_case(g)))
        .collect();
    expected.dedup();
    assert_eq!(names, expected);
    let sc = client::ServerConfiguration::from_group(
        doc.group("ServerConfiguration").expect("group"),
        "example.org",
    );
    assert_eq!(sc.av_encryption, Some(client::AvEncryption::Require));
    assert_eq!(sc.dlx_enabled, Some(false));
    assert_eq!(sc.port_range_enabled, Some(false));
    assert!(sc.rejected.is_empty(), "{:?}", sc.rejected);
    let g = doc.group("ServerConfiguration").expect("group");
    assert_eq!(g.get("organization"), Some("Example & Co <Lab>"));
    assert_eq!(g.get("ucEnableSIPSecurityMode"), Some("High"));
    let p = doc.group("presencePolicyV2").expect("group");
    for name in [
        "EnablePrivacyMode",
        "AutoInitiateContacts",
        "PublishLocationDataDefault",
        "DisplayPublishedPhotoDefault",
        "PersonalNoteHistoryDepth",
        "SubscribeToCollapsedDG",
    ] {
        assert!(p.get(name).is_some(), "{name} missing");
    }
    assert_eq!(p.get("EnablePrivacyMode"), Some("false"));
    let u = doc.group("userSetting").expect("group");
    assert_eq!(u.get("disableFileTransfer"), Some("true"));
    assert_eq!(u.get("ucUserLocationProfile"), Some(""));
    assert!(doc.container_manifest().is_none());
}

#[test]
fn without_piggyback_a_notify_carries_the_document() {
    let mut req = client_subscribe();
    req.headers
        .retain(|h| !h.name.eq_ignore_ascii_case("Supported"));
    let Outcome::Notify { reply, notify } = handle(&Config::default(), &req, AOR, &local()) else {
        panic!("notify expected");
    };
    assert_eq!(reply.status_code(), Some(200));
    assert!(reply.body.is_empty());
    assert_eq!(notify.method(), Some("NOTIFY"));
    match &notify.start {
        commscraft_sip_msg::StartLine::Request { uri, .. } => {
            assert!(uri.ends_with(";gruu"), "{uri}")
        }
        commscraft_sip_msg::StartLine::Response { .. } => panic!("request expected"),
    }
    assert_eq!(
        header(&notify, "To").as_deref(),
        header(&req, "From").as_deref()
    );
    assert_eq!(
        header(&notify, "From").as_deref(),
        Some("<sip:alice@example.org>;tag=5A5A5A5A")
    );
    assert_eq!(
        header(&notify, "Subscription-State").as_deref(),
        Some("terminated;reason=timeout")
    );
    assert_eq!(header(&notify, "Call-ID"), header(&req, "Call-ID"));
    let doc = client::from_message(&notify)
        .expect("parses")
        .expect("document");
    assert!(doc.group("ServerConfiguration").is_some());
}

#[test]
fn only_served_groups_are_answered_once_each() {
    let body = format!(
        "<provisioningGroupList xmlns=\"{REQUEST_NS}\">\
         <provisioningGroup name=\"meetingPolicy\"/>\
         <provisioningGroup name=\"presencePolicyV2\"/>\
         <provisioningGroup name=\"PRESENCEPOLICYV2\"/>\
         <provisioningGroup name=\"unknownGroup\"/></provisioningGroupList>"
    );
    let Outcome::Piggyback(reply) = handle(&Config::default(), &with_body(&body), AOR, &local())
    else {
        panic!("piggyback expected");
    };
    let doc = client::from_message(&reply).expect("parses").expect("doc");
    let names: Vec<&str> = doc.groups.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, ["presencePolicyV2"]);
}

#[test]
fn another_users_provisioning_is_forbidden() {
    let o = handle(
        &Config::default(),
        &client_subscribe(),
        "sip:bob@example.org",
        &local(),
    );
    assert_eq!(status(&o), 403);
    let mut req = client_subscribe();
    req.push_header("p-session-on-behalf-of", "<sip:bob@example.org>");
    assert_eq!(
        status(&handle(&Config::default(), &req, AOR, &local())),
        403
    );
}

#[test]
fn header_rules_of_the_request_are_enforced() {
    let cfg = Config::default();
    let mut req = client_subscribe();
    req.headers
        .retain(|h| !h.name.eq_ignore_ascii_case("Accept"));
    req.push_header("Accept", "application/sdp");
    assert_eq!(status(&handle(&cfg, &req, AOR, &local())), 406);

    let mut req = client_subscribe();
    req.headers
        .retain(|h| !h.name.eq_ignore_ascii_case("Content-Type"));
    req.push_header("Content-Type", "text/plain");
    let o = handle(&cfg, &req, AOR, &local());
    assert_eq!(status(&o), 415);

    let mut req = client_subscribe();
    req.push_header("Require", "ms-benotify");
    let o = handle(&cfg, &req, AOR, &local());
    assert_eq!(status(&o), 420);
    if let Outcome::Rejected(m) = &o {
        assert_eq!(header(m, "Unsupported").as_deref(), Some("ms-benotify"));
    }

    let mut req = client_subscribe();
    req.headers
        .retain(|h| !h.name.eq_ignore_ascii_case("Event"));
    req.push_header("Event", "presence");
    assert_eq!(status(&handle(&cfg, &req, AOR, &local())), 489);

    let mut req = client_subscribe();
    req.headers
        .retain(|h| !h.name.eq_ignore_ascii_case("Expires"));
    req.push_header("Expires", "soon");
    assert_eq!(status(&handle(&cfg, &req, AOR, &local())), 400);

    // Another expiry is answered with 0 (no dialog).
    let mut req = client_subscribe();
    req.headers
        .retain(|h| !h.name.eq_ignore_ascii_case("Expires"));
    req.push_header("Expires", "3600");
    let Outcome::Piggyback(m) = handle(&cfg, &req, AOR, &local()) else {
        panic!("piggyback expected");
    };
    assert_eq!(header(&m, "Expires").as_deref(), Some("0"));
}

#[test]
fn hostile_bodies_are_refused() {
    let cfg = Config::default();
    let ns = REQUEST_NS;
    let many: String = (0..=MAX_GROUPS)
        .map(|i| format!("<provisioningGroup name=\"g{i}\"/>"))
        .collect();
    for body in [
        String::new(),
        "not xml".to_string(),
        "<provisioningGroupList/>".to_string(),
        format!("<provisionGroupList xmlns=\"{ns}\"/>"),
        format!("<provisioningGroupList xmlns=\"{ns}\"><provisioningGroup/></provisioningGroupList>"),
        format!(
            "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>\
             <provisioningGroupList xmlns=\"{ns}\"><provisioningGroup name=\"&e;\"/></provisioningGroupList>"
        ),
        format!("<provisioningGroupList xmlns=\"{ns}\">{many}</provisioningGroupList>"),
        format!(
            "<provisioningGroupList xmlns=\"{ns}\"><provisioningGroup name=\"{}\"/></provisioningGroupList>",
            "a".repeat(65)
        ),
    ] {
        assert_eq!(
            status(&handle(&cfg, &with_body(&body), AOR, &local())),
            400,
            "{body}"
        );
    }
    let big = format!(
        "<provisioningGroupList xmlns=\"{ns}\"><!--{}--></provisioningGroupList>",
        "x".repeat(MAX_BODY)
    );
    assert_eq!(status(&handle(&cfg, &with_body(&big), AOR, &local())), 413);
}

#[test]
fn the_document_escapes_configured_text() {
    let cfg = Config {
        organization: Some("</organization><dlxEnabled>true".into()),
        ..Config::default()
    };
    let doc = document(
        &cfg,
        "sip:alice@example.test",
        &["ServerConfiguration".to_string()],
    );
    assert!(!doc.contains("<dlxEnabled>true"));
    let parsed = client::parse(&doc).expect("well-formed");
    let g = parsed.group("ServerConfiguration").expect("group");
    assert_eq!(g.get("dlxEnabled"), Some("false"));
}

#[test]
fn the_group_expansion_service_is_announced_when_it_runs() {
    let url = "https://pool.example.org:443/groupexpansion/service.svc";
    let cfg = Config {
        dlx_url: Some(url.into()),
        ..Config::default()
    };
    let doc = document(
        &cfg,
        "sip:alice@example.test",
        &["ServerConfiguration".to_string()],
    );
    let parsed = client::parse(&doc).expect("well-formed");
    let g = parsed.group("ServerConfiguration").expect("group");
    assert_eq!(g.get("dlxEnabled"), Some("true"));
    assert_eq!(g.get("dlxInternalUrl"), Some(url));
    assert_eq!(g.get("dlxExternalUrl"), Some(url));
    assert_eq!(g.get("absInternalServerUrl"), None);
}

#[test]
fn the_address_book_files_are_announced_when_served() {
    let url = "https://pool.example.org:443/abs/handler";
    let cfg = Config {
        abs_url: Some(url.into()),
        ..Config::default()
    };
    let doc = document(
        &cfg,
        "sip:alice@example.test",
        &["ServerConfiguration".to_string()],
    );
    let parsed = client::parse(&doc).expect("well-formed");
    let g = parsed.group("ServerConfiguration").expect("group");
    assert_eq!(g.get("absInternalServerUrl"), Some(url));
    assert_eq!(g.get("absExternalServerUrl"), Some(url));
    // Through an edge: the edge's URLs from outside, ours inside.
    let edge = Config {
        abs_url: Some(url.into()),
        dlx_url: Some("https://pool.example.org:443/groupexpansion/service.svc".into()),
        abs_external_url: Some("https://edge.example.org/abs/handler".into()),
        dlx_external_url: Some("https://edge.example.org/groupexpansion/service.svc".into()),
        ..Config::default()
    };
    let doc = document(
        &edge,
        "sip:alice@example.test",
        &["ServerConfiguration".to_string()],
    );
    let parsed = client::parse(&doc).expect("well-formed");
    let e = parsed.group("ServerConfiguration").expect("group");
    assert_eq!(e.get("absInternalServerUrl"), Some(url));
    assert_eq!(
        e.get("absExternalServerUrl"),
        Some("https://edge.example.org/abs/handler")
    );
    assert_eq!(
        e.get("dlxExternalUrl"),
        Some("https://edge.example.org/groupexpansion/service.svc")
    );
    // CommSCraft takes it as its address book service.
    let sc = client::ServerConfiguration::from_group(g, "example.org");
    assert!(sc.abs_internal.is_some());
}

/// [MS-SIPREGE] 20250819 §2.2.2.5.11 (p. 71): the pool when persistent chat runs, only
/// `EnablePersistentChat` false otherwise; read with the client's provisioning parser.
#[test]
fn persistent_chat_is_announced_only_when_it_runs() {
    let aor = "sip:alice@example.org";
    let groups = vec!["persistentChatConfiguration".to_string()];
    let off = document(&Config::default(), aor, &groups);
    let on = document(
        &Config {
            persistent_chat: true,
            ..Config::default()
        },
        aor,
        &groups,
    );
    let read = |xml: &str| {
        client::parse(xml)
            .expect("parses")
            .group("persistentChatConfiguration")
            .expect("group")
            .clone()
    };
    let g = read(&off);
    assert_eq!(g.get("EnablePersistentChat"), Some("false"));
    assert_eq!(g.get("DefaultPersistentChatPoolUri"), None);
    let g = read(&on);
    assert_eq!(g.get("EnablePersistentChat"), Some("true"));
    let pool = "sip:alice@example.org;gruu;opaque=app:pchat:pool";
    assert_eq!(g.get("DefaultPersistentChatPoolUri"), Some(pool));
    assert_eq!(g.get("PersistentChatPoolUris"), Some(pool));
}

/// SRV-SR-58: the QoE service is announced only when it runs, as the client reads it.
#[test]
fn the_quality_service_is_announced_when_it_runs() {
    let groups = ["ServerConfiguration".to_string()];
    let doc = document(&Config::default(), "sip:alice@example.test", &groups);
    let parsed = client::parse(&doc).expect("well-formed");
    assert_eq!(
        parsed.group("ServerConfiguration").unwrap().get("qosUri"),
        None
    );
    let cfg = Config {
        qos: true,
        ..Config::default()
    };
    let doc = document(&cfg, "sip:alice@example.test", &groups);
    let parsed = client::parse(&doc).expect("well-formed");
    let g = parsed.group("ServerConfiguration").expect("group");
    assert_eq!(
        g.get("qosUri"),
        Some("sip:alice@example.test;gruu;opaque=srvr:QoS")
    );
    let sc = client::ServerConfiguration::from_group(g, "example.test");
    assert_eq!(
        sc.qos_uri.as_deref(),
        Some("sip:alice@example.test;gruu;opaque=srvr:QoS")
    );
}
