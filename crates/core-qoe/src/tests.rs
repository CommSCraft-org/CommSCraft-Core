use super::*;
use commscraft_qoe as client;

const ALICE: &str = "sip:alice@example.test";

/// A report as the CommSCraft Connect client writes it, with LocalPAI `pai`.
fn report(pai: &str) -> String {
    let stream = |ssrc| client::Stream {
        ssrc,
        packets: 1500,
        jitter_avg_ms: Some(12),
        jitter_max_ms: Some(40),
        loss_avg_ppm: Some(12_500),
        loss_max_ppm: Some(50_000),
        rtt_avg_ms: Some(80),
        rtt_max_ms: Some(120),
    };
    client::report(&client::Report {
        endpoint: "laptop".into(),
        dialog: client::DialogInfo {
            call_id: "c1".into(),
            from_tag: "f1".into(),
            to_tag: "t1".into(),
            start: 1_766_000_000,
            end: 1_766_000_300,
            from_uri: ALICE.into(),
            to_uri: "sip:bob@example.test".into(),
            caller: true,
            local_contact: format!("{ALICE};gruu"),
            remote_contact: "sip:bob@example.test;gruu".into(),
            local_user_agent: "CommSCraft".into(),
            remote_user_agent: "CommSCraft".into(),
            local_pai: pai.into(),
        },
        audio: client::AudioLine {
            encrypted: true,
            offerer: true,
            tcp: false,
            local: "192.0.2.10:40000".parse().unwrap(),
            remote: "192.0.2.20:40002".parse().unwrap(),
            inbound: Some(stream(1)),
            outbound: Some(stream(2)),
            codec: "OPUS".into(),
            sample_rate: 48_000,
        },
    })
    .unwrap()
}

/// SRV-SR-58: the client's report is taken – the network figures of both streams, nothing else.
#[test]
fn the_clients_report_gives_its_figures() {
    let figures = Stream {
        inbound: true,
        jitter_ms: Some(12),
        loss_ppm: Some(12_500),
        rtt_ms: Some(80),
    };
    assert_eq!(
        receive(&[REPORT_TYPE], report(ALICE).as_bytes(), ALICE),
        Ok(Received::Report(vec![
            figures,
            Stream {
                inbound: false,
                ..figures
            }
        ]))
    );
    // The address compares as the authenticator keeps it: without case, parameters or `<…>`.
    for named in [
        "sip:Alice@example.test",
        "<sip:alice@example.test>",
        "sip:alice@example.test;gruu",
    ] {
        assert!(
            receive(&[REPORT_TYPE], report(named).as_bytes(), ALICE).is_ok(),
            "{named}"
        );
    }
    // More than one content type: 400.
    assert_eq!(
        receive(&[REPORT_TYPE, REPORT_TYPE], report(ALICE).as_bytes(), ALICE),
        Err(400)
    );
    assert!(receive(
        &["Application/VQ-RTCPXR+XML; charset=utf-8"],
        report("SIP:alice@Example.Test").as_bytes(),
        ALICE
    )
    .is_ok());
}

/// SRV-SR-58: the client's rating is taken – its stars only.
#[test]
fn the_clients_rating_gives_its_stars() {
    let r = client::rating("c1", "f1", "t1", ALICE, 4, Some("echo on the line")).unwrap();
    assert_eq!(
        receive(&[RATING_TYPE], r.as_bytes(), ALICE),
        Ok(Received::Rating(4))
    );
    let other = client::rating("c1", "f1", "t1", "sip:bob@example.test", 4, None).unwrap();
    assert_eq!(receive(&[RATING_TYPE], other.as_bytes(), ALICE), Err(401));
    let stars = |n: &str| {
        format!("<CallQualityFeedbackReport xmlns=\"ms-cqf\" CallId=\"c\" FromTag=\"f\" ToTag=\"t\"><ReportingUserURI>{ALICE}</ReportingUserURI><Rating>{n}</Rating></CallQualityFeedbackReport>")
    };
    for bad in ["0", "6", "-1", "x", ""] {
        assert_eq!(
            receive(&[RATING_TYPE], stars(bad).as_bytes(), ALICE),
            Err(400),
            "{bad}"
        );
    }
}

/// SRV-SR-58: the error codes of [MS-QoE] §3.2 – another type 415, too large 413, neither
/// report nor rating 606, not well-formed or invalid values 400, another sender 401.
#[test]
fn reports_are_refused_with_the_codes_of_the_specification() {
    let ok = report(ALICE);
    assert_eq!(receive(&[], ok.as_bytes(), ALICE), Err(415));
    assert_eq!(receive(&["text/plain"], ok.as_bytes(), ALICE), Err(415));
    let big = format!("{ok}{}", " ".repeat(MAX_BODY));
    assert_eq!(receive(&[REPORT_TYPE], big.as_bytes(), ALICE), Err(413));
    // A rating under the report's type, another root or namespace: 606.
    let r = client::rating("c1", "f1", "t1", ALICE, 3, None).unwrap();
    assert_eq!(receive(&[REPORT_TYPE], r.as_bytes(), ALICE), Err(606));
    assert_eq!(receive(&[RATING_TYPE], ok.as_bytes(), ALICE), Err(606));
    let foreign = ok.replace("xmlns=\"ms-rtcp-metrics\"", "xmlns=\"urn:other\"");
    assert_eq!(receive(&[REPORT_TYPE], foreign.as_bytes(), ALICE), Err(606));
    // Not well-formed, an entity declaration, not UTF-8: 400.
    for bad in [
        &ok[..ok.len() / 2],
        "<!DOCTYPE x [<!ENTITY e \"e\">]><VQReportEvent xmlns=\"ms-rtcp-metrics\"/>",
    ] {
        assert_eq!(receive(&[REPORT_TYPE], bad.as_bytes(), ALICE), Err(400));
    }
    assert_eq!(receive(&[REPORT_TYPE], &[0xff, 0xfe], ALICE), Err(400));
    // Invalid figures: 400.
    for (from, to) in [
        ("<InterArrival>12<", "<InterArrival>-3<"),
        ("<LossRate>0.012500<", "<LossRate>1.5<"),
        ("<LossRate>0.012500<", "<LossRate>NaN<"),
        ("<RoundTrip>80<", "<RoundTrip>x<"),
    ] {
        let bad = ok.replacen(from, to, 1);
        assert_ne!(bad, ok);
        assert_eq!(
            receive(&[REPORT_TYPE], bad.as_bytes(), ALICE),
            Err(400),
            "{to}"
        );
    }
    // No session, no dialog: 400.
    let empty = "<VQReportEvent xmlns=\"ms-rtcp-metrics\"/>";
    assert_eq!(receive(&[REPORT_TYPE], empty.as_bytes(), ALICE), Err(400));
    // Another sender: 401 (LocalPAI first, FromURI without it).
    let bob = report("sip:bob@example.test");
    assert_eq!(receive(&[REPORT_TYPE], bob.as_bytes(), ALICE), Err(401));
    let no_pai = ok.replace(&format!("<LocalPAI>{ALICE}</LocalPAI>"), "");
    assert_ne!(no_pai, ok);
    assert!(receive(&[REPORT_TYPE], no_pai.as_bytes(), ALICE).is_ok());
    assert_eq!(
        receive(&[REPORT_TYPE], no_pai.as_bytes(), "sip:bob@example.test"),
        Err(401)
    );
}

/// SRV-SR-58: a report with many streams counts at most [`MAX_STREAMS`].
#[test]
fn a_report_counts_a_bounded_number_of_streams() {
    let ok = report(ALICE);
    let start = ok.find("<MediaLine").unwrap();
    let end = ok.find("</VQSessionReport>").unwrap();
    let lines = ok[start..end].repeat(20);
    let many = format!("{}{lines}{}", &ok[..start], &ok[end..]);
    match receive(&[REPORT_TYPE], many.as_bytes(), ALICE) {
        Ok(Received::Report(s)) => assert_eq!(s.len(), MAX_STREAMS),
        other => panic!("{other:?}"),
    }
}

/// The QoE URI and its check: our `opaque`, alone or with a suffix, nothing else.
#[test]
fn the_service_uri_is_recognised() {
    assert_eq!(uri(ALICE), "sip:alice@example.test;gruu;opaque=srvr:QoS");
    let p = |v: &str| vec![("opaque".to_string(), Some(v.to_string()))];
    assert!(is_service_uri(&p("srvr:QoS")));
    assert!(is_service_uri(&p("srvr:qos:jcH1fn2RSB6uyC59R-IH8QAA")));
    assert!(is_service_uri(&p("\"srvr:QoS\"")));
    assert!(!is_service_uri(&p("srvr:QoSX")));
    assert!(!is_service_uri(&p("srvr:MRAS")));
    assert!(!is_service_uri(&p("srvr:Qo")));
    assert!(!is_service_uri(&[("opaque".to_string(), None)]));
    assert!(!is_service_uri(&[]));
}

/// The totals count reports, figures per bucket and ratings per star; nothing per user.
#[test]
fn the_totals_count_figures_and_stars() {
    let mut t = Totals::default();
    t.add(&Received::Report(vec![
        Stream {
            inbound: true,
            jitter_ms: Some(3),
            loss_ppm: Some(0),
            rtt_ms: Some(1000),
        },
        Stream {
            inbound: false,
            jitter_ms: Some(30),
            loss_ppm: None,
            rtt_ms: None,
        },
    ]));
    t.add(&Received::Rating(5));
    t.add(&Received::Rating(1));
    assert_eq!(t.reports, 1);
    assert_eq!(t.ratings, [1, 0, 0, 0, 1]);
    assert_eq!(t.jitter.buckets, vec![1, 0, 0, 1, 0, 0, 0]);
    assert_eq!((t.jitter.count, t.jitter.sum), (2, 33));
    assert_eq!(t.loss.buckets.first(), Some(&1));
    assert_eq!(t.loss.count, 1);
    assert_eq!(
        t.rtt.buckets.last(),
        Some(&1),
        "above every bound: the open bucket"
    );
}

/// SRV-SR-58: each user has a budget per window; beyond it nothing is counted until the
/// window ends, and other users keep theirs.
#[test]
fn each_user_has_a_budget_per_window() {
    let mut b = Budget::default();
    for _ in 0..BUDGET {
        assert!(b.take(ALICE, 100));
    }
    assert!(!b.take(ALICE, 100));
    assert!(!b.take(ALICE, 100 + BUDGET_WINDOW - 1));
    assert!(b.take("sip:bob@example.test", 100));
    assert!(b.take(ALICE, 100 + BUDGET_WINDOW));
    assert_eq!(reason(401), "Unauthorized");
    assert_eq!(reason(606), "Not Acceptable");
}
