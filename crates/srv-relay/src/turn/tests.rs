use super::*;
use commscraft_turn as client;

const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";
const ALICE: &str = "sip:alice@example.test";
const T0: u64 = 1_800_000_000_000; // ms

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

const LISTEN: &str = "192.0.2.50:3478";
const CLIENT: &str = "192.0.2.10:40000";
const PEER: &str = "198.51.100.7:50000";

struct FakePorts {
    next: u16,
    open: Vec<SocketAddr>,
    no6: bool,
}

impl Ports for FakePorts {
    fn open(&mut self, v6: bool) -> Option<SocketAddr> {
        if self.open.len() >= 4 || (v6 && self.no6) {
            return None;
        }
        self.next += 1;
        let ip = if v6 { "2001:db8::50" } else { "192.0.2.50" };
        let a = SocketAddr::new(ip.parse().unwrap(), self.next);
        self.open.push(a);
        Some(a)
    }
    fn close(&mut self, relay: SocketAddr) {
        self.open.retain(|a| *a != relay);
    }
}

struct Counter(u8);
impl Random for Counter {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 = self.0.wrapping_add(17);
            *b = self.0;
        }
    }
}

fn ports() -> FakePorts {
    FakePorts {
        next: 50_000,
        open: Vec::new(),
        no6: false,
    }
}

fn cfg() -> Config {
    Config {
        service_ports: vec![3478, 443, 5061],
        deny: vec![("10.200.0.0".parse().unwrap(), 16)],
        ..Config::default()
    }
}

fn server() -> Turn {
    Turn::new(cfg(), Keys::new(&[SECRET]).unwrap(), [7; 32])
}

fn creds(keys: &Keys, identity: &str, expires_s: u64) -> client::Credentials {
    let t = keys.issue(identity, expires_s).unwrap();
    client::Credentials {
        username: t.username.into_bytes(),
        password: Zeroizing::new(t.password.as_bytes().to_vec()),
    }
}

fn new_client(c: client::Credentials) -> client::Client {
    let mut n = 0u8;
    client::Client::new(
        c,
        client::Transport::Udp,
        client::Stream::Audio,
        Box::new(move |b: &mut [u8]| {
            for x in b {
                n = n.wrapping_add(29);
                *x = n;
            }
        }),
    )
}

fn udp(remote: &str) -> Client {
    Client::Udp {
        remote: addr(remote),
        local: addr(LISTEN),
    }
}

/// Runs wires from the client through the server until no more client messages flow; returns
/// the client events and what the server sent elsewhere.
fn run(
    s: &mut Turn,
    c: &mut client::Client,
    from: Client,
    wires: Vec<Vec<u8>>,
    now: u64,
    p: &mut FakePorts,
) -> (Vec<client::Event>, Vec<Out>) {
    let mut events = Vec::new();
    let mut other = Vec::new();
    let mut queue = wires;
    let mut rounds = 0;
    while let Some(w) = queue.pop() {
        rounds += 1;
        assert!(rounds < 20);
        for o in s.on_client(from, &w, now, p, &mut Counter(1)) {
            match o {
                Out::ToClient(to, b) => {
                    assert_eq!(to, from);
                    let (ws, es) = c.on_packet(&b, now);
                    queue.extend(ws);
                    events.extend(es);
                }
                o => other.push(o),
            }
        }
    }
    (events, other)
}

fn allocated(events: &[client::Event]) -> Option<SocketAddr> {
    events.iter().find_map(|e| match e {
        client::Event::Allocated { relayed, .. } => Some(*relayed),
        _ => None,
    })
}

fn deliver(c: &mut client::Client, outs: Vec<Out>, now: u64) -> Vec<client::Event> {
    let mut ev = Vec::new();
    for o in outs {
        if let Out::ToClient(_, b) = o {
            ev.extend(c.on_packet(&b, now).1);
        }
    }
    ev
}

#[test]
fn the_commscraft_client_allocates_sends_receives_and_tears_down() {
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut s = server();
    let mut p = ports();
    let mut c = new_client(creds(&keys, ALICE, T0 / 1000 + 3600));
    let from = udp(CLIENT);
    let first = c.start(T0).unwrap();
    let (events, other) = run(&mut s, &mut c, from, vec![first], T0, &mut p);
    let relay = allocated(&events).expect("allocated");
    assert_eq!(relay.ip(), "192.0.2.50".parse::<IpAddr>().unwrap());
    // The reflexive address is the client's source (XOR-MAPPED-ADDRESS).
    assert!(events.iter().any(|e| matches!(e,
        client::Event::Allocated { reflexive: Some(r), lifetime: 600, .. } if *r == addr(CLIENT))));
    assert!(matches!(
        other.as_slice(),
        [Out::Audit(Event::Allocated { .. })]
    ));
    assert_eq!(s.allocations(), 1);

    // Send: data goes from the relay address to the peer and opens the permission.
    let w = c.send(addr(PEER), b"hello").unwrap();
    let out = s.on_client(from, &w, T0 + 10, &mut p, &mut Counter(1));
    assert_eq!(
        out,
        vec![Out::ToPeer {
            relay,
            peer: addr(PEER),
            data: b"hello".to_vec()
        }]
    );
    // The peer answers (another port of the same IP is permitted too: address-restricted).
    let out = s.on_peer(relay, addr("198.51.100.7:50001"), b"hi", T0 + 20);
    let ev = deliver(&mut c, out, T0 + 20);
    assert!(
        ev.is_empty(),
        "the client only takes data from peers it sent to: {ev:?}"
    );
    let out = s.on_peer(relay, addr(PEER), b"hi", T0 + 20);
    let ev = deliver(&mut c, out, T0 + 20);
    assert!(ev.iter().any(|e| matches!(e,
        client::Event::Data { from: Some(f), data } if *f == addr(PEER) && data == b"hi")));
    // Another peer the client never sent to: dropped.
    assert!(s
        .on_peer(relay, addr("198.51.100.8:50000"), b"x", T0 + 20)
        .is_empty());

    // Set Active Destination: raw data both ways.
    let w = c.set_active(addr(PEER), T0 + 30).unwrap();
    let (ev, _) = run(&mut s, &mut c, from, vec![w], T0 + 30, &mut p);
    assert!(ev
        .iter()
        .any(|e| matches!(e, client::Event::ActiveDestination(d) if *d == addr(PEER))));
    let w = c.send_raw(b"rtp").unwrap();
    let out = s.on_client(from, &w, T0 + 40, &mut p, &mut Counter(1));
    assert_eq!(
        out,
        vec![Out::ToPeer {
            relay,
            peer: addr(PEER),
            data: b"rtp".to_vec()
        }]
    );
    assert_eq!(
        s.on_peer(relay, addr(PEER), b"rtp back", T0 + 50),
        vec![Out::ToClient(from, b"rtp back".to_vec())]
    );

    // Refresh at 3/4 of the lifetime (the client's timer) keeps it; teardown frees it.
    let (wires, _) = c.on_tick(T0 + 451_000);
    assert_eq!(wires.len(), 1);
    let (ev, _) = run(&mut s, &mut c, from, wires, T0 + 451_000, &mut p);
    assert!(
        !ev.iter().any(|e| matches!(e, client::Event::Failed(_))),
        "{ev:?}"
    );
    let w = c.close(T0 + 452_000).unwrap();
    let (_, other) = run(&mut s, &mut c, from, vec![w], T0 + 452_000, &mut p);
    assert!(
        matches!(
            other.as_slice(),
            [Out::Audit(Event::Freed {
                why: "torn down",
                up: 8,
                down: 12,
                ..
            })]
        ),
        "{other:?}"
    );
    assert_eq!(s.allocations(), 0);
    assert!(p.open.is_empty());
}

#[test]
fn foreign_expired_or_stolen_credentials_get_no_relay() {
    let mut s = server();
    let mut p = ports();
    let other = Keys::new(&[b"fedcba9876543210fedcba9876543210".as_slice()]).unwrap();
    // A token of another secret: 436 Unknown Username.
    let mut c = new_client(creds(&other, ALICE, T0 / 1000 + 3600));
    let w = c.start(T0).unwrap();
    let (ev, audit) = run(&mut s, &mut c, udp(CLIENT), vec![w], T0, &mut p);
    assert!(
        ev.iter().any(|e| matches!(e, client::Event::Failed(436))),
        "{ev:?}"
    );
    assert!(audit
        .iter()
        .any(|o| matches!(o, Out::Audit(Event::Refused { code: 436, .. }))));
    // An expired token of ours: the same.
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut c = new_client(creds(&keys, ALICE, T0 / 1000 - 1));
    let w = c.start(T0).unwrap();
    let (ev, _) = run(&mut s, &mut c, udp("192.0.2.11:40000"), vec![w], T0, &mut p);
    assert!(ev.iter().any(|e| matches!(e, client::Event::Failed(436))));
    // A wrong password (stolen user name): 431.
    let t = keys.issue(ALICE, T0 / 1000 + 3600).unwrap();
    let mut c = new_client(client::Credentials {
        username: t.username.into_bytes(),
        password: Zeroizing::new(b"guess".to_vec()),
    });
    let w = c.start(T0).unwrap();
    let (ev, _) = run(&mut s, &mut c, udp("192.0.2.12:40000"), vec![w], T0, &mut p);
    assert!(ev.iter().any(|e| matches!(e, client::Event::Failed(431))));
    assert_eq!(s.allocations(), 0);
    assert!(p.open.is_empty());
}

/// The client's second, authenticated Allocate as raw bytes (after the challenge).
fn authenticated_allocate(
    s: &mut Turn,
    c: &mut client::Client,
    from: Client,
    p: &mut FakePorts,
) -> Vec<u8> {
    let first = c.start(T0).unwrap();
    let out = s.on_client(from, &first, T0, p, &mut Counter(1));
    let Some(Out::ToClient(_, challenge)) = out.into_iter().next() else {
        panic!("no challenge")
    };
    let (mut wires, _) = c.on_packet(&challenge, T0);
    wires.pop().unwrap()
}

#[test]
fn nonces_are_bound_to_the_client_and_requests_are_not_replayed() {
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut s = server();
    let mut p = ports();
    let mut c = new_client(creds(&keys, ALICE, T0 / 1000 + 3600));
    let w = authenticated_allocate(&mut s, &mut c, udp(CLIENT), &mut p);
    // The same request from another address (a stolen packet): stale nonce, no allocation.
    let out = s.on_client(udp("192.0.2.99:1234"), &w, T0, &mut p, &mut Counter(1));
    assert_eq!(s.allocations(), 0);
    let Some(Out::ToClient(_, b)) = out.first() else {
        panic!()
    };
    let m = Message::decode(b).unwrap();
    assert_eq!(m.kind, ALLOCATE_ERROR);
    assert_eq!(
        stun::decode_error(m.get(stun::ERROR_CODE).unwrap())
            .unwrap()
            .0,
        438
    );
    // From the right address it works; its retransmission gets the same answer, no second
    // allocation.
    let a = s.on_client(udp(CLIENT), &w, T0, &mut p, &mut Counter(1));
    let b2 = s.on_client(udp(CLIENT), &w, T0 + 650, &mut p, &mut Counter(1));
    assert_eq!(s.allocations(), 1);
    let first = a.iter().find_map(|o| match o {
        Out::ToClient(_, b) => Some(b.clone()),
        _ => None,
    });
    let again = b2.iter().find_map(|o| match o {
        Out::ToClient(_, b) => Some(b.clone()),
        _ => None,
    });
    assert_eq!(first, again);
    let (_, ev) = c.on_packet(first.as_ref().unwrap(), T0);
    let relay = allocated(&ev).unwrap();
    // A Send replayed: dropped the second time (MS-Sequence Number).
    let w = c.send(addr(PEER), b"once").unwrap();
    assert_eq!(
        s.on_client(udp(CLIENT), &w, T0 + 1, &mut p, &mut Counter(1))
            .len(),
        1
    );
    assert!(s
        .on_client(udp(CLIENT), &w, T0 + 2, &mut p, &mut Counter(1))
        .is_empty());
    // A Send of the allocation from another source address: nothing.
    let w = c.send(addr(PEER), b"x").unwrap();
    assert!(s
        .on_client(udp("192.0.2.99:1234"), &w, T0 + 3, &mut p, &mut Counter(1))
        .is_empty());
    let _ = relay;
}

#[test]
fn the_relay_never_sends_to_forbidden_peers() {
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut s = server();
    let mut p = ports();
    let mut c = new_client(creds(&keys, ALICE, T0 / 1000 + 3600));
    let w = c.start(T0).unwrap();
    let (ev, _) = run(&mut s, &mut c, udp(CLIENT), vec![w], T0, &mut p);
    let relay = allocated(&ev).unwrap();
    let mut audits = 0;
    for peer in [
        "127.0.0.1:5000",
        "0.0.0.0:5000",
        "224.0.0.1:5000",
        "255.255.255.255:5000",
        "169.254.1.1:5000",
        "192.0.2.50:5061",
        "192.0.2.50:3478",
        "10.200.3.4:5000",
        "198.51.100.7:0",
        "[2001:db8::1]:5000",
    ] {
        let w = c.send(addr(peer), b"x").unwrap();
        for o in s.on_client(udp(CLIENT), &w, T0 + 5, &mut p, &mut Counter(1)) {
            match o {
                Out::Audit(Event::PeerDenied { .. }) => audits += 1,
                o => panic!("{peer}: {o:?}"),
            }
        }
    }
    // Audited once a minute, counted always.
    assert_eq!(audits, 1);
    assert_eq!(s.stats().peers_denied, 10);
    // Another address of the relay's IP (another relay port, not allocated here) is a fine
    // peer.
    let w = c.send(SocketAddr::new(relay.ip(), 50_123), b"x").unwrap();
    assert_eq!(
        s.on_client(udp(CLIENT), &w, T0 + 6, &mut p, &mut Counter(1))
            .len(),
        1
    );
}

#[test]
fn limits_per_user_bandwidth_and_idle_allocations() {
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut s = Turn::new(
        Config {
            max_per_user: 2,
            kbps: 8, // 1 byte per ms, 1000 bytes burst
            ..cfg()
        },
        Keys::new(&[SECRET]).unwrap(),
        [7; 32],
    );
    let mut p = ports();
    let mut clients = Vec::new();
    for i in 0..3 {
        let mut c = new_client(creds(&keys, ALICE, T0 / 1000 + 3600));
        let from = udp(&format!("192.0.2.10:{}", 40000 + i));
        let w = c.start(T0).unwrap();
        let (ev, _) = run(&mut s, &mut c, from, vec![w], T0, &mut p);
        clients.push((c, from, allocated(&ev), ev));
    }
    assert!(clients[0].2.is_some() && clients[1].2.is_some());
    assert!(clients[2]
        .3
        .iter()
        .any(|e| matches!(e, client::Event::Failed(500))));
    // Bandwidth: the burst passes, more in the same millisecond does not.
    let (c, from, _, _) = &mut clients[0];
    let w = c.send(addr(PEER), &[0u8; 900]).unwrap();
    assert_eq!(
        s.on_client(*from, &w, T0 + 1, &mut p, &mut Counter(1))
            .len(),
        1
    );
    let w = c.send(addr(PEER), &[0u8; 900]).unwrap();
    assert!(s
        .on_client(*from, &w, T0 + 1, &mut p, &mut Counter(1))
        .is_empty());
    assert_eq!(s.stats().over_bandwidth, 1);
    // Idle: the second allocation goes after its lifetime; the first had traffic and stays one
    // more lifetime.
    let out = s.tick(T0 + 600_000, &mut p);
    assert!(
        matches!(
            out.as_slice(),
            [Out::Audit(Event::Freed { why: "idle", .. })]
        ),
        "{out:?}"
    );
    assert_eq!(s.allocations(), 1);
    let out = s.tick(T0 + 1_200_000, &mut p);
    assert!(matches!(
        out.as_slice(),
        [Out::Audit(Event::Freed { why: "idle", .. })]
    ));
    assert_eq!(s.allocations(), 0);
    assert!(p.open.is_empty());
    // A token that runs out ends its allocation.
    let mut c = new_client(creds(&keys, ALICE, T0 / 1000 + 100));
    let w = c.start(T0).unwrap();
    let _ = run(&mut s, &mut c, udp(CLIENT), vec![w], T0, &mut p);
    assert_eq!(s.allocations(), 1);
    let out = s.tick(T0 + 100_000, &mut p);
    assert!(matches!(
        out.as_slice(),
        [Out::Audit(Event::Freed {
            why: "token expired",
            ..
        })]
    ));
}

fn raw_allocate(version: Option<u32>, extra: &[(u16, Vec<u8>)], t: u8) -> Vec<u8> {
    let mut m = Turn::base(ALLOCATE, [t; 16]);
    if let Some(v) = version {
        m.push(stun::MS_VERSION, v.to_be_bytes().to_vec());
    }
    for (k, v) in extra {
        m.push(*k, v.clone());
    }
    m.encode().unwrap()
}

#[test]
fn malformed_input_is_ignored_and_challenges_are_rate_limited() {
    let mut s = server();
    let mut p = ports();
    let from = udp(CLIENT);
    let mut rfc = raw_allocate(Some(3), &[], 1);
    rfc[4..8].copy_from_slice(&stun::MAGIC_COOKIE.to_be_bytes());
    let mut no_cookie_first = Message::new(ALLOCATE, [2; 16]);
    no_cookie_first.push(stun::MS_VERSION, 3u32.to_be_bytes().to_vec());
    no_cookie_first.push(
        stun::MS_MAGIC_COOKIE,
        stun::MS_MAGIC_COOKIE_VALUE.to_be_bytes().to_vec(),
    );
    let mut truncated = raw_allocate(Some(3), &[], 3);
    truncated.truncate(30);
    // An Allocate in the RFC 5389 form is an RFC 8656 request now (SRV-SR-33): the SHA-256
    // challenge, never an MS-TURN answer.
    let out = s.on_client(from, &rfc, T0 - 5_000, &mut p, &mut Counter(1));
    let [Out::ToClient(_, b)] = out.as_slice() else {
        panic!("{out:?}")
    };
    assert!(is_rfc_stun(b));
    assert_eq!(code_of(b), Some(401));
    for bad in [
        vec![],
        vec![0xff; 40],
        no_cookie_first.encode().unwrap(),
        truncated,
        vec![0u8; 1501],
    ] {
        assert!(s
            .on_client(from, &bad, T0, &mut p, &mut Counter(1))
            .is_empty());
    }
    // Raw data without an allocation, Send and Set Active Destination without one.
    assert!(s
        .on_client(from, b"rtp", T0, &mut p, &mut Counter(1))
        .is_empty());
    let mut sad = Turn::base(SET_ACTIVE_DESTINATION, [4; 16]);
    sad.push(stun::DESTINATION_ADDRESS, stun::encode_address(addr(PEER)));
    let out = s.on_client(from, &sad.encode().unwrap(), T0, &mut p, &mut Counter(1));
    let Some(Out::ToClient(_, b)) = out.first() else {
        panic!()
    };
    assert_eq!(
        stun::decode_error(Message::decode(b).unwrap().get(stun::ERROR_CODE).unwrap())
            .unwrap()
            .0,
        437
    );
    // The challenge carries realm, nonce and our version, no integrity.
    let out = s.on_client(
        from,
        &raw_allocate(Some(3), &[], 5),
        T0,
        &mut p,
        &mut Counter(1),
    );
    let Some(Out::ToClient(_, b)) = out.first() else {
        panic!()
    };
    let m = Message::decode(b).unwrap();
    assert_eq!(
        stun::decode_error(m.get(stun::ERROR_CODE).unwrap())
            .unwrap()
            .0,
        401
    );
    assert_eq!(m.get(stun::REALM), Some(&b"\"commscraft\""[..]));
    assert!(m.get(stun::NONCE).is_some() && m.get(stun::MESSAGE_INTEGRITY).is_none());
    assert_eq!(m.get(stun::MS_VERSION), Some(&3u32.to_be_bytes()[..]));
    // At most 20 a second per source; another source still gets its answer.
    let mut answered = 1;
    for i in 0..50u8 {
        answered += s
            .on_client(
                from,
                &raw_allocate(Some(3), &[], i),
                T0 + 10,
                &mut p,
                &mut Counter(1),
            )
            .len();
    }
    assert_eq!(answered, 20);
    // Loopback (the node's own A/V MCU) is not limited.
    let local: usize = (0..50u8)
        .map(|i| {
            s.on_client(
                udp("127.0.0.1:40000"),
                &raw_allocate(Some(3), &[], i),
                T0 + 10,
                &mut p,
                &mut Counter(1),
            )
            .len()
        })
        .sum();
    assert_eq!(local, 50);
    assert_eq!(
        s.on_client(
            udp("192.0.2.77:1"),
            &raw_allocate(Some(3), &[], 1),
            T0 + 10,
            &mut p,
            &mut Counter(1)
        )
        .len(),
        1
    );
    assert_eq!(
        s.on_client(
            from,
            &raw_allocate(Some(3), &[], 1),
            T0 + 1010,
            &mut p,
            &mut Counter(1)
        )
        .len(),
        1
    );
}

#[test]
fn sha1_clients_and_unknown_attributes_are_refused() {
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut s = server();
    let mut p = ports();
    let from = udp(CLIENT);
    let t = keys.issue(ALICE, T0 / 1000 + 3600).unwrap();
    let challenge = s.on_client(
        from,
        &raw_allocate(Some(2), &[], 1),
        T0,
        &mut p,
        &mut Counter(1),
    );
    let Some(Out::ToClient(_, b)) = challenge.first() else {
        panic!()
    };
    let m = Message::decode(b).unwrap();
    let (realm, nonce) = (
        m.get(stun::REALM).unwrap().to_vec(),
        m.get(stun::NONCE).unwrap().to_vec(),
    );
    let signed = |version: u32, extra: &[(u16, Vec<u8>)], sha256: bool, tr: u8| {
        let mut m = Turn::base(ALLOCATE, [tr; 16]);
        m.push(stun::MS_VERSION, version.to_be_bytes().to_vec());
        for (k, v) in extra {
            m.push(*k, v.clone());
        }
        m.push(stun::USERNAME, t.username.as_bytes().to_vec());
        m.push(stun::REALM, realm.clone());
        m.push(stun::NONCE, nonce.clone());
        let r = unquoted(&realm);
        let raw = m.encode().unwrap();
        if sha256 {
            let k =
                stun::ms_turn_sha256_key(&nonce, t.password.as_bytes(), t.username.as_bytes(), r);
            stun::with_integrity(raw, Integrity::LegacySha256(&k)).unwrap()
        } else {
            let k = stun::long_term_key(t.username.as_bytes(), r, t.password.as_bytes());
            stun::with_integrity(raw, Integrity::LegacySha1(&k)).unwrap()
        }
    };
    let code = |out: Vec<Out>| {
        out.iter().find_map(|o| match o {
            Out::ToClient(_, b) => Message::decode(b)
                .ok()?
                .get(stun::ERROR_CODE)
                .map(|e| stun::decode_error(e).unwrap().0),
            _ => None,
        })
    };
    // MS-Version 2 (HMAC-SHA-1): refused by default.
    assert_eq!(
        code(s.on_client(from, &signed(2, &[], false, 2), T0, &mut p, &mut Counter(1))),
        Some(400)
    );
    // A comprehension-required attribute we do not know: 420.
    assert_eq!(
        code(s.on_client(
            from,
            &signed(3, &[(0x0042, vec![1, 2, 3, 4])], true, 3),
            T0,
            &mut p,
            &mut Counter(1)
        )),
        Some(420)
    );
    // IPv6 asked for by an MS-Version 4 client, none here: 500 (§3.3.5.1, p. 46).
    assert_eq!(
        code(s.on_client(
            from,
            &signed(
                4,
                &[(stun::REQUESTED_ADDRESS_FAMILY, vec![2, 0, 0, 0])],
                true,
                4
            ),
            T0,
            &mut p,
            &mut Counter(1)
        )),
        Some(500)
    );
    assert_eq!(s.allocations(), 0);
    // With SHA-1 allowed by configuration it works.
    let mut s1 = Turn::new(
        Config {
            allow_sha1: true,
            ..cfg()
        },
        Keys::new(&[SECRET]).unwrap(),
        [7; 32],
    );
    let ch = s1.on_client(
        from,
        &raw_allocate(Some(2), &[], 1),
        T0,
        &mut p,
        &mut Counter(1),
    );
    assert_eq!(ch.len(), 1);
    // The nonce is the same key, address and second: valid for s1 as well.
    let out = s1.on_client(from, &signed(2, &[], false, 5), T0, &mut p, &mut Counter(1));
    assert_eq!(code(out), None);
    assert_eq!(s1.allocations(), 1);
}

#[test]
fn net_matching() {
    assert!(in_net(
        "10.200.3.4".parse().unwrap(),
        "10.200.0.0".parse().unwrap(),
        16
    ));
    assert!(!in_net(
        "10.201.3.4".parse().unwrap(),
        "10.200.0.0".parse().unwrap(),
        16
    ));
    assert!(in_net(
        "2001:db8::1".parse().unwrap(),
        "2001:db8::".parse().unwrap(),
        32
    ));
    assert!(in_net(
        "1.2.3.4".parse().unwrap(),
        "0.0.0.0".parse().unwrap(),
        0
    ));
    assert!(!in_net(
        "1.2.3.4".parse().unwrap(),
        "::".parse().unwrap(),
        0
    ));
    assert!(forbidden_ip("::ffff:127.0.0.1".parse().unwrap()));
    assert!(forbidden_ip("fe80::1".parse().unwrap()));
    assert!(!forbidden_ip("192.0.2.1".parse().unwrap()));
}

#[test]
fn two_clients_on_one_relay_meet_inside_it() {
    // Both clients relayed by the same relay: their data never leaves it (in Kubernetes the
    // way out and back in would change the source address).
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut s = server();
    let mut p = ports();
    let (ca, cb) = (udp(CLIENT), udp("192.0.2.11:40001"));
    let mut a = new_client(creds(&keys, ALICE, T0 / 1000 + 3600));
    let mut b = new_client(creds(&keys, "sip:bob@example.test", T0 / 1000 + 3600));
    let w = a.start(T0).unwrap();
    let ra = allocated(&run(&mut s, &mut a, ca, vec![w], T0, &mut p).0).unwrap();
    let w = b.start(T0).unwrap();
    let rb = allocated(&run(&mut s, &mut b, cb, vec![w], T0, &mut p).0).unwrap();
    // bob opens the way to alice's relay address (alice has no permission yet: dropped).
    let w = b.send(ra, b"open").unwrap();
    assert!(s
        .on_client(cb, &w, T0 + 1, &mut p, &mut Counter(1))
        .is_empty());
    // alice to bob's relay address: a Data Indication to bob from alice's relay address.
    let w = a.send(rb, b"hello bob").unwrap();
    let out = s.on_client(ca, &w, T0 + 2, &mut p, &mut Counter(1));
    assert!(
        out.iter()
            .all(|o| matches!(o, Out::ToClient(to, _) if *to == cb)),
        "{out:?}"
    );
    let ev = deliver(&mut b, out, T0 + 2);
    assert!(ev.iter().any(|e| matches!(e, client::Event::Data { from: Some(f), data } if *f == ra && data == b"hello bob")), "{ev:?}");
    // And back, then raw data both ways after Set Active Destination.
    let w = b.send(ra, b"hello alice").unwrap();
    let ev = deliver(
        &mut a,
        s.on_client(cb, &w, T0 + 3, &mut p, &mut Counter(1)),
        T0 + 3,
    );
    assert!(ev
        .iter()
        .any(|e| matches!(e, client::Event::Data { from: Some(f), .. } if *f == rb)));
    for (c, from, to) in [(&mut a, ca, rb), (&mut b, cb, ra)] {
        let w = c.set_active(to, T0 + 4).unwrap();
        let ev = deliver(
            c,
            s.on_client(from, &w, T0 + 4, &mut p, &mut Counter(1)),
            T0 + 4,
        );
        assert!(
            ev.iter()
                .any(|e| matches!(e, client::Event::ActiveDestination(_))),
            "{ev:?}"
        );
    }
    let w = a.send_raw(b"rtp").unwrap();
    let out = s.on_client(ca, &w, T0 + 5, &mut p, &mut Counter(1));
    assert!(
        matches!(out.as_slice(), [Out::ToClient(to, d)] if *to == cb && d == b"rtp"),
        "{out:?}"
    );
}

fn allocated_both(events: &[client::Event]) -> Option<(SocketAddr, Option<SocketAddr>)> {
    events.iter().find_map(|e| match e {
        client::Event::Allocated {
            relayed, alternate, ..
        } => Some((*relayed, *alternate)),
        _ => None,
    })
}

/// [MS-TURN] §3.3.5.1 (pp. 45–46), §2.2.2.15 (p. 31), §2.2.2.23 (p. 37): an MS-Version 4
/// client gets both families without Requested Address Family, one with it; a relay without
/// IPv6 gives IPv4 and refuses IPv6 only (500). Data takes the relay of the peer's family;
/// teardown frees both ports.
#[test]
fn ipv6_relays_for_version_4_clients() {
    const PEER6: &str = "[2001:db8::7]:50000";
    let keys = Keys::new(&[SECRET]).unwrap();
    let with6 = || {
        Turn::new(
            Config {
                ipv6: true,
                ..cfg()
            },
            Keys::new(&[SECRET]).unwrap(),
            [7; 32],
        )
    };
    let from = udp(CLIENT);

    // Both families.
    let mut s = with6();
    let mut p = ports();
    let mut c = new_client(creds(&keys, ALICE, T0 / 1000 + 3600));
    let first = c.start(T0).unwrap();
    let (events, other) = run(&mut s, &mut c, from, vec![first], T0, &mut p);
    let (r4, r6) = allocated_both(&events).expect("allocated");
    let r6 = r6.expect("an IPv6 relay");
    assert!(r4.is_ipv4() && r6.is_ipv6());
    assert_eq!(p.open.len(), 2);
    assert!(matches!(other.as_slice(),
        [Out::Audit(Event::Allocated { relay, relay6: Some(a), .. })] if *relay == r4 && *a == r6));
    // Send to an IPv6 peer leaves from the IPv6 relay; the answer on it reaches the client.
    let w = c.send(addr(PEER6), b"v6").unwrap();
    let out = s.on_client(from, &w, T0 + 10, &mut p, &mut Counter(1));
    assert_eq!(
        out,
        vec![Out::ToPeer {
            relay: r6,
            peer: addr(PEER6),
            data: b"v6".to_vec()
        }]
    );
    let w = c.send(addr(PEER), b"v4").unwrap();
    let out = s.on_client(from, &w, T0 + 11, &mut p, &mut Counter(1));
    assert!(matches!(out.as_slice(), [Out::ToPeer { relay, .. }] if *relay == r4));
    let ev = deliver(
        &mut c,
        s.on_peer(r6, addr(PEER6), b"back", T0 + 20),
        T0 + 20,
    );
    assert!(ev.iter().any(|e| matches!(e,
        client::Event::Data { from: Some(f), data } if *f == addr(PEER6) && data == b"back")));
    let w = c.close(T0 + 30).unwrap();
    run(&mut s, &mut c, from, vec![w], T0 + 30, &mut p);
    assert_eq!(s.allocations(), 0);
    assert!(p.open.is_empty(), "{:?}", p.open);

    // No IPv6 port free: IPv4 alone.
    let mut s = with6();
    let mut p = ports();
    p.no6 = true;
    let mut c = new_client(creds(&keys, ALICE, T0 / 1000 + 3600));
    let first = c.start(T0).unwrap();
    let (events, _) = run(&mut s, &mut c, from, vec![first], T0, &mut p);
    let (r, alt) = allocated_both(&events).expect("allocated");
    assert!(r.is_ipv4() && alt.is_none());

    // IPv6 only.
    let mut s = with6();
    let mut p = ports();
    let mut c = new_client(creds(&keys, ALICE, T0 / 1000 + 3600));
    c.set_family(Some(2));
    let first = c.start(T0).unwrap();
    let (events, _) = run(&mut s, &mut c, from, vec![first], T0, &mut p);
    let (r, alt) = allocated_both(&events).expect("allocated");
    assert!(r.is_ipv6() && alt.is_none());
    assert_eq!(p.open.len(), 1);

    // A relay without IPv6: IPv4 for both, 500 for IPv6 only.
    let mut s = server();
    let mut p = ports();
    let mut c = new_client(creds(&keys, ALICE, T0 / 1000 + 3600));
    let first = c.start(T0).unwrap();
    let (events, _) = run(&mut s, &mut c, from, vec![first], T0, &mut p);
    let (r, alt) = allocated_both(&events).expect("allocated");
    assert!(r.is_ipv4() && alt.is_none());
    let mut s = server();
    let mut p = ports();
    let mut c = new_client(creds(&keys, ALICE, T0 / 1000 + 3600));
    c.set_family(Some(2));
    let first = c.start(T0).unwrap();
    let (events, _) = run(&mut s, &mut c, from, vec![first], T0, &mut p);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, client::Event::Failed(500))),
        "{events:?}"
    );
    assert!(p.open.is_empty());
}

/// Up to MS-Version 3 the server allocates IPv4 whatever the Requested Address Family says
/// (§3.3.5.1, p. 46).
#[test]
fn version_3_requests_get_ipv4_whatever_they_ask() {
    let mut s = Turn::new(
        Config {
            ipv6: true,
            ..cfg()
        },
        Keys::new(&[SECRET]).unwrap(),
        [7; 32],
    );
    let mut p = ports();
    let keys = Keys::new(&[SECRET]).unwrap();
    let t = keys.issue(ALICE, T0 / 1000 + 3600).unwrap();
    // Challenge, then an Allocate of version 3 asking for IPv6, signed like the client does.
    let from = udp(CLIENT);
    let out = s.on_client(
        from,
        &raw_allocate(Some(3), &[], 1),
        T0,
        &mut p,
        &mut Counter(1),
    );
    let Some(Out::ToClient(_, challenge)) = out.into_iter().next() else {
        panic!("no challenge")
    };
    let ch = stun::Message::decode(&challenge).unwrap();
    let nonce = ch.get(stun::NONCE).unwrap().to_vec();
    let realm = ch.get(stun::REALM).unwrap().to_vec();
    let mut m = Turn::base(ALLOCATE, [2; 16]);
    m.push(stun::MS_VERSION, 3u32.to_be_bytes().to_vec());
    m.push(stun::USERNAME, t.username.as_bytes().to_vec());
    m.push(stun::REALM, realm.clone());
    m.push(stun::NONCE, nonce.clone());
    m.push(stun::REQUESTED_ADDRESS_FAMILY, vec![2, 0, 0, 0]);
    let key = stun::ms_turn_sha256_key(
        &nonce,
        t.password.as_bytes(),
        t.username.as_bytes(),
        unquoted(&realm),
    );
    let w = stun::with_integrity(m.encode().unwrap(), Integrity::LegacySha256(&key)).unwrap();
    let out = s.on_client(from, &w, T0, &mut p, &mut Counter(1));
    assert!(
        out.iter()
            .any(|o| matches!(o, Out::Audit(Event::Allocated { relay, .. }) if relay.is_ipv4())),
        "{out:?}"
    );
    assert_eq!(p.open.len(), 1);
}

// ---- TURN after RFC 8656 (SRV-SR-33) ----

use client::rfc8656 as rfc_client;

fn new_rfc_client(c: client::Credentials) -> rfc_client::Client {
    let mut n = 0u8;
    rfc_client::Client::new(
        c,
        Box::new(move |b: &mut [u8]| {
            for x in b.iter_mut() {
                n = n.wrapping_add(29);
                *x = n;
            }
        }),
    )
}

/// As `run`, for the RFC 8656 client.
fn run_rfc(
    s: &mut Turn,
    c: &mut rfc_client::Client,
    from: Client,
    wires: Vec<Vec<u8>>,
    now: u64,
    p: &mut FakePorts,
) -> (Vec<client::Event>, Vec<Out>) {
    let mut events = Vec::new();
    let mut other = Vec::new();
    let mut queue: std::collections::VecDeque<Vec<u8>> = wires.into();
    let mut rounds = 0;
    // In sending order, as UDP delivers them without loss or reordering.
    while let Some(w) = queue.pop_front() {
        rounds += 1;
        assert!(rounds < 20);
        for o in s.on_client(from, &w, now, p, &mut Counter(1)) {
            match o {
                Out::ToClient(to, b) => {
                    assert_eq!(to, from);
                    let (ws, es) = c.on_packet(&b, now);
                    queue.extend(ws);
                    events.extend(es);
                }
                o => other.push(o),
            }
        }
    }
    (events, other)
}

fn rfc_allocated(
    s: &mut Turn,
    p: &mut FakePorts,
    keys: &Keys,
    from: Client,
) -> (rfc_client::Client, SocketAddr) {
    let mut c = new_rfc_client(creds(keys, ALICE, T0 / 1000 + 7200));
    let first = c.start(T0).unwrap();
    let (events, other) = run_rfc(s, &mut c, from, vec![first], T0, p);
    let relay = allocated(&events).expect("allocated");
    assert!(
        matches!(other.as_slice(), [Out::Audit(Event::Allocated { .. })]),
        "{other:?}"
    );
    (c, relay)
}

fn to_client(outs: &[Out]) -> Vec<Vec<u8>> {
    outs.iter()
        .filter_map(|o| match o {
            Out::ToClient(_, b) => Some(b.clone()),
            _ => None,
        })
        .collect()
}

/// SRV-SR-33: the CommSCraft RFC 8656 client allocates with SHA-256 credentials, installs a
/// permission, sends and receives indications, binds a channel, refreshes and deletes – on the
/// same listener as MS-TURN.
#[test]
fn the_rfc_8656_client_allocates_relays_binds_and_deletes() {
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut s = server();
    let mut p = ports();
    let from = udp(CLIENT);
    let (mut c, relay) = rfc_allocated(&mut s, &mut p, &keys, from);
    assert_eq!(relay.ip(), "192.0.2.50".parse::<IpAddr>().unwrap());
    assert_eq!(s.allocations(), 1);

    // CreatePermission, then the Send indication to the peer.
    let wires = c.send(addr(PEER), b"hello");
    assert_eq!(wires.len(), 2);
    let (ev, other) = run_rfc(&mut s, &mut c, from, wires, T0 + 10, &mut p);
    assert!(ev.is_empty(), "{ev:?}");
    assert_eq!(
        other,
        vec![Out::ToPeer {
            relay,
            peer: addr(PEER),
            data: b"hello".to_vec()
        }]
    );
    // The peer's answer comes as a Data indication; another IP is not permitted.
    assert!(s
        .on_peer(relay, addr("198.51.100.8:50000"), b"x", T0 + 20)
        .is_empty());
    let out = s.on_peer(relay, addr("198.51.100.7:50001"), b"hi", T0 + 20);
    let ev = deliver_rfc(&mut c, out, T0 + 20);
    assert_eq!(
        ev,
        vec![client::Event::Data {
            from: Some(addr("198.51.100.7:50001")),
            data: b"hi".to_vec()
        }]
    );

    // ChannelBind to the active destination, then ChannelData both ways.
    let w = c.set_active(addr(PEER), T0 + 30).unwrap();
    let (ev, _) = run_rfc(&mut s, &mut c, from, vec![w], T0 + 30, &mut p);
    assert_eq!(ev, vec![client::Event::ActiveDestination(addr(PEER))]);
    let w = c.send_raw(b"rtp").unwrap();
    assert_eq!(w, b"\x40\x00\x00\x03rtp");
    assert_eq!(
        s.on_client(from, &w, T0 + 40, &mut p, &mut Counter(1)),
        vec![Out::ToPeer {
            relay,
            peer: addr(PEER),
            data: b"rtp".to_vec()
        }]
    );
    // UDP ChannelData may carry padding (§12.5).
    assert_eq!(
        s.on_client(
            from,
            b"\x40\x00\x00\x03rtp\x00",
            T0 + 41,
            &mut p,
            &mut Counter(1)
        )
        .len(),
        1
    );
    let out = s.on_peer(relay, addr(PEER), b"rtp back", T0 + 50);
    assert_eq!(
        out,
        vec![Out::ToClient(from, b"\x40\x00\x00\x08rtp back".to_vec())]
    );
    assert_eq!(
        deliver_rfc(&mut c, out, T0 + 50),
        vec![client::Event::Data {
            from: Some(addr(PEER)),
            data: b"rtp back".to_vec()
        }]
    );
    // An unbound channel number: dropped.
    assert!(s
        .on_client(from, b"\x40\x01\x00\x01x", T0 + 51, &mut p, &mut Counter(1))
        .is_empty());

    // The client's timers: permission (240 s), refresh (450 s), channel (480 s) – all answered.
    for at in [240_100u64, 450_100, 480_100] {
        let (wires, ev) = c.on_tick(T0 + at);
        assert!(!wires.is_empty(), "{at}");
        assert!(ev.is_empty());
        let (ev, other) = run_rfc(&mut s, &mut c, from, wires, T0 + at, &mut p);
        assert!(ev.is_empty(), "{at}: {ev:?}");
        // Every refresh is accepted (a refused permission refresh gives the client no event).
        assert!(other.is_empty(), "{at}: {other:?}");
        // Between the permission's first expiry (300 s) and the channel refresh (480 s) the
        // peer still gets through: the permission refresh worked.
        if at == 240_100 {
            assert_eq!(s.on_peer(relay, addr(PEER), b"p", T0 + 350_000).len(), 1);
        }
    }
    // Still relaying after 600 s thanks to the refreshes.
    assert_eq!(
        s.on_client(
            from,
            b"\x40\x00\x00\x01y",
            T0 + 610_000,
            &mut p,
            &mut Counter(1)
        )
        .len(),
        1
    );
    assert!(s.tick(T0 + 700_000, &mut p).is_empty());

    // Delete: Refresh with LIFETIME 0.
    let w = c.close(T0 + 701_000).unwrap();
    let (_, other) = run_rfc(&mut s, &mut c, from, vec![w], T0 + 701_000, &mut p);
    assert!(
        matches!(
            other.as_slice(),
            [Out::Audit(Event::Freed { why: "deleted", .. })]
        ),
        "{other:?}"
    );
    assert!(c.relayed().is_none());
    assert_eq!(s.allocations(), 0);
    assert!(p.open.is_empty());
}

fn deliver_rfc(c: &mut rfc_client::Client, outs: Vec<Out>, now: u64) -> Vec<client::Event> {
    let mut ev = Vec::new();
    for b in to_client(&outs) {
        ev.extend(c.on_packet(&b, now).1);
    }
    ev
}

/// User, nonce, key, PASSWORD-ALGORITHMS, PASSWORD-ALGORITHM.
type Auth<'a> = (&'a [u8], &'a [u8], &'a [u8], Vec<u8>, Vec<u8>);

/// A hand-made RFC 8656 request; `auth`: user, nonce, key and the two algorithm values.
fn rfc_request(
    kind: u16,
    t: u8,
    attrs: &[(u16, Vec<u8>)],
    auth: Option<Auth<'_>>,
    sha1: bool,
) -> Vec<u8> {
    let mut m = Message::new(kind, Message::rfc5389_transaction([t; 12]));
    for (k, v) in attrs {
        m.push(*k, v.clone());
    }
    let Some((user, nonce, key, algs, alg)) = auth else {
        return m.encode().unwrap();
    };
    m.push(stun::USERNAME, user.to_vec());
    m.push(stun::REALM, b"commscraft".to_vec());
    m.push(stun::NONCE, nonce.to_vec());
    m.push(stun::PASSWORD_ALGORITHMS, algs);
    m.push(stun::PASSWORD_ALGORITHM, alg);
    let integrity = if sha1 {
        Integrity::Rfc5389(key)
    } else {
        Integrity::Sha256(key)
    };
    stun::with_integrity(m.encode().unwrap(), integrity).unwrap()
}

fn code_of(b: &[u8]) -> Option<u16> {
    let m = Message::decode(b).ok()?;
    stun::decode_error(m.get(stun::ERROR_CODE)?)
        .ok()
        .map(|(c, _)| c)
}

fn udp_transport() -> Vec<(u16, Vec<u8>)> {
    vec![(stun::REQUESTED_TRANSPORT, vec![17, 0, 0, 0])]
}

/// SRV-SR-33: SHA-256 only and bid-down prevention; wrong, foreign or expired credentials,
/// stale nonces and another user on the 5-tuple get no relay.
#[test]
fn rfc_8656_credentials_are_checked_without_bid_down() {
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut s = server();
    let mut p = ports();
    let from = udp(CLIENT);
    let t = keys.issue(ALICE, T0 / 1000 + 3600).unwrap();
    let user = t.username.as_bytes();
    let key = stun::long_term_key_sha256(user, b"commscraft", t.password.as_bytes());
    let sha = vec![0, 2, 0, 0];
    // The challenge: realm, a nonce with the cookie and Password algorithms, SHA-256 only.
    let out = s.on_client(
        from,
        &rfc_request(ALLOCATE, 1, &udp_transport(), None, false),
        T0,
        &mut p,
        &mut Counter(1),
    );
    let ch = to_client(&out);
    let m = Message::decode(&ch[0]).unwrap();
    assert_eq!(code_of(&ch[0]), Some(401));
    assert_eq!(m.get(stun::PASSWORD_ALGORITHMS), Some(&[0, 2, 0, 0][..]));
    let nonce = m.get(stun::NONCE).unwrap().to_vec();
    assert_eq!(rfc_client::nonce_features(&nonce), Some(1));
    // SHA-1 MESSAGE-INTEGRITY only: challenged again, never accepted.
    let r = rfc_request(
        ALLOCATE,
        2,
        &udp_transport(),
        Some((user, &nonce, &key, sha.clone(), sha.clone())),
        true,
    );
    assert_eq!(ask1(&mut s, &mut p, r, from, T0), Some(401));
    // MD5 chosen, or the algorithm list changed: 400.
    let r = rfc_request(
        ALLOCATE,
        3,
        &udp_transport(),
        Some((user, &nonce, &key, sha.clone(), vec![0, 1, 0, 0])),
        false,
    );
    assert_eq!(ask1(&mut s, &mut p, r, from, T0), Some(400));
    let r = rfc_request(
        ALLOCATE,
        4,
        &udp_transport(),
        Some((
            user,
            &nonce,
            &key,
            vec![0, 1, 0, 0, 0, 2, 0, 0],
            sha.clone(),
        )),
        false,
    );
    assert_eq!(ask1(&mut s, &mut p, r, from, T0), Some(400));
    // A nonce without our cookie: 438 with a fresh one.
    let r = rfc_request(
        ALLOCATE,
        5,
        &udp_transport(),
        Some((user, &nonce[13..], &key, sha.clone(), sha.clone())),
        false,
    );
    assert_eq!(ask1(&mut s, &mut p, r, from, T0), Some(438));
    // The wrong password: 401.
    let bad = stun::long_term_key_sha256(user, b"commscraft", b"guess");
    let r = rfc_request(
        ALLOCATE,
        6,
        &udp_transport(),
        Some((user, &nonce, &bad, sha.clone(), sha.clone())),
        false,
    );
    assert_eq!(ask1(&mut s, &mut p, r, from, T0), Some(401));
    // The nonce of another client address: 438.
    let r = rfc_request(
        ALLOCATE,
        7,
        &udp_transport(),
        Some((user, &nonce, &key, sha.clone(), sha.clone())),
        false,
    );
    assert_eq!(
        ask1(&mut s, &mut p, r, udp("192.0.2.11:40000"), T0),
        Some(438)
    );
    // An expired nonce (with a token still valid): 438.
    let long = keys.issue(ALICE, T0 / 1000 + 7200).unwrap();
    let lkey = stun::long_term_key_sha256(
        long.username.as_bytes(),
        b"commscraft",
        long.password.as_bytes(),
    );
    let r = rfc_request(
        ALLOCATE,
        8,
        &udp_transport(),
        Some((
            long.username.as_bytes(),
            &nonce,
            &lkey,
            sha.clone(),
            sha.clone(),
        )),
        false,
    );
    assert_eq!(ask1(&mut s, &mut p, r, from, T0 + 3_601_000), Some(438));
    // An expired token: 401.
    let old = keys.issue(ALICE, T0 / 1000 - 1).unwrap();
    let okey = stun::long_term_key_sha256(
        old.username.as_bytes(),
        b"commscraft",
        old.password.as_bytes(),
    );
    let r = rfc_request(
        ALLOCATE,
        9,
        &udp_transport(),
        Some((
            old.username.as_bytes(),
            &nonce,
            &okey,
            sha.clone(),
            sha.clone(),
        )),
        false,
    );
    assert_eq!(ask1(&mut s, &mut p, r, from, T0), Some(401));
    assert_eq!(s.allocations(), 0);
    // Right: allocated; the answer verifies with the key.
    let r = rfc_request(
        ALLOCATE,
        10,
        &udp_transport(),
        Some((user, &nonce, &key, sha.clone(), sha.clone())),
        false,
    );
    let out = s.on_client(from, &r, T0, &mut p, &mut Counter(1));
    let ok = to_client(&out);
    assert_eq!(
        stun::verify_integrity(&ok[0], Integrity::Sha256(&key)),
        Ok(())
    );
    assert_eq!(stun::verify_fingerprint(&ok[0]), Ok(()));
    // A retransmission gets the same answer, no second allocation.
    let again = to_client(&s.on_client(from, &r, T0 + 100, &mut p, &mut Counter(1)));
    assert_eq!(again, ok);
    assert_eq!(s.allocations(), 1);
    // Another user on the same 5-tuple: 441.
    let bob = keys
        .issue("sip:bob@example.test", T0 / 1000 + 3600)
        .unwrap();
    let bkey = stun::long_term_key_sha256(
        bob.username.as_bytes(),
        b"commscraft",
        bob.password.as_bytes(),
    );
    let r = rfc_request(
        rfc::REFRESH,
        11,
        &[],
        Some((
            bob.username.as_bytes(),
            &nonce,
            &bkey,
            sha.clone(),
            sha.clone(),
        )),
        false,
    );
    assert_eq!(ask1(&mut s, &mut p, r, from, T0), Some(441));
    // A second Allocate on the 5-tuple: 437.
    let r = rfc_request(
        ALLOCATE,
        12,
        &udp_transport(),
        Some((user, &nonce, &key, sha.clone(), sha.clone())),
        false,
    );
    assert_eq!(ask1(&mut s, &mut p, r, from, T0), Some(437));
}

/// SRV-SR-33: the peer policy, transports, families, channel rules and the RFC timers.
#[test]
fn rfc_8656_policy_channels_and_timers() {
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut s = server();
    let mut p = ports();
    let from = udp(CLIENT);
    let t = keys.issue(ALICE, T0 / 1000 + 7200).unwrap();
    let user = t.username.as_bytes();
    let key = stun::long_term_key_sha256(user, b"commscraft", t.password.as_bytes());
    let sha = vec![0, 2, 0, 0];
    let ch = to_client(&s.on_client(
        from,
        &rfc_request(ALLOCATE, 1, &udp_transport(), None, false),
        T0,
        &mut p,
        &mut Counter(1),
    ));
    let nonce = Message::decode(&ch[0])
        .unwrap()
        .get(stun::NONCE)
        .unwrap()
        .to_vec();
    let auth = || {
        Some((
            user,
            nonce.as_slice(),
            key.as_slice(),
            sha.clone(),
            sha.clone(),
        ))
    };
    // Refresh, CreatePermission and ChannelBind without an allocation: 437.
    assert_eq!(
        ask2(
            &mut s,
            &mut p,
            from,
            rfc_request(rfc::REFRESH, 2, &[], auth(), false),
            T0
        ),
        Some(Some(437))
    );
    // TCP: 442; no transport: 400; IPv6 without IPv6 relays: 440; unknown attribute: 420.
    assert_eq!(
        ask2(
            &mut s,
            &mut p,
            from,
            rfc_request(
                ALLOCATE,
                3,
                &[(stun::REQUESTED_TRANSPORT, vec![6, 0, 0, 0])],
                auth(),
                false
            ),
            T0
        ),
        Some(Some(442))
    );
    assert_eq!(
        ask2(
            &mut s,
            &mut p,
            from,
            rfc_request(ALLOCATE, 4, &[], auth(), false),
            T0
        ),
        Some(Some(400))
    );
    let mut v6 = udp_transport();
    v6.push((stun::REQUESTED_ADDRESS_FAMILY, vec![2, 0, 0, 0]));
    assert_eq!(
        ask2(
            &mut s,
            &mut p,
            from,
            rfc_request(ALLOCATE, 5, &v6, auth(), false),
            T0
        ),
        Some(Some(440))
    );
    let mut even = udp_transport();
    even.push((stun::EVEN_PORT, vec![0x80, 0, 0, 0]));
    assert_eq!(
        ask2(
            &mut s,
            &mut p,
            from,
            rfc_request(ALLOCATE, 6, &even, auth(), false),
            T0
        ),
        Some(Some(420))
    );
    // Allocated, lifetime 60 s.
    let mut a = udp_transport();
    a.push((stun::LIFETIME, 60u32.to_be_bytes().to_vec()));
    assert_eq!(
        ask2(
            &mut s,
            &mut p,
            from,
            rfc_request(ALLOCATE, 7, &a, auth(), false),
            T0
        ),
        Some(None)
    );
    let relay = SocketAddr::new("192.0.2.50".parse().unwrap(), 50_001);
    let xor = |peer: &str, t: u8| {
        (
            stun::XOR_PEER_ADDRESS,
            stun::encode_xor_address(addr(peer), &Message::rfc5389_transaction([t; 12])),
        )
    };
    // Forbidden peers: 403 (loopback, the relay's service port, denied network); IPv6: 443.
    for (i, peer) in ["127.0.0.1:5000", "192.0.2.50:5061", "10.200.1.1:5000"]
        .iter()
        .enumerate()
    {
        let tid = 20 + i as u8;
        let out = s.on_client(
            from,
            &rfc_request(
                rfc::CREATE_PERMISSION,
                tid,
                &[xor(peer, tid)],
                auth(),
                false,
            ),
            T0,
            &mut p,
            &mut Counter(1),
        );
        assert_eq!(code_of(&to_client(&out)[0]), Some(403), "{peer}");
    }
    assert_eq!(
        ask2(
            &mut s,
            &mut p,
            from,
            rfc_request(
                rfc::CREATE_PERMISSION,
                30,
                &[xor("[2001:db8::7]:5000", 30)],
                auth(),
                false
            ),
            T0
        ),
        Some(Some(443))
    );
    // A Send indication without a permission and peer data without one: dropped.
    let send = |t: u8| {
        let mut m = Message::new(rfc::SEND_INDICATION, Message::rfc5389_transaction([t; 12]));
        m.push(
            stun::XOR_PEER_ADDRESS,
            stun::encode_xor_address(addr(PEER), &m.transaction),
        );
        m.push(stun::DATA, b"x".to_vec());
        m.encode().unwrap()
    };
    assert!(s
        .on_client(from, &send(31), T0, &mut p, &mut Counter(1))
        .is_empty());
    assert!(s.on_peer(relay, addr(PEER), b"x", T0).is_empty());
    // Channel numbers out of range and bad bindings: 400.
    let bind = |n: u16, peer: &str, t: u8| {
        rfc_request(
            rfc::CHANNEL_BIND,
            t,
            &[
                (stun::CHANNEL_NUMBER, [n.to_be_bytes(), [0, 0]].concat()),
                xor(peer, t),
            ],
            auth(),
            false,
        )
    };
    assert_eq!(
        ask2(&mut s, &mut p, from, bind(0x3fff, PEER, 32), T0),
        Some(Some(400))
    );
    assert_eq!(
        ask2(&mut s, &mut p, from, bind(0x5000, PEER, 33), T0),
        Some(Some(400))
    );
    assert_eq!(
        ask2(&mut s, &mut p, from, bind(0x4000, PEER, 34), T0),
        Some(None)
    );
    assert_eq!(
        ask2(&mut s, &mut p, from, bind(0x4000, "198.51.100.9:1", 35), T0),
        Some(Some(400)),
        "number taken"
    );
    assert_eq!(
        ask2(&mut s, &mut p, from, bind(0x4001, PEER, 36), T0),
        Some(Some(400)),
        "peer bound"
    );
    // The binding installed the permission: indications pass now.
    assert_eq!(
        s.on_client(from, &send(37), T0 + 1, &mut p, &mut Counter(1))
            .len(),
        1
    );
    // A Refresh at 50 s extends the allocation to 650 s.
    let mut l = vec![(stun::LIFETIME, 600u32.to_be_bytes().to_vec())];
    assert_eq!(
        ask2(
            &mut s,
            &mut p,
            from,
            rfc_request(rfc::REFRESH, 38, &l, auth(), false),
            T0 + 50_000
        ),
        Some(None)
    );
    // The permission ends after 300 s (the channel would last 600 s but needs it, §12).
    assert!(s.tick(T0 + 301_000, &mut p).is_empty());
    assert!(s.on_peer(relay, addr(PEER), b"x", T0 + 301_000).is_empty());
    assert!(s
        .on_client(
            from,
            b"\x40\x00\x00\x01x",
            T0 + 301_000,
            &mut p,
            &mut Counter(1)
        )
        .is_empty());
    // The lifetime is a hard expiry: traffic does not extend it, only a Refresh (which ended at
    // 650 s).
    assert!(s.tick(T0 + 640_000, &mut p).is_empty());
    let out = s.tick(T0 + 651_000, &mut p);
    assert!(
        matches!(
            out.as_slice(),
            [Out::Audit(Event::Freed { why: "expired", .. })]
        ),
        "{out:?}"
    );
    assert!(p.open.is_empty());
    l.clear();
}

/// SRV-SR-33: a 5-tuple with an MS-TURN allocation keeps raw RFC 5389 data (ICE checks to the
/// active destination) raw; it is never taken for an RFC 8656 request.
#[test]
fn ms_turn_raw_stun_stays_raw() {
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut s = server();
    let mut p = ports();
    let mut c = new_client(creds(&keys, ALICE, T0 / 1000 + 3600));
    let from = udp(CLIENT);
    let first = c.start(T0).unwrap();
    let (events, _) = run(&mut s, &mut c, from, vec![first], T0, &mut p);
    let relay = allocated(&events).unwrap();
    let w = c.send(addr(PEER), b"hello").unwrap();
    s.on_client(from, &w, T0 + 10, &mut p, &mut Counter(1));
    let w = c.set_active(addr(PEER), T0 + 20).unwrap();
    run(&mut s, &mut c, from, vec![w], T0 + 20, &mut p);
    let binding = Message::new(0x0001, Message::rfc5389_transaction([3; 12]))
        .encode()
        .unwrap();
    assert!(is_rfc_stun(&binding));
    assert_eq!(
        s.on_client(from, &binding, T0 + 30, &mut p, &mut Counter(1)),
        vec![Out::ToPeer {
            relay,
            peer: addr(PEER),
            data: binding.clone()
        }]
    );
    // Another 5-tuple without an allocation: an RFC Binding request is no TURN request – dropped.
    assert!(s
        .on_client(
            udp("192.0.2.12:40000"),
            &binding,
            T0,
            &mut p,
            &mut Counter(1)
        )
        .is_empty());
}

fn ask1(s: &mut Turn, p: &mut FakePorts, req: Vec<u8>, from: Client, now: u64) -> Option<u16> {
    let out = s.on_client(from, &req, now, p, &mut Counter(1));
    to_client(&out).first().and_then(|b| code_of(b))
}

fn ask2(
    s: &mut Turn,
    p: &mut FakePorts,
    from: Client,
    req: Vec<u8>,
    now: u64,
) -> Option<Option<u16>> {
    let out = s.on_client(from, &req, now, p, &mut Counter(1));
    to_client(&out).first().map(|b| code_of(b))
}

fn tls(remote: &str) -> Client {
    Client::Tls {
        remote: addr(remote),
        local: addr("192.0.2.50:443"),
    }
}

/// SRV-SR-33: RFC 8656 over TLS (§3.1) – the same allocation and relaying as over UDP;
/// ChannelData to the client is padded to four (§12.5); MS-TURN is not taken on a TLS
/// connection; the allocation ends with the connection.
#[test]
fn rfc_8656_over_tls() {
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut s = server();
    let mut p = ports();
    let from = tls(CLIENT);
    // MS-TURN on a TLS connection: not answered.
    assert!(s
        .on_client(
            from,
            &raw_allocate(Some(3), &[], 1),
            T0 - 5000,
            &mut p,
            &mut Counter(1)
        )
        .is_empty());
    let (mut c, relay) = rfc_allocated(&mut s, &mut p, &keys, from);
    assert_eq!(s.allocations(), 1);
    // Five bytes of peer data: 4 + 5 = 9 bytes, padded to 12 for the stream.
    let w = c.set_active(addr(PEER), T0 + 30).unwrap();
    let (ev, _) = run_rfc(&mut s, &mut c, from, vec![w], T0 + 30, &mut p);
    assert_eq!(ev, vec![client::Event::ActiveDestination(addr(PEER))]);
    let out = s.on_peer(relay, addr(PEER), b"hello", T0 + 40);
    let b = to_client(&out);
    assert_eq!(b, vec![b"\x40\x00\x00\x05hello\x00\x00\x00".to_vec()]);
    assert_eq!(frame_len(&b[0]), Frame::Len(12));
    // The client's padded ChannelData is taken as well.
    assert_eq!(
        s.on_client(
            from,
            b"\x40\x00\x00\x03rtp\x00",
            T0 + 41,
            &mut p,
            &mut Counter(1)
        ),
        vec![Out::ToPeer {
            relay,
            peer: addr(PEER),
            data: b"rtp".to_vec()
        }]
    );
    // The connection ends: so does the allocation and its relay port.
    let out = s.on_closed(from, &mut p);
    assert!(
        matches!(
            out.as_slice(),
            [Out::Audit(Event::Freed {
                why: "connection closed",
                ..
            })]
        ),
        "{out:?}"
    );
    assert_eq!(s.allocations(), 0);
    assert!(p.open.is_empty());
    assert!(s.on_closed(from, &mut p).is_empty());

    // With RFC 8656 switched off, a TLS connection gets nothing at all.
    let mut off = Turn::new(
        Config {
            rfc8656: false,
            ..cfg()
        },
        Keys::new(&[SECRET]).unwrap(),
        [7; 32],
    );
    let mut c = new_rfc_client(creds(&keys, ALICE, T0 / 1000 + 7200));
    let first = c.start(T0).unwrap();
    assert!(off
        .on_client(from, &first, T0, &mut p, &mut Counter(1))
        .is_empty());
}

/// SRV-SR-33: the TLS stream is cut only into STUN and ChannelData messages; anything else
/// closes the connection.
#[test]
fn tls_stream_framing_is_strict() {
    assert_eq!(frame_len(&[]), Frame::Incomplete);
    let mut stun = vec![0x00, 0x03, 0x00, 0x04];
    stun.resize(23, 0);
    assert_eq!(frame_len(&stun), Frame::Incomplete);
    stun.push(0);
    stun.extend_from_slice(&[0x40, 0x00]);
    assert_eq!(frame_len(&stun), Frame::Len(24));
    assert_eq!(frame_len(&[0x00, 0x03, 0x00, 0x06]), Frame::Invalid);
    assert_eq!(frame_len(&[0x40, 0x00, 0x00, 0x01, 1]), Frame::Incomplete);
    assert_eq!(
        frame_len(&[0x40, 0x00, 0x00, 0x01, 1, 0, 0, 0]),
        Frame::Len(8)
    );
    assert_eq!(frame_len(&[0x50, 0x00, 0x00, 0x00]), Frame::Invalid);
    assert_eq!(frame_len(&[0x80, 0x00, 0x00, 0x00]), Frame::Invalid);
    assert_eq!(frame_len(&[0xC0, 0x00, 0x00, 0x00]), Frame::Invalid);
}

/// SRV-SR-25 on every way out: an RFC 8656 permission is per IP, so a Send indication to the
/// permitted IP but a forbidden port (the relay's own service port, port 0) is dropped at the
/// one place that sends to peers; other ports of a permitted peer pass.
#[test]
fn rfc_8656_sends_obey_the_peer_policy_per_packet() {
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut s = server();
    let mut p = ports();
    let from = udp(CLIENT);
    let t = keys.issue(ALICE, T0 / 1000 + 7200).unwrap();
    let user = t.username.as_bytes();
    let key = stun::long_term_key_sha256(user, b"commscraft", t.password.as_bytes());
    let sha = vec![0, 2, 0, 0];
    let ch = to_client(&s.on_client(
        from,
        &rfc_request(ALLOCATE, 1, &udp_transport(), None, false),
        T0,
        &mut p,
        &mut Counter(1),
    ));
    let nonce = Message::decode(&ch[0])
        .unwrap()
        .get(stun::NONCE)
        .unwrap()
        .to_vec();
    let auth = || {
        Some((
            user,
            nonce.as_slice(),
            key.as_slice(),
            sha.clone(),
            sha.clone(),
        ))
    };
    assert_eq!(
        ask2(
            &mut s,
            &mut p,
            from,
            rfc_request(ALLOCATE, 2, &udp_transport(), auth(), false),
            T0
        ),
        Some(None)
    );
    let xor = |peer: &str, t: u8| {
        (
            stun::XOR_PEER_ADDRESS,
            stun::encode_xor_address(addr(peer), &Message::rfc5389_transaction([t; 12])),
        )
    };
    // Permissions for another relay port on the relay's own IP and for an outside peer.
    for (t, peer) in [(3, "192.0.2.50:50123"), (4, PEER)] {
        assert_eq!(
            ask2(
                &mut s,
                &mut p,
                from,
                rfc_request(rfc::CREATE_PERMISSION, t, &[xor(peer, t)], auth(), false),
                T0
            ),
            Some(None),
            "{peer}"
        );
    }
    let send = |peer: &str, t: u8| {
        let mut m = Message::new(rfc::SEND_INDICATION, Message::rfc5389_transaction([t; 12]));
        m.push(
            stun::XOR_PEER_ADDRESS,
            stun::encode_xor_address(addr(peer), &m.transaction),
        );
        m.push(stun::DATA, b"x".to_vec());
        m.encode().unwrap()
    };
    let denied = s.stats().peers_denied;
    for (t, peer) in [
        (10, "192.0.2.50:3478"),
        (11, "192.0.2.50:5061"),
        (12, "192.0.2.50:443"),
        (13, "198.51.100.7:0"),
    ] {
        assert!(
            s.on_client(from, &send(peer, t), T0 + 1, &mut p, &mut Counter(1))
                .is_empty(),
            "{peer}"
        );
    }
    assert_eq!(s.stats().peers_denied, denied + 4);
    // Fine ports of the permitted IPs still pass.
    for (t, peer) in [(20, "192.0.2.50:50123"), (21, "198.51.100.7:40000")] {
        let out = s.on_client(from, &send(peer, t), T0 + 2, &mut p, &mut Counter(1));
        assert!(
            out.iter()
                .any(|o| matches!(o, Out::ToPeer { peer: q, .. } if *q == addr(peer))),
            "{peer}: {out:?}"
        );
    }
}

/// SRV-SR-25: IPv6 forms that carry an IPv4 address a translator would reach are no peers.
#[test]
fn embedded_ipv4_forms_are_forbidden() {
    for ip in [
        "::127.0.0.1",
        "::10.0.0.1",
        "64:ff9b::a00:1",
        "64:ff9b:1::1",
        "2002:7f00:1::1",
        "::ffff:10.0.0.1",
    ] {
        assert!(forbidden_ip(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["2001:db8::1", "fd00::1", "2a00::1", "198.51.100.7"] {
        assert!(!forbidden_ip(ip.parse().unwrap()), "{ip}");
    }
}

/// SRV-SR-34: a revoked account's allocations are freed at once and its tokens – issued
/// before – get no new relay (MS-TURN and RFC 8656); other users are untouched; a restored
/// account's tokens count again; the revocation is forgotten after one token lifetime.
#[test]
fn revoked_accounts_lose_their_relays_and_tokens() {
    const BOB: &str = "sip:bob@example.test";
    let keys = Keys::new(&[SECRET]).unwrap();
    let mut s = Turn::new(
        Config {
            token_lifetime: 3600,
            ..cfg()
        },
        Keys::new(&[SECRET]).unwrap(),
        [7; 32],
    );
    let mut p = ports();
    let alice = || creds(&keys, ALICE, T0 / 1000 + 3600);
    let mut a = new_client(alice());
    let w = a.start(T0).unwrap();
    let (ev, _) = run(&mut s, &mut a, udp(CLIENT), vec![w], T0, &mut p);
    assert!(allocated(&ev).is_some());
    let mut b = new_client(creds(&keys, BOB, T0 / 1000 + 3600));
    let w = b.start(T0).unwrap();
    let (ev, _) = run(&mut s, &mut b, udp("192.0.2.11:40000"), vec![w], T0, &mut p);
    assert!(allocated(&ev).is_some());
    let out = s.revoke(&[ALICE.to_string()], &[], T0 + 1000, &mut p);
    assert!(
        matches!(
            out.as_slice(),
            [Out::Audit(Event::Freed {
                why: "account revoked",
                ..
            })]
        ),
        "{out:?}"
    );
    assert_eq!(s.allocations(), 1, "bob keeps his relay");
    // The same token again, MS-TURN: 436; RFC 8656: 401.
    let mut again = new_client(alice());
    let w = again.start(T0 + 2000).unwrap();
    let (ev, _) = run(
        &mut s,
        &mut again,
        udp("192.0.2.12:40000"),
        vec![w],
        T0 + 2000,
        &mut p,
    );
    assert!(
        ev.iter().any(|e| matches!(e, client::Event::Failed(436))),
        "{ev:?}"
    );
    let mut r = new_rfc_client(alice());
    let w = r.start(T0 + 2000).unwrap();
    let (ev, _) = run_rfc(
        &mut s,
        &mut r,
        udp("192.0.2.13:40000"),
        vec![w],
        T0 + 2000,
        &mut p,
    );
    assert!(
        ev.iter().any(|e| matches!(e, client::Event::Failed(401))),
        "{ev:?}"
    );
    // Restored: the token counts again.
    s.revoke(&[], &[ALICE.to_string()], T0 + 3000, &mut p);
    let mut back = new_client(alice());
    let w = back.start(T0 + 3000).unwrap();
    let (ev, _) = run(
        &mut s,
        &mut back,
        udp("192.0.2.14:40000"),
        vec![w],
        T0 + 3000,
        &mut p,
    );
    assert!(allocated(&ev).is_some(), "{ev:?}");
    // Revoked again, then forgotten after the token lifetime (no token of then is valid).
    s.revoke(&[ALICE.to_string()], &[], T0 + 4000, &mut p);
    let later = T0 + 4000 + 3_601_000;
    s.tick(later, &mut p);
    let fresh = creds(&keys, ALICE, later / 1000 + 3600);
    let mut f = new_client(fresh);
    let w = f.start(later).unwrap();
    let (ev, _) = run(
        &mut s,
        &mut f,
        udp("192.0.2.15:40000"),
        vec![w],
        later,
        &mut p,
    );
    assert!(allocated(&ev).is_some(), "{ev:?}");
}
