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
    for bad in [
        vec![],
        vec![0xff; 40],
        rfc,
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
