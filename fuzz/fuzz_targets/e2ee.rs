//! The delivery service of end-to-end meetings on its own (SRV-SR-54, SRV-SR-61, SRV-SR-62), in
//! the version the Core builds with: hostile bodies from three members in any order – whole
//! messages, parts of messages, joins, creations and leaves – straight into the wire decoder,
//! the assembler and the service, without the SIP and conferencing around it (the `conf`
//! target covers that path, more slowly). Also the credential request and response decoders.
//!
//! Besides "no panic": a decoded message encodes to the same message again, a message sent in
//! parts comes back whole, the service sends only to who is a member before or after the
//! message (the committer, the members, the ones it welcomes), and its member list never holds
//! anyone twice. A commit that names someone twice or adds a member never reaches the service:
//! the Core refuses it first (`core-conf`), and so does the target.
#![no_main]
use commscraft_e2ee::ds::{Ds, Out};
use commscraft_e2ee::wire::{Assembler, CredentialRequest, CredentialResponse, DsMessage};

const USERS: [&str; 3] = ["sip:alice@example.test", "sip:bob@example.test", "sip:carol@example.test"];

/// Every message the service sends goes to a member from before or after the step, or to a
/// user whose join it answers (its KeyPackage goes to the committer, the user gets Wait).
fn check(before: &[String], ds: &Ds, joining: Option<&str>, outs: &[Out]) {
    for o in outs {
        let to = o.to.as_str();
        assert!(
            before.iter().chain(ds.members()).any(|m| m == to) || Some(to) == joining,
            "sent to a non-member"
        );
    }
}

/// What the Core refuses before the service: a commit that names someone twice or adds a
/// member.
fn refused_by_the_core(ds: &Ds, m: &DsMessage) -> bool {
    let twice = |v: &[String]| v.iter().enumerate().any(|(i, a)| v.iter().skip(i + 1).any(|b| b == a));
    matches!(m, DsMessage::Commit { added, removed, .. }
        if twice(added) || twice(removed) || added.iter().any(|a| ds.members().contains(a)))
}

/// A decoded message encodes to itself; in parts it comes back whole.
fn round_trip(m: &DsMessage) {
    let body = m.encode();
    assert!(DsMessage::decode(&body).is_ok_and(|d| d == *m), "encode/decode differ");
    if let Some(parts) = m.encode_parts(7) {
        let mut a = Assembler::default();
        let mut whole = None;
        for p in parts.iter().rev() {
            if let Ok(Some(w)) = a.receive(p) {
                whole = Some(w);
            }
        }
        assert_eq!(whole.as_ref(), Some(m), "parts do not make the message");
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut ds = Ds::new();
    let mut assemblers: [Assembler; 3] = Default::default();
    let mut rest = data;
    // Frames: operation, user, length (2 octets), body.
    while let [op, user, l0, l1, tail @ ..] = rest {
        let n = usize::from(u16::from_be_bytes([*l0, *l1])).min(tail.len());
        let (body, next) = tail.split_at(n);
        rest = next;
        let u = usize::from(*user) % USERS.len();
        let uri = USERS[u];
        let before = ds.members().to_vec();
        match op % 6 {
            0 => {
                let (_reply, outs) = ds.join(uri, body.to_vec());
                check(&before, &ds, Some(uri), &outs);
            }
            1 => {
                let epoch = body.iter().fold(0u64, |e, b| e.wrapping_mul(31).wrapping_add(u64::from(*b)));
                let outs = ds.created(uri, epoch);
                check(&before, &ds, None, &outs);
            }
            2 => {
                let outs = ds.leave(uri);
                check(&before, &ds, None, &outs);
            }
            3 => {
                if let Ok(m) = DsMessage::decode(body) {
                    round_trip(&m);
                    if !refused_by_the_core(&ds, &m) {
                        if let Some(outs) = ds.receive(uri, m) {
                            check(&before, &ds, Some(uri), &outs);
                        }
                    }
                }
            }
            4 => {
                if let Some(a) = assemblers.get_mut(u) {
                    if let Ok(Some(m)) = a.receive(body) {
                        if !refused_by_the_core(&ds, &m) {
                            if let Some(outs) = ds.receive(uri, m) {
                                check(&before, &ds, Some(uri), &outs);
                            }
                        }
                    }
                }
            }
            _ => {
                let _ = CredentialRequest::decode(body);
                let _ = CredentialResponse::decode(body);
            }
        }
        let members = ds.members();
        for (i, m) in members.iter().enumerate() {
            assert!(!members.iter().skip(i + 1).any(|o| o == m), "a member twice");
        }
    }
});
