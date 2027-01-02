//! The delivery service of end-to-end meetings on its own (SRV-SR-54, SRV-SR-61, SRV-SR-62), in
//! the version the Core builds with: hostile bodies from three members in any order – whole
//! messages, parts of messages, joins, creations and leaves – straight into the wire decoder,
//! the assembler and the service, without the SIP and conferencing around it (the `conf`
//! target covers that path, more slowly). Also the credential request and response decoders.
//!
//! Besides "no panic": a decoded message encodes to the same message again, a message sent in
//! parts comes back whole, the service sends only to who is a member before or after the
//! message (the committer, the members, the ones it welcomes), and its member list never holds
//! anyone twice. What the Core refuses before the service (`core-conf`: a creation at another
//! epoch than 0; a commit not from the committer; one on the current epoch at the last epoch,
//! naming someone twice, adding a member or one who left and was not removed yet, or removing a
//! non-member) never reaches it here either; the committer's commit on another epoch goes to
//! the service, which answers it Stale.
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

/// The service with what the Core keeps and refuses around it (`core-conf` `Group`).
#[derive(Default)]
struct Core {
    ds: Ds,
    /// Members who left and whom no commit has removed yet.
    leaving: Vec<String>,
}

impl Core {
    fn leave(&mut self, uri: &str) -> Vec<Out> {
        if self.ds.members().iter().any(|m| m == uri) && !self.leaving.iter().any(|l| l == uri) {
            self.leaving.push(uri.to_owned());
        }
        let outs = self.ds.leave(uri);
        if self.ds.members().is_empty() {
            self.leaving.clear();
        }
        outs
    }

    fn refused(&self, uri: &str, m: &DsMessage) -> bool {
        let twice = |v: &[String]| v.iter().enumerate().any(|(i, a)| v.iter().skip(i + 1).any(|b| b == a));
        let members = self.ds.members();
        match m {
            DsMessage::Created { epoch } => *epoch != 0,
            DsMessage::Commit { .. } if self.ds.committer() != Some(uri) => true,
            DsMessage::Commit { epoch, added, removed, .. } if self.ds.epoch() == Some(*epoch) => {
                *epoch == u64::MAX
                    || twice(added)
                    || twice(removed)
                    || added.iter().any(|a| members.contains(a) || (self.leaving.contains(a) && !removed.contains(a)))
                    || removed.iter().any(|r| !members.contains(r) && !self.leaving.contains(r))
            }
            _ => false,
        }
    }

    /// A message the Core lets through: the service's answer, the Core's bookkeeping.
    fn receive(&mut self, uri: &str, m: DsMessage) -> Option<Vec<Out>> {
        if self.refused(uri, &m) {
            return None;
        }
        let removed = match &m {
            DsMessage::Commit { removed, .. } => removed.clone(),
            _ => Vec::new(),
        };
        let outs = self.ds.receive(uri, m)?;
        if outs.first().is_some_and(|o| matches!(o.message, DsMessage::Accepted { .. })) {
            self.leaving.retain(|l| !removed.contains(l));
        }
        Some(outs)
    }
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
    let mut core = Core::default();
    let mut assemblers: [Assembler; 3] = Default::default();
    let mut rest = data;
    // Frames: operation, user, length (2 octets), body.
    while let [op, user, l0, l1, tail @ ..] = rest {
        let n = usize::from(u16::from_be_bytes([*l0, *l1])).min(tail.len());
        let (body, next) = tail.split_at(n);
        rest = next;
        let u = usize::from(*user) % USERS.len();
        let uri = USERS[u];
        let before = core.ds.members().to_vec();
        match op % 6 {
            0 => {
                let (_reply, outs) = core.ds.join(uri, body.to_vec());
                check(&before, &core.ds, Some(uri), &outs);
            }
            1 => {
                // The creation as the Core lets it through (epoch 0).
                if let Some(outs) = core.receive(uri, DsMessage::Created { epoch: 0 }) {
                    check(&before, &core.ds, None, &outs);
                }
            }
            2 => {
                let outs = core.leave(uri);
                check(&before, &core.ds, None, &outs);
            }
            3 => {
                if let Ok(m) = DsMessage::decode(body) {
                    round_trip(&m);
                    if let Some(outs) = core.receive(uri, m) {
                        check(&before, &core.ds, Some(uri), &outs);
                    }
                }
            }
            4 => {
                if let Some(a) = assemblers.get_mut(u) {
                    if let Ok(Some(m)) = a.receive(body) {
                        if let Some(outs) = core.receive(uri, m) {
                            check(&before, &core.ds, Some(uri), &outs);
                        }
                    }
                }
            }
            _ => {
                let _ = CredentialRequest::decode(body);
                let _ = CredentialResponse::decode(body);
            }
        }
        let members = core.ds.members();
        for (i, m) in members.iter().enumerate() {
            assert!(!members.iter().skip(i + 1).any(|o| o == m), "a member twice");
        }
    }
});
