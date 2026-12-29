# The CommSCraft Connect crates the core uses

The core takes 27 protocol crates of CommSCraft Connect (SIP, SDP, MS-SIPAE, ICE/STUN/TURN, RTP,
H.264 UC, conferencing, presence, end-to-end meetings …) as git dependencies pinned to one
release tag (`Cargo.toml`, `tag = "v…"`), so client and server speak the same code. The pin
moves on deliberately, not with every client release: the client's version says nothing about
the core by itself, because most client releases change only the client's own adapters and
interface.

## What decides a move
- A change in one of the 27 crates that the core needs (a protocol fix, a security fix, a new
  message), or a RustSec advisory for them: the pin moves at once.
- Otherwise the pin moves with the next core release that is tested in the lab anyway.
- Every move lists in its pull request the Connect commits between the old and the new tag that
  touch the 27 crates (`git log vOLD..vNEW -- crates/<name>` in the Connect repository) and says
  for each whether it changes behaviour the core relies on.

## The current pin
Pinned: **v2.2.0**. Connect is at 2.2.4. Between them, 7 commits touch the 27 crates
(checked 2026-12-29; inference from the diffs, the core's tests not yet run against 2.2.4):

| Commit | What changed in the shared crates | For the core |
|---|---|---|
| Connect #544 One content layer for end-to-end meeting content | `session`: the member whose commit added us (the welcomer) is kept with the group state and reported once, instead of with every message; wire format unchanged | none (client side) |
| Connect #551 Windows and macOS: client library and terminal client | `tlsdsk`: the owner-only directory and file of the client's TLS-DSK key moved into the crate `private-file` (brought along as a dependency); platform `cfg`s | none (same behaviour on Linux) |
| Connect #555 The three largest files split into modules | `session`: split into modules, no behaviour change | none |
| Connect #556, #557, #558 Docs for every public item | documentation comments, `missing_docs` enforced | none |
| Connect #562 Kerberos on Windows through SSPI | `register`: principal names moved into a module of their own | none (same names) |

So none of them changes behaviour the core relies on; the pin moves to the next Connect tag with
the next core release.
