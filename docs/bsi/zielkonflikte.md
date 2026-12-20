# Conflicts between the protocol profile and BSI "high"

Status: P0, 2026-12-15. All five are decided (owner, 2026-12-15); the chosen option is marked
**Decided** below.

## Z1 End-to-end encryption (APP.5.4.A14 H, GS++ KONF.14.1.2)
The SfB protocol family has hop-by-hop TLS for signalling and SRTP keys exchanged in SDP (SDES)
inside TLS; conferences mix media in the MCU. There is no end-to-end encryption for signalling,
and none for media in conferences. **Options:** (a) document the deviation and its compensations
(TLS on every hop, MCU as hardened encryption endpoint with security monitoring per APP.5.4.A18,
no external federation); (b) a CommSCraft-only extension later (e.g. MLS for IM, TR-02102-1 C.2).
**Decided:** (a) now; (b) is a later research item.

## Z2 Kerberos AES with HMAC-SHA1-96 (CON.1.A1, TR-02102-1 §5.2)
Active Directory's AES enctypes use HMAC-SHA1-96 (RFC 3962). The SHA-2 enctypes (RFC 8009) are
not offered by AD (**inference**, to check against the lab DC). The MAC sits inside TLS.
**Options:** (a) accept with justification (HMAC-SHA1 has no known practical forgery; protected
inside TLS 1.3); (b) TLS-DSK with client certificates as the only BSI-profile sign-in (no SHA-1);
(c) a non-AD KDC with RFC 8009. **Decided:** (a); (b) is offered as an optional stricter profile.

## Z3 Malware protection for text conversations (APP.5.4.A9 S)
Files go peer-to-peer or through the server depending on the feature. **Proposal:** an ICAP
interface (RFC 3507) for server-side file and attachment scanning, off by default. **Decided.**

## Z4 Multi-tenancy (GS++ KONF.6.6.1)
Not planned: one organisation per installation. **Decided.**

## Z5 Certified software (APP.6.A14 H)
**Decided:** certification (e.g. BSZ) stays open; the documentation is kept certification-ready
(OSCAL component definition, SBOM, reproducible builds).
