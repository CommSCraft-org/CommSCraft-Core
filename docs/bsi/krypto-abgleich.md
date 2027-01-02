# Protocol cryptography against BSI TR-02102 (2026-01)

Status: P0, 2026-12-15. Labels: **documented**, **recomputed**, **inference**, **open**.

| # | Protocol element | What the protocol uses | TR-02102 | Result | Server rule |
|---|---|---|---|---|---|
| K1 | SIP/HTTPS transport | TLS | TR-02102-2 2026-01 §3.1, p. 6: TLS 1.2 until 2031, TLS 1.3 recommended, 1.0/1.1 not | conforming if configured | TLS 1.3 preferred, 1.2 only with Table 3 suites; 1.0/1.1 off |
| K2 | TLS 1.3 cipher suites | implementation choice | TR-02102-2 Table 13, p. 14: `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_CCM_SHA256` | ChaCha20-Poly1305 is **not** listed | BSI profile: AES-GCM only (**inference**: rustls default must be narrowed) |
| K3 | TLS groups | implementation choice | TR-02102-2 p. 13: secp256r1/384r1, brainpool*tls13; hybrid ML-KEM announced | X25519 is **not** listed | BSI profile narrowed by the NIST transition timelines (curves under 384 bits deprecated, disallowed after 2027-12-31; SP 800-131A Rev. 3): hybrid SecP384r1MLKEM1024 first (announced hybrid, aws-lc-rs), then secp384r1; SecP256r1MLKEM768, secp256r1, X25519 and X25519MLKEM768 not offered |
| K4 | TLS signatures/certificates | own CA | TR-02102-2 p. 13–14: ECDSA P-256/P-384 (2032+), RSA-PSS | conforming | own CA with ECDSA P-384; RSA only where the client side requires it (**open**) |
| K5 | SRTP media | MS-SRTP: AES-CM-128, 80-bit tag; text says HMAC-SHA-256 with 160-bit key ([MS-SRTP] v20250520 §3.1.3.3.2, p. 12) | TR-02102-1 App. C.1, p. 89: AES-CM with HMAC-SHA1 allowed, may be truncated to 80 bits | conforming | **recomputed**: the client's test vector check shows the tag is HMAC-SHA1 (client repo evidence file 15, SS-05); AES-GCM SRTP not in the MS profile |
| K6 | Kerberos | AES enctypes of AD: `aes256-cts-hmac-sha1-96` | TR-02102-1 §5.2, p. 54–55: HMAC only with Table 4.1 hashes (p. 51: SHA-2/SHA-3); tag ≥ 96 | SHA-1 is not in Table 4.1 → **deviation** | see [zielkonflikte.md](zielkonflikte.md) Z2 |
| K7 | SIP message signatures (MS-SIPAE) Kerberos | GSS MIC of the Kerberos enctype | as K6 | **deviation** as K6 | inside TLS; see Z2 |
| K8 | SIP message signatures TLS-DSK | HMAC with the TLS-negotiated hash ([MS-SIPAE] v20250520 §3.2.5.1, p. 25) | follows the TLS suite | conforming with SHA-256/384 suites | TLS-DSK only with SHA-2 suites (**open**: which TLS version the clients use inside TLS-DSK) |
| K9 | NTLM | MD4/MD5/HMAC-MD5/RC4 | not in TR-02102 | not conforming | off in the BSI profile |
| K10 | HTTP Digest (MS-SIPAE) | MD5-sess / SHA256-sess | MD5 not recommended | MD5 not conforming | not offered |
| K11 | Data at rest | own choice | TR-02102-1: AES-GCM, key ≥ 128 (256 recommended for long-term) | – | AES-256-GCM, keys outside the database |
| K12 | Admin and cluster mTLS | own choice | as K1–K4 | – | TLS 1.3 only |
