//! LDAP client for the directory import of the CommsCraft Server: reads people and
//! groups from Microsoft AD or Samba AD over TLS with a Kerberos (SASL GSSAPI) bind.
//!
//! Sources: RFC 4511 (LDAPv3), RFC 4513 (authentication, TLS), RFC 4515 (filter strings),
//! RFC 4752 (SASL GSSAPI), RFC 2696 (paged results), RFC 5929 (tls-server-end-point),
//! [MS-ADTS] for the Active Directory attributes that Samba AD implements as well.

pub mod ber;
pub mod client;
pub mod import;
pub mod proto;

pub use client::{tls_config, Connection, Error, Gssapi, Target};
pub use import::Settings;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod testutil;
