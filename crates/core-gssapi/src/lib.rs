//! Kerberos acceptor for the MS-SIPAE sign-in ([MS-SIPAE] 20250520 §3.3.5.2 step 4, p. 34:
//! "use it in the GSS_accept_security_context call … with the Mutual Authentication, Integrity,
//! and Identify parameters"; signatures with GSS_GetMIC / GSS_VerifyMIC, RFC 2743 §2.3.1–2.3.2).
//!
//! The service key comes from the keytab named by `KRB5_KTNAME` (set by the service unit, file
//! mode 0600, owned by the service user). Only the principals `sip/<fqdn>` (SIP sign-in) and, for
//! the certificate service of TLS-DSK, `HTTP/<host>` (HTTP Negotiate, RFC 4559) are acquired.
//!
//! Security by design (BSI profile, docs/bsi/krypto-abgleich.md K6): the keytab holds AES keys
//! only and `/etc/krb5.conf` restricts `permitted_enctypes` to the AES types; a context without
//! the integrity flag is refused; tokens and keys are never printed.

use commscraft_core_auth::{Accepted, Acceptor};
use commscraft_sipae::{Error as SipaeError, Mic};
use libgssapi::context::{ClientCtx, CtxFlags, SecurityContext, ServerCtx};
use libgssapi::credential::{Cred, CredUsage};
use libgssapi::name::Name;
use libgssapi::oid::{OidSet, GSS_MECH_KRB5, GSS_NT_HOSTBASED_SERVICE, GSS_NT_KRB5_PRINCIPAL};

/// Accepts Kerberos AP-REQ tokens for one service principal.
pub struct KerberosAcceptor {
    cred: Cred,
    /// SIP needs GSS_GetMIC/GSS_VerifyMIC; HTTP Negotiate inside TLS does not.
    require_integrity: bool,
    /// SRV-SR-47: the TLS channel binding of the HTTPS listener (`tls-server-end-point`), and
    /// whether a context must be bound to it.
    binding: Option<Vec<u8>>,
    require_binding: bool,
}

/// GSS_C_CHANNEL_BOUND_FLAG (MIT krb5 1.19 and later, `gssapi_ext.h`): the acceptor verified
/// the initiator's channel bindings against its own.
const CHANNEL_BOUND: u32 = 0x800;

impl std::fmt::Debug for KerberosAcceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KerberosAcceptor { cred: <redacted> }")
    }
}

impl KerberosAcceptor {
    /// Acquires the acceptor credential for `sip/<fqdn>` from the keytab.
    pub fn new(fqdn: &str) -> Result<Self, String> {
        Self::for_service("sip", fqdn, true)
    }

    /// Acquires the acceptor credential for `HTTP/<host>` (HTTP Negotiate inside TLS).
    pub fn http(host: &str) -> Result<Self, String> {
        Self::for_service("HTTP", host, false)
    }

    fn for_service(service: &str, fqdn: &str, require_integrity: bool) -> Result<Self, String> {
        let ok = !fqdn.is_empty()
            && fqdn.len() <= 253
            && fqdn.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            });
        if !ok {
            return Err("unusable server FQDN".into());
        }
        let spn = format!("{service}/{fqdn}");
        let name =
            Name::new(spn.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL)).map_err(|e| e.to_string())?;
        let mut mechs = OidSet::new();
        mechs.add(GSS_MECH_KRB5).map_err(|e| e.to_string())?;
        let cred = Cred::acquire(Some(&name), None, CredUsage::Accept, Some(&mechs))
            .map_err(|e| format!("no acceptor key for {spn} in the keytab ({e})"))?;
        Ok(Self {
            cred,
            require_integrity,
            binding: None,
            require_binding: false,
        })
    }

    /// SRV-SR-47: verify the channel bindings of HTTP Negotiate against `binding` (RFC 5929
    /// `tls-server-end-point`). A context with other bindings fails in the mechanism
    /// (GSS_S_BAD_BINDINGS, RFC 2743 §2.2.2); with `require`, a context without bindings is
    /// refused too.
    pub fn with_channel_binding(mut self, binding: Vec<u8>, require: bool) -> Self {
        self.binding = Some(binding);
        self.require_binding = require;
        self
    }
}

/// SRV-SR-47: the decision on a context's channel binding, apart from GSSAPI.
fn binding_ok(flags: u32, have_binding: bool, require: bool) -> Result<(), String> {
    if require && !(have_binding && flags & CHANNEL_BOUND != 0) {
        return Err("the Kerberos context is not bound to this TLS channel".into());
    }
    Ok(())
}

impl Acceptor for KerberosAcceptor {
    fn accept(&mut self, token: &[u8]) -> Result<Accepted, String> {
        let mut ctx = ServerCtx::new(Some(self.cred.clone()));
        // A mutual-authentication answer (AP-REP) is not sent back in SIP (§4.3, step 7).
        ctx.step(token, self.binding.as_deref())
            .map_err(|e| e.to_string())?;
        if !ctx.is_complete() {
            return Err("the Kerberos context needs another round trip".into());
        }
        let flags = ctx.flags().map_err(|e| e.to_string())?;
        if self.require_integrity && !flags.contains(CtxFlags::GSS_C_INTEG_FLAG) {
            return Err("the client context has no integrity protection".into());
        }
        binding_ok(flags.bits(), self.binding.is_some(), self.require_binding)?;
        let principal = ctx.source_name().map_err(|e| e.to_string())?.to_string();
        let lifetime = ctx.lifetime().ok().map(|d| d.as_secs());
        Ok(Accepted {
            principal,
            mic: Box::new(KerberosMic(ctx)),
            lifetime,
            valid_from: None,
        })
    }
}

/// GSS_GetMIC / GSS_VerifyMIC of an established server context.
pub struct KerberosMic(ServerCtx);

impl std::fmt::Debug for KerberosMic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KerberosMic { context: <redacted> }")
    }
}

impl Mic for KerberosMic {
    fn get_mic(&mut self, buffer: &[u8]) -> Result<Vec<u8>, SipaeError> {
        self.0
            .get_mic(buffer)
            .map(|b| b.to_vec())
            .map_err(|_| SipaeError::Mic)
    }

    fn verify_mic(&mut self, buffer: &[u8], token: &[u8]) -> bool {
        self.0.verify_mic(buffer, token).is_ok()
    }
}

/// Kerberos initiator for the directory import: a SASL GSSAPI bind to `ldap@<dc>` (RFC 4752)
/// with the server's own principal. Its key comes from the client keytab named by
/// `KRB5_CLIENT_KTNAME` (the same keytab file; set by the service unit); MIT krb5 gets the
/// initial ticket from it into the credential cache named by `KRB5CCNAME` (a `MEMORY:` cache).
pub struct KerberosInitiator {
    ctx: ClientCtx,
}

impl std::fmt::Debug for KerberosInitiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KerberosInitiator { context: <redacted> }")
    }
}

impl KerberosInitiator {
    /// `principal` is the server's account (e.g. `sip/host@REALM`), `host` the DC's name.
    pub fn ldap(principal: &str, host: &str) -> Result<Self, String> {
        let principal_ok = principal.len() <= 256
            && principal.matches('@').count() == 1
            && !principal.starts_with('@')
            && !principal.ends_with('@')
            && principal.bytes().all(|b| b.is_ascii_graphic());
        let host_ok = !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
        if !principal_ok || !host_ok {
            return Err("unusable principal or directory host".into());
        }
        let name = Name::new(principal.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL))
            .map_err(|e| e.to_string())?;
        let mut mechs = OidSet::new();
        mechs.add(GSS_MECH_KRB5).map_err(|e| e.to_string())?;
        let cred = Cred::acquire(Some(&name), None, CredUsage::Initiate, Some(&mechs))
            .map_err(|e| format!("no initiator credential for {principal} ({e})"))?;
        let target = Name::new(
            format!("ldap@{host}").as_bytes(),
            Some(GSS_NT_HOSTBASED_SERVICE),
        )
        .map_err(|e| e.to_string())?;
        // Mutual authentication; integrity for the wrapped layer negotiation (RFC 4752 §3.1).
        let flags = CtxFlags::GSS_C_MUTUAL_FLAG
            | CtxFlags::GSS_C_INTEG_FLAG
            | CtxFlags::GSS_C_SEQUENCE_FLAG;
        Ok(Self {
            ctx: ClientCtx::new(Some(cred), target, flags, Some(GSS_MECH_KRB5)),
        })
    }
}

impl commscraft_core_ldap::Gssapi for KerberosInitiator {
    fn step(
        &mut self,
        token: Option<&[u8]>,
        channel_binding: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, String> {
        self.ctx
            .step(token, channel_binding)
            .map(|t| t.map(|b| b.to_vec()))
            .map_err(|e| e.to_string())
    }

    fn is_complete(&self) -> bool {
        self.ctx.is_complete()
    }

    fn wrap(&mut self, msg: &[u8]) -> Result<Vec<u8>, String> {
        self.ctx
            .wrap(false, msg)
            .map(|b| b.to_vec())
            .map_err(|e| e.to_string())
    }

    fn unwrap(&mut self, msg: &[u8]) -> Result<Vec<u8>, String> {
        self.ctx
            .unwrap(msg)
            .map(|b| b.to_vec())
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SRV-SR-47: `require` needs the mechanism's confirmation; `verify` takes an unbound
    /// context (a wrong binding already fails inside GSSAPI).
    #[test]
    fn a_required_binding_needs_the_bound_flag() {
        let integ = CtxFlags::GSS_C_INTEG_FLAG.bits();
        assert!(binding_ok(integ | CHANNEL_BOUND, true, true).is_ok());
        assert!(binding_ok(integ, true, true).is_err());
        assert!(binding_ok(integ | CHANNEL_BOUND, false, true).is_err());
        assert!(binding_ok(integ, true, false).is_ok());
        assert!(binding_ok(integ, false, false).is_ok());
    }

    #[test]
    fn unusable_names_are_refused_before_gssapi_is_called() {
        for bad in ["", "a..b", "host/x", "x y", "-"] {
            let ok = KerberosAcceptor::new(bad).is_ok() || KerberosAcceptor::http(bad).is_ok();
            // "-" is syntactically a label; it fails later for lack of a keytab entry.
            assert!(!ok, "{bad}");
        }
        for (p, h) in [
            ("", "dc"),
            ("a@b@c", "dc"),
            ("svc@R", ""),
            ("svc@R", "dc/x"),
            ("@R", "dc"),
        ] {
            assert!(KerberosInitiator::ldap(p, h).is_err(), "{p} {h}");
        }
    }
}
