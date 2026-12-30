//! RFC 9174 contact negotiation and mutually authenticated TLS for IPN nodes.
use crate::tcpcl::{exchange_contact, exchange_session, SessionInit};
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslFiletype, SslMethod, SslStream, SslVerifyMode,
    SslVersion,
};
use std::{
    io::{self, Read, Write},
    path::Path,
};
use x509_parser::{extensions::GeneralName, prelude::*};

/// Verified TLS configuration built from an operator-provisioned trust store.
pub struct Credentials(SslContext);

/// Load the mission trust anchors, local certificate chain and matching PEM key.
/// TLS 1.3 and a verified peer certificate are required in both directions.
pub fn credentials(ca: &Path, chain: &Path, key: &Path) -> io::Result<Credentials> {
    let mut ctx = SslContextBuilder::new(SslMethod::tls())?;
    ctx.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    ctx.set_ca_file(ca)?;
    ctx.set_certificate_chain_file(chain)?;
    ctx.set_private_key_file(key, SslFiletype::PEM)?;
    ctx.check_private_key()?;
    ctx.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    Ok(Credentials(ctx.build()))
}

/// Both TCPCL transports expose the same bounded byte-stream interface.
pub trait Transport: Read + Write {}
impl<S: Read + Write> Transport for S {}

/// Bind the authenticated certificate to the IPN node ID in SESS_INIT. Compare
/// the explicitly tagged IA5String in the BundleEID otherName (RFC 9174 App. B).
fn identifies(der: &[u8], node: &str) -> bool {
    use x509_parser::der_parser::asn1_rs::{Any, Class, Tag};
    let Some(expected) = crate::bundle::Ipn::administrative_uri(node) else {
        return false;
    };
    let Ok(([], cert)) = X509Certificate::from_der(der) else {
        return false;
    };
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return false;
    };
    san.value.general_names.iter().any(|name| {
        let GeneralName::OtherName(oid, value) = name else {
            return false;
        };
        if oid.to_id_string() != "1.3.6.1.5.5.7.8.11" {
            return false;
        }
        let Ok(([], outer)) = Any::from_der(value) else {
            return false;
        };
        if outer.class() != Class::ContextSpecific
            || outer.tag() != Tag(0)
            || !outer.header.constructed()
        {
            return false;
        }
        let Ok(([], inner)) = Any::from_der(outer.data) else {
            return false;
        };
        inner.class() == Class::Universal
            && inner.tag() == Tag::Ia5String
            && !inner.header.constructed()
            && std::str::from_utf8(inner.data)
                .ok()
                .and_then(crate::bundle::Ipn::administrative_uri)
                == Some(expected)
    })
}

/// Exchange plaintext contact headers, upgrade to TLS before SESS_INIT when
/// credentials are configured, and authenticate the advertised node before returning.
pub fn negotiate<'a, S: Read + Write + 'a>(
    stream: S,
    active: bool,
    local: &SessionInit,
    tls: Option<&Credentials>,
) -> io::Result<(Box<dyn Transport + 'a>, SessionInit)> {
    let (session, peer) = negotiate_session(stream, active, local, tls)?;
    let stream: Box<dyn Transport> = match session {
        Session::Plain(s) => Box::new(s),
        Session::Secure(s) => Box::new(s),
    };
    Ok((stream, peer))
}

/// A negotiated duplex stream retaining access to buffered TLS input.
pub enum Session<S> {
    /// No TLS credentials were requested.
    Plain(S),
    /// TLS peer identity and advertised node have been validated.
    Secure(SslStream<S>),
}

impl<S: Read + Write> Session<S> {
    /// Borrow the same stream for both directions of this session.
    pub fn stream(&mut self) -> &mut dyn Transport {
        match self {
            Self::Plain(s) => s,
            Self::Secure(s) => s,
        }
    }

    /// Check decrypted bytes before waiting for more TCP input.
    pub fn buffered(&self) -> bool {
        matches!(self, Self::Secure(s) if s.ssl().pending() != 0)
    }
}

/// Perform the same negotiation as [`negotiate`] while retaining TLS readiness.
pub fn negotiate_session<S: Read + Write>(
    mut stream: S,
    active: bool,
    local: &SessionInit,
    tls: Option<&Credentials>,
) -> io::Result<(Session<S>, SessionInit)> {
    let offered = exchange_contact(&mut stream, active, tls.is_some())?;
    let Some(ctx) = tls else {
        let peer = exchange_session(&mut stream, active, local)?;
        return Ok((Session::Plain(stream), peer));
    };
    if !offered {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "peer did not offer required TCPCL TLS",
        ));
    }
    let mut secure = SslStream::new(Ssl::new(&ctx.0)?, stream)?;
    if active {
        secure.connect()
    } else {
        secure.accept()
    }
    .map_err(io::Error::other)?;
    let peer = exchange_session(&mut secure, active, local)?;
    let der = secure
        .ssl()
        .peer_certificate()
        .ok_or_else(|| io::Error::other("missing peer certificate"))?
        .to_der()?;
    if !identifies(&der, &peer.node_id) {
        secure.write_all(&[5, 0, 4])?;
        secure.flush()?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TLS peer certificate does not authenticate the TCPCL node ID",
        ));
    }
    Ok((Session::Secure(secure), peer))
}

#[cfg(all(
    test,
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod flight_checks {
    use super::*;
    // Exercise the SAN predicate in isolation. Negotiation and trust validation
    // remain covered separately by the mutual TLS integration suite.
    #[cfg(unix)]
    #[test]
    fn bind_only_ia5_dtn_other_name() {
        let output = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                "/dev/null",
                "-subj",
                "/CN=test",
                "-addext",
                "subjectAltName=otherName:1.3.6.1.5.5.7.8.11;IA5:ipn:10.0",
                "-outform",
                "DER",
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        let cert = output.stdout;
        assert!(identifies(&cert, "ipn:10.0"));
        let pattern = b"\x0b\xa0\x0a\x16\x08ipn:10.0";
        let start = cert
            .windows(pattern.len())
            .position(|s| s == pattern)
            .unwrap();
        // Single-field fixtures for the decoded name, never passed to TLS as credentials.
        for (offset, tag) in [
            (0, 12),
            (1, 0x60),
            (1, 0xa1),
            (1, 0x80),
            (3, 0x56),
            (3, 0x0c),
            (3, 0x36),
        ] {
            let mut other = cert.clone();
            other[start + offset] = tag;
            assert!(!identifies(&other, "ipn:10.0"));
        }
    }
}
