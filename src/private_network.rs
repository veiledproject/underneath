//! A private Tor network that the application uses in place of the public
//! one: its directory authorities, whose consensus is the only one the
//! client trusts, and their relays, from which the client fetches it.
//!
//! This is for testing on a network the test controls, never for reaching
//! the public network: whoever runs a private network's authorities
//! chooses every relay its clients use.

use std::net::SocketAddr;

/// A directory authority of a private Tor network.
///
/// The client accepts the authority's signature on the network's
/// consensus, and fetches the directory from the relay the authority also
/// runs.
///
/// The values come from what C Tor's `tor-gencert` and
/// `tor --list-fingerprint` produce for an authority: its v3 identity, from
/// the `fingerprint` line of its `authority_certificate`; its relay's RSA
/// identity, from the relay's `fingerprint` file; and the relay's Ed25519
/// identity, from its `fingerprint-ed25519` file.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DirectoryAuthority {
    addr: SocketAddr,
    v3_identity: String,
    rsa_identity: String,
    ed25519_identity: String,
}

impl DirectoryAuthority {
    /// Creates the authority whose relay listens on its onion router port
    /// at `addr`.
    ///
    /// `v3_identity` and `rsa_identity` are in hexadecimal, as Tor writes a
    /// fingerprint, with spaces allowed between groups. `ed25519_identity`
    /// is in base64, as the `fingerprint-ed25519` file holds it.
    ///
    /// # Errors
    ///
    /// Returns an [`AuthorityError`] naming the first identity that is not
    /// valid.
    pub fn new(
        addr: SocketAddr,
        v3_identity: &str,
        rsa_identity: &str,
        ed25519_identity: &str,
    ) -> Result<Self, AuthorityError> {
        let hex = |text: &str| text.split_whitespace().collect::<String>();
        let (v3_identity, rsa_identity) = (hex(v3_identity), hex(rsa_identity));
        if !crate::arti::is_rsa_identity(&v3_identity) {
            return Err(AuthorityError::V3Identity);
        }
        if !crate::arti::is_rsa_identity(&rsa_identity) {
            return Err(AuthorityError::RsaIdentity);
        }
        let ed25519_identity = ed25519_identity.trim();
        if !crate::arti::is_ed25519_identity(ed25519_identity) {
            return Err(AuthorityError::Ed25519Identity);
        }
        Ok(Self {
            addr,
            v3_identity,
            rsa_identity,
            ed25519_identity: ed25519_identity.to_owned(),
        })
    }

    /// Returns the onion router port of the authority's relay.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) fn v3_identity(&self) -> &str {
        &self.v3_identity
    }

    pub(crate) fn rsa_identity(&self) -> &str {
        &self.rsa_identity
    }

    pub(crate) fn ed25519_identity(&self) -> &str {
        &self.ed25519_identity
    }
}

/// The identity of a [`DirectoryAuthority`] that could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthorityError {
    /// The v3 identity is not 40 hexadecimal digits.
    V3Identity,
    /// The relay's RSA identity is not 40 hexadecimal digits.
    RsaIdentity,
    /// The relay's Ed25519 identity is not 32 bytes in base64.
    Ed25519Identity,
}

impl std::fmt::Display for AuthorityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::V3Identity => "the authority's v3 identity is not 40 hexadecimal digits",
            Self::RsaIdentity => "the relay's RSA identity is not 40 hexadecimal digits",
            Self::Ed25519Identity => "the relay's Ed25519 identity is not 32 bytes in base64",
        })
    }
}

impl std::error::Error for AuthorityError {}

impl From<AuthorityError> for std::io::Error {
    /// Converts the error into an I/O error of kind
    /// `io::ErrorKind::InvalidInput`, which keeps it as its source.
    fn from(error: AuthorityError) -> Self {
        Self::new(std::io::ErrorKind::InvalidInput, error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V3: &str = "6AAEF07C151A471448123805617269B2C0E8D788";
    const RSA: &str = "8858 4302 E358 82D3 0E4D 4286 1FBE E048 6276 BC39";
    const ED: &str = "lHnbJGPofM3jXXeMasE7lNSpS8MI7aH8X4l6RQXPRwo";

    #[test]
    fn an_authority_is_read_from_what_tor_writes_of_it() {
        let addr: SocketAddr = "198.18.0.1:5000".parse().unwrap();
        let authority = DirectoryAuthority::new(addr, V3, RSA, &format!("{ED}\n")).unwrap();
        assert_eq!(authority.addr(), addr);
        assert_eq!(authority.v3_identity(), V3);
        assert_eq!(
            authority.rsa_identity(),
            "88584302E35882D30E4D42861FBEE0486276BC39"
        );
        assert_eq!(authority.ed25519_identity(), ED);
        for (v3, rsa, ed, wrong) in [
            ("6AAE", RSA, ED, AuthorityError::V3Identity),
            (V3, "not hex", ED, AuthorityError::RsaIdentity),
            (V3, RSA, "short", AuthorityError::Ed25519Identity),
        ] {
            assert_eq!(DirectoryAuthority::new(addr, v3, rsa, ed), Err(wrong));
        }
    }

    #[test]
    fn an_authority_no_connection_can_be_made_to_is_a_mistake() {
        for nowhere in ["0.0.0.0:5000", "[::]:5000", "[64:ff9b::7f00:1]:5000"] {
            let addr: SocketAddr = nowhere.parse().unwrap();
            let authority = DirectoryAuthority::new(addr, V3, RSA, ED).unwrap();
            let error = crate::Config::new("underneath-test")
                .private_network([authority])
                .check()
                .unwrap_err();
            assert_eq!(error.kind(), crate::ErrorKind::InvalidConfig);
            assert_eq!(error.endpoint(), Some(&crate::gate::Endpoint::Inet(addr)));
        }
    }

    #[test]
    fn a_private_networks_state_is_kept_under_a_name_of_its_own() {
        let addr: SocketAddr = "198.18.0.1:5000".parse().unwrap();
        let authority = || DirectoryAuthority::new(addr, V3, RSA, ED).unwrap();
        let on = |application: &str| crate::Config::new(application).private_network([authority()]);
        assert_eq!(
            on("lab").state_name().as_deref(),
            Some("lab.private-6aaef07c")
        );
        assert_eq!(
            crate::Config::new("lab").state_name().as_deref(),
            Some("lab")
        );
        assert_eq!(on("lab").keep(crate::Keep::Nothing).state_name(), None);
        // A name too long for a plain file name keeps nothing.
        assert_eq!(on(&"a".repeat(60)).state_name(), None);
    }
}
