//! The certificates of web servers, checked by themselves.

use rcgen::KeyPair;
use rustls::pki_types::PrivatePkcs8KeyDer;

use super::*;
use crate::site::Site;

/// Checked against values computed apart from this code, for certificates
/// of the bytes `first`, `second` and `third`.
#[test]
fn a_chain_of_certificates_has_the_hash_a_line_gives() {
    let [first, second, third] =
        ["first", "second", "third"].map(|text| CertificateDer::from(text.as_bytes()));
    for (rest, expected) in [
        (&[][..], "p5N7ZLjKpY8Dchu2us9ceMsjX+vg5wsbhM2ZVBRhoI4"),
        (
            std::slice::from_ref(&second),
            "LzQWAyxTThs81Y8OBSjFqPV96lhreIsEDE+rDTcFXSg",
        ),
        (
            &[second.clone(), third],
            "YjOzTG4AvLEuIBirBpLvB/lpdYbB0oQkQzwaVCGR3j8",
        ),
    ] {
        assert_eq!(Some(hash_of(&first, rest)), crate::base64::decode(expected));
    }
}

/// A server that has the pinned certificate and not its key is refused.
#[tokio::test]
async fn a_pinned_certificate_without_its_key_is_refused() {
    let site = Site::new("bridge.example", 2020..2120);
    let verifier = Pinned {
        hash: site.hash(),
        provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    };
    let certificate = site.certificate();
    let signed = rustls::pki_types::PrivateKeyDer::from(PrivatePkcs8KeyDer::from(
        KeyPair::generate().unwrap().serialize_der(),
    ));
    let key = verifier
        .provider
        .key_provider
        .load_private_key(signed)
        .unwrap();
    let signer = key
        .choose_scheme(&verifier.supported_verify_schemes())
        .unwrap();
    let signature = signer.sign(b"message").unwrap();
    // As TLS writes it: the scheme, the length and the signature.
    let mut written = u16::from(signer.scheme()).to_be_bytes().to_vec();
    written.extend(u16::try_from(signature.len()).unwrap().to_be_bytes());
    written.extend(signature);
    let signed = <DigitallySignedStruct as rustls::internal::msgs::codec::Codec>::read(
        &mut rustls::internal::msgs::codec::Reader::init(&written),
    )
    .unwrap();
    assert!(
        verifier
            .verify_tls13_signature(b"message", certificate, &signed)
            .is_err()
    );
    assert!(
        verifier
            .verify_tls12_signature(b"message", certificate, &signed)
            .is_err()
    );
}
