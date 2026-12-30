//! What the client is known by in one connection to a volunteer: a key made
//! for it, and a certificate it signs itself.
//!
//! The certificate has the form browsers give theirs, since DTLS 1.2 shows it
//! to whoever watches.

use std::io::{Error, Result};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};

const DAY: Duration = Duration::from_hours(24);

pub(super) struct Identity {
    /// The certificate, and the key in the form of PKCS #8.
    pub(super) certificate: Vec<u8>,
    pub(super) key: Vec<u8>,
}

impl Identity {
    pub(super) fn new() -> Result<Self> {
        let random = SystemRandom::new();
        let algorithm = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let key = EcdsaKeyPair::generate_pkcs8(algorithm, &random).map_err(Error::other)?;
        let pair = EcdsaKeyPair::from_pkcs8(algorithm, key.as_ref()).map_err(Error::other)?;
        let mut serial = [0; 8];
        aws_lc_rs::rand::fill(&mut serial).map_err(Error::other)?;
        // A positive number that begins with no zero.
        let [first, ..] = &mut serial;
        *first = *first & 0x3f | 0x40;

        let now = SystemTime::now();
        let date = |time: Option<SystemTime>| {
            let time = Date::of(time.unwrap_or(now));
            let year = time.year.checked_rem(100).unwrap_or(0);
            let text = format!("{year:02}{:02}{:02}{}Z", time.month, time.day, time.clock);
            der(0x17, &[text.as_bytes()])
        };
        // ecdsa-with-SHA256
        let signed_by = der(0x30, &[&[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]]);
        // commonName
        let named = der(0x30, &[&[6, 3, 0x55, 4, 3], &der(0x0c, &[b"WebRTC"])]);
        let name = der(0x30, &[&der(0x31, &[&named])]);
        let validity = der(
            0x30,
            &[
                &date(now.checked_sub(DAY)),
                &date(now.checked_add(DAY.saturating_mul(30))),
            ],
        );
        // id-ecPublicKey on prime256v1
        let kind = der(
            0x30,
            &[
                &[6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1],
                &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7],
            ],
        );
        let public = der(0x30, &[&kind, &der(3, &[&[0], pair.public_key().as_ref()])]);
        let version = der(0xa0, &[&[2, 1, 2]]);
        let body = der(
            0x30,
            &[
                &version,
                &der(2, &[&serial]),
                &signed_by,
                &name,
                &validity,
                &name,
                &public,
            ],
        );
        let signature = pair.sign(&random, &body).map_err(Error::other)?;
        let certificate = der(
            0x30,
            &[&body, &signed_by, &der(3, &[&[0], signature.as_ref()])],
        );
        Ok(Self {
            certificate,
            key: key.as_ref().to_vec(),
        })
    }

    /// Returns the hash by which an offer names the certificate.
    pub(super) fn fingerprint(&self) -> [u8; 32] {
        fingerprint(&self.certificate)
    }
}

/// Returns the SHA-256 of `certificate`.
pub(super) fn fingerprint(certificate: &[u8]) -> [u8; 32] {
    let digest = digest::digest(&digest::SHA256, certificate);
    // The digest has this length.
    digest.as_ref().try_into().unwrap_or_default()
}

/// Returns `parts` as one value of DER.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let inside = parts.concat();
    let length = u16::try_from(inside.len()).unwrap_or(0);
    let [high, low] = length.to_be_bytes();
    let mut whole = match length {
        0..=0x7f => vec![tag, low],
        0x80..=0xff => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    whole.extend(inside);
    whole
}

/// A time in UTC, as a calendar has it.
pub(super) struct Date {
    pub(super) year: u64,
    pub(super) month: u64,
    pub(super) day: u64,
    /// The hour, minute and second, two digits each.
    pub(super) clock: String,
}

impl Date {
    pub(super) fn of(time: SystemTime) -> Self {
        let seconds = time
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let of = |divisor: u64, most: u64| {
            let whole = seconds.checked_div(divisor).unwrap_or(0);
            whole.checked_rem(most).unwrap_or(0)
        };
        let clock = format!("{:02}{:02}{:02}", of(3600, 24), of(60, 60), of(1, 60));
        let mut day = seconds.checked_div(86_400).unwrap_or(0);
        let mut year = 1970_u64;
        let is_leap = |year: u64| {
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
        };
        loop {
            let days = if is_leap(year) { 366 } else { 365 };
            match day.checked_sub(days) {
                // No clock is right that says more.
                Some(left) if year < 9999 => (day, year) = (left, year.saturating_add(1)),
                _ => break,
            }
        }
        let february = if is_leap(year) { 29 } else { 28 };
        let mut month = 1_u64;
        for days in [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30] {
            match day.checked_sub(days) {
                Some(left) => (day, month) = (left, month.saturating_add(1)),
                None => break,
            }
        }
        Self {
            year,
            month,
            day: day.min(30).saturating_add(1),
            clock,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_has_its_date() {
        for (seconds, expected) in [
            (0, "1970-01-01 000000"),
            (951_782_399, "2000-02-28 235959"),
            (951_782_400, "2000-02-29 000000"),
            (1_735_689_599, "2024-12-31 235959"),
            (4_107_542_400, "2100-03-01 000000"),
        ] {
            let time = UNIX_EPOCH
                .checked_add(Duration::from_secs(seconds))
                .unwrap();
            let date = Date::of(time);
            let read = format!(
                "{:04}-{:02}-{:02} {}",
                date.year, date.month, date.day, date.clock
            );
            assert_eq!(read, expected);
        }
        let last = UNIX_EPOCH.checked_add(Duration::from_secs(u64::MAX / 4));
        assert!(last.is_none_or(|last| Date::of(last).year == 9999));
    }

    /// rustls and its verifier read the certificate and check its signature.
    #[test]
    fn a_certificate_is_one_to_others() {
        let one = Identity::new().unwrap();
        let other = Identity::new().unwrap();
        assert_ne!(one.fingerprint(), other.fingerprint());
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(one.key.clone()).into();
        let chain = vec![one.certificate.clone().into()];
        // It also compares the key in the certificate with the key.
        rustls::sign::CertifiedKey::from_der(chain, key, &provider).unwrap();
    }
}
