//! The descriptions two sides of WebRTC give each other, as much of them as a
//! data channel takes.

use std::net::{IpAddr, SocketAddr};

/// The most addresses that are taken from an answer.
const MOST_ADDRESSES: usize = 24;

/// What a volunteer says of itself.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Answer {
    /// Its name and password for ICE.
    pub(super) name: String,
    pub(super) password: String,
    /// The hash of its certificate.
    pub(super) fingerprint: [u8; 32],
    /// Whether it leaves it to the client to open the connection.
    pub(super) waits: bool,
    /// Where it may be reached, with the priority of each.
    pub(super) addresses: Vec<(SocketAddr, u32)>,
}

impl Answer {
    /// Reads an answer. What is not known in it is left alone.
    pub(super) fn read(text: &str) -> Option<Self> {
        let (mut name, mut password, mut fingerprint) = (None, None, None);
        let mut waits = false;
        let mut addresses = Vec::new();
        for line in text.lines() {
            let Some(line) = line.strip_prefix("a=") else {
                continue;
            };
            let (key, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.trim();
            match key {
                "ice-ufrag" => name = is_ice(value, 4).then_some(value).or(name),
                "ice-pwd" => password = is_ice(value, 22).then_some(value).or(password),
                "fingerprint" => fingerprint = read_fingerprint(value).or(fingerprint),
                "setup" => waits = value == "passive",
                "candidate" if addresses.len() < MOST_ADDRESSES => {
                    if let Some(address) = candidate(value)
                        && !addresses.contains(&address)
                    {
                        addresses.push(address);
                    }
                }
                _ => {}
            }
        }
        Some(Self {
            name: name?.to_owned(),
            password: password?.to_owned(),
            fingerprint: fingerprint?,
            waits,
            addresses,
        })
    }
}

/// Returns whether `text` can be a name or password of ICE.
fn is_ice(text: &str, least: usize) -> bool {
    (least..=256).contains(&text.len())
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_' | b'=')
        })
}

fn read_fingerprint(value: &str) -> Option<[u8; 32]> {
    let (hash, digits) = value.split_once(' ')?;
    if !hash.eq_ignore_ascii_case("sha-256") {
        return None;
    }
    let bytes: Option<Vec<u8>> = digits
        .split(':')
        .map(|pair| {
            let is_pair = pair.len() == 2 && pair.bytes().all(|digit| digit.is_ascii_hexdigit());
            is_pair.then(|| u8::from_str_radix(pair, 16).ok())?
        })
        .collect();
    bytes?.try_into().ok()
}

/// Reads an address for UDP. One that is a name of the volunteer's own
/// network is of no use.
fn candidate(value: &str) -> Option<(SocketAddr, u32)> {
    let mut parts = value.split_ascii_whitespace().skip(1);
    if parts.next()? != "1" || !parts.next()?.eq_ignore_ascii_case("udp") {
        return None;
    }
    let priority = parts.next()?.parse().ok()?;
    let host: IpAddr = parts.next()?.parse().ok()?;
    let port = parts.next()?.parse().ok().filter(|port| *port > 0)?;
    Some((SocketAddr::new(host, port), priority))
}

/// Returns the client's description of itself: its `name` and `password` for
/// ICE, the hash of its certificate, and where a STUN server `sees` it.
pub(super) fn offer(
    session: u64,
    (name, password): (&str, &str),
    fingerprint: &[u8; 32],
    sees: &[SocketAddr],
) -> String {
    use std::fmt::Write as _;
    let hash: Vec<String> = fingerprint
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    let mut offer = format!(
        "v=0\r\n\
         o=- {session} 2 IN IP4 0.0.0.0\r\n\
         s=-\r\n\
         t=0 0\r\n\
         a=msid-semantic:WMS *\r\n\
         a=fingerprint:sha-256 {}\r\n\
         a=extmap-allow-mixed\r\n\
         a=group:BUNDLE 0\r\n\
         m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
         c=IN IP4 0.0.0.0\r\n\
         a=setup:actpass\r\n\
         a=mid:0\r\n\
         a=sendrecv\r\n\
         a=sctp-port:5000\r\n\
         a=max-message-size:262144\r\n\
         a=ice-ufrag:{name}\r\n\
         a=ice-pwd:{password}\r\n",
        hash.join(":")
    );
    for (place, at) in sees.iter().enumerate() {
        let priority = super::ice::priority(super::ice::SEEN, *at, place);
        let nowhere = if at.is_ipv4() { "0.0.0.0" } else { "::" };
        // Writing to a string cannot fail.
        let _ = write!(
            offer,
            "a=candidate:{} 1 udp {priority} {} {} typ srflx raddr {nowhere} rport 0\r\n",
            place.saturating_add(1),
            at.ip(),
            at.port(),
        );
    }
    offer.push_str("a=end-of-candidates\r\n");
    offer
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_offer_reads_as_a_description() {
        let sees = ["203.0.113.4:4000", "[2001:db8::4]:4001"].map(|at| at.parse().unwrap());
        let password = "0123456789012345678901";
        let text = offer(7, ("name", password), &[0xab; 32], &sees);
        let read = Answer::read(&text).unwrap();
        assert_eq!((&*read.name, &*read.password), ("name", password));
        assert_eq!(read.fingerprint, [0xab; 32]);
        let addresses: Vec<SocketAddr> = read.addresses.iter().map(|(at, _)| *at).collect();
        assert_eq!(addresses, sees);
        assert!(
            text.lines()
                .all(|line| line.as_bytes().get(1) == Some(&b'='))
        );
    }

    /// Of the form Pion, by which the volunteers' program speaks, writes.
    #[test]
    fn an_answer_is_read_and_what_is_strange_in_it_left() {
        let hash = vec!["0A"; 32].join(":");
        let text = format!(
            "v=0\r\no=- 1 2 IN IP4 0.0.0.0\r\na=fingerprint:sha-256 {hash}\r\n\
             m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=setup:active\r\n\
             a=ice-ufrag:abcdefgh\r\na=ice-pwd:abcdefghijklmnopqrstuvwxyzabcdef\r\n\
             a=candidate:1 1 udp 2130706431 198.51.100.7 5000 typ host ufrag abcdefgh\r\n\
             a=candidate:1 2 udp 2130706431 198.51.100.7 5000 typ host\r\n\
             a=candidate:2 1 tcp 1 198.51.100.7 9 typ host tcptype active\r\n\
             a=candidate:3 1 udp 1 abc.local 5000 typ host\r\n\
             a=candidate:4 1 udp 1 198.51.100.7 0 typ host\r\n\
             a=candidate:5 1 UDP 2 2001:db8::1 65535 typ srflx raddr :: rport 0\r\n\
             a=candidate\r\na=end-of-candidates\r\n"
        );
        let read = Answer::read(&text).unwrap();
        assert_eq!(read.fingerprint, [10; 32]);
        assert!(!read.waits);
        assert_eq!(
            read.addresses,
            [
                ("198.51.100.7:5000".parse().unwrap(), 2_130_706_431),
                ("[2001:db8::1]:65535".parse().unwrap(), 2)
            ]
        );
        assert!(
            Answer::read(&text.replace("setup:active", "setup:passive"))
                .unwrap()
                .waits
        );
        for missing in ["ice-ufrag", "ice-pwd", "fingerprint"] {
            assert_eq!(Answer::read(&text.replace(missing, "other")), None);
        }
        assert_eq!(Answer::read(&text.replace("sha-256", "sha-1")), None);
        assert_eq!(
            Answer::read(&text.replace("abcdefgh\r", "a b\u{e9}\r")),
            None
        );
        let many = "a=candidate:1 1 udp 1 198.51.100.7 5 typ host\r\n";
        let many: String = (1..100)
            .map(|port| many.replace(" 5 ", &format!(" {port} ")))
            .collect();
        assert_eq!(Answer::read(&(text + &many)).unwrap().addresses.len(), 24);
    }
}
