//! ICE (RFC 8445): the way to a volunteer, both behind address translation.
//!
//! The client asks each address the volunteer names, over the socket of its
//! family, and takes the first that answers. Each request also says that the
//! client chooses this way, which saves a round trip. The way is asked again
//! every so often, which keeps it open and shows that the volunteer is there.
//! When it no longer answers, the other addresses are asked again as well.

use std::io::{Error, Result};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;

use super::stun::{self, Message, Number, Writer};

/// The preference of an address a STUN server sees, and of one first seen on
/// a request.
pub(super) const SEEN: u32 = 100;
const ON_A_REQUEST: u32 = 110;

/// The most addresses of a volunteer that are asked, those it names and those
/// its requests come from.
const MOST: usize = 32;

/// How often an address is asked while there is no way: at first, and once it
/// has been asked this many times.
const OFTEN: Duration = Duration::from_millis(150);
const LESS_OFTEN: Duration = Duration::from_millis(500);
const MANY: u32 = 12;

/// How soon after a request the same address is not asked again, though the
/// volunteer has just shown that it is there.
const SOON: Duration = Duration::from_millis(50);

/// How often the way is asked while it answers.
const KEPT: Duration = Duration::from_millis(1_500);

/// How long the way may give no answer before the others are asked again.
const DOUBTED: Duration = Duration::from_secs(3);

/// How many requests to one address are remembered.
const REMEMBERED: usize = 8;

/// Returns the priority of an address of the kind `preference`.
pub(super) fn priority(preference: u32, at: SocketAddr, place: usize) -> u32 {
    let family: u32 = if at.is_ipv6() { 60_000 } else { 30_000 };
    let place = u32::try_from(place).unwrap_or(0).min(1_000);
    preference << 24 | family.saturating_sub(place) << 8 | 255
}

/// Returns a name or password of `length` characters.
pub(super) fn secret(length: usize) -> Result<String> {
    let mut bytes = vec![0; length];
    aws_lc_rs::rand::fill(&mut bytes).map_err(Error::other)?;
    let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let digit = |byte: u8| digits.get(usize::from(byte & 63)).copied().unwrap_or(b'A');
    Ok(bytes
        .into_iter()
        .map(|byte| char::from(digit(byte)))
        .collect())
}

/// An address of the volunteer.
struct Place {
    at: SocketAddr,
    /// The numbers of the last requests, and when each was sent.
    asked: Vec<(Number, Instant)>,
    times: u32,
    due: Instant,
    answered: Option<Instant>,
}

pub(super) struct Ice {
    /// The name in requests to the volunteer, and in those it sends.
    to_there: String,
    from_there: String,
    /// The key for its answers and our requests, and for the other way round.
    there: hmac::Key,
    here: hmac::Key,
    tie: [u8; 8],
    places: Vec<Place>,
    /// The way that is taken.
    chosen: Option<usize>,
    /// What is to be sent, and where.
    messages: Vec<(SocketAddr, Vec<u8>)>,
    round_trip: Option<Duration>,
}

impl Ice {
    /// Begins to look for a way to the volunteer known as `there`, a name and
    /// a password, at `addresses`.
    pub(super) fn new(
        (name, password): (&str, &str),
        there: (&str, &str),
        mut addresses: Vec<(SocketAddr, u32)>,
        now: Instant,
    ) -> Result<Self> {
        let mut tie = [0; 8];
        aws_lc_rs::rand::fill(&mut tie).map_err(Error::other)?;
        addresses.sort_by_key(|(_, priority)| std::cmp::Reverse(*priority));
        let mut ice = Self {
            to_there: format!("{}:{name}", there.0),
            from_there: format!("{name}:{}", there.0),
            there: stun::key(there.1),
            here: stun::key(password),
            tie,
            places: Vec::new(),
            chosen: None,
            messages: Vec::new(),
            round_trip: None,
        };
        for (at, _) in addresses {
            ice.know(at, now);
        }
        Ok(ice)
    }

    /// Returns where packets go, once a way is found.
    pub(super) fn way(&self) -> Option<SocketAddr> {
        self.places.get(self.chosen?).map(|place| place.at)
    }

    /// Returns when the way last answered.
    pub(super) fn answered(&self) -> Option<Instant> {
        self.places.get(self.chosen?)?.answered
    }

    /// Returns the last time a request and its answer took.
    pub(super) fn round_trip(&self) -> Option<Duration> {
        self.round_trip
    }

    /// Returns whether the volunteer is known to be at `at`.
    pub(super) fn knows(&self, at: SocketAddr) -> bool {
        self.places.iter().any(|place| place.at == at)
    }

    fn know(&mut self, at: SocketAddr, now: Instant) -> Option<usize> {
        if let Some(known) = self.places.iter().position(|place| place.at == at) {
            return Some(known);
        }
        if self.places.len() >= MOST {
            return None;
        }
        self.places.push(Place {
            at,
            asked: Vec::new(),
            times: 0,
            due: now,
            answered: None,
        });
        self.places.len().checked_sub(1)
    }

    /// Takes in a message of STUN from `from`.
    pub(super) fn input(&mut self, message: &Message<'_>, from: SocketAddr, now: Instant) {
        match message.kind {
            stun::REQUEST => {
                let named = message.get(stun::USERNAME) == Some(self.from_there.as_bytes());
                if !named || !message.is_from(&self.here) || self.messages.len() >= MOST {
                    return;
                }
                let answer = Writer::new(stun::SUCCESS, message.number)
                    .with_mapped(from)
                    .sealed(&self.here);
                self.messages.push((from, answer));
                // The volunteer's network lets answers in from here now.
                if let Some(place) = self.know(from, now)
                    && self.chosen.is_none()
                    && let Some(place) = self.places.get_mut(place)
                {
                    let last = place.asked.last().map(|(_, sent)| *sent);
                    let sent_lately = last.is_some_and(|last| now.duration_since(last) < SOON);
                    if !sent_lately {
                        place.due = now;
                    }
                }
            }
            stun::SUCCESS => {
                let Some(index) = self.places.iter().position(|place| place.at == from) else {
                    return;
                };
                let Some(place) = self.places.get_mut(index) else {
                    return;
                };
                let asked = place
                    .asked
                    .iter()
                    .find(|(number, _)| *number == message.number);
                let Some((_, sent)) = asked else {
                    return;
                };
                if !message.is_from(&self.there) {
                    return;
                }
                self.round_trip = Some(now.duration_since(*sent));
                place.asked.clear();
                place.answered = Some(now);
                place.due = later(now, KEPT);
                let doubted = match self.chosen {
                    None => true,
                    Some(chosen) if chosen == index => false,
                    Some(_) => self.is_doubted(now),
                };
                if doubted {
                    self.chosen = Some(index);
                }
            }
            _ => {}
        }
    }

    /// Returns whether the way has given no answer for a while.
    fn is_doubted(&self, now: Instant) -> bool {
        self.answered()
            .is_none_or(|last| now.duration_since(last) >= DOUBTED)
    }

    /// Asks what is due, and returns what is to be sent.
    pub(super) fn messages(&mut self, now: Instant) -> Result<Vec<(SocketAddr, Vec<u8>)>> {
        let doubted = self.is_doubted(now);
        for (index, place) in self.places.iter_mut().enumerate() {
            let is_way = self.chosen == Some(index);
            if place.due > now || !(is_way || doubted) {
                continue;
            }
            let number = stun::number()?;
            let priority = priority(ON_A_REQUEST, place.at, 0);
            let request = Writer::new(stun::REQUEST, number)
                .with(stun::USERNAME, self.to_there.as_bytes())
                .with(stun::PRIORITY, &priority.to_be_bytes())
                .with(stun::CONTROLLING, &self.tie)
                .with(stun::USE_CANDIDATE, &[])
                .sealed(&self.there);
            self.messages.push((place.at, request));
            if place.asked.len() >= REMEMBERED {
                place.asked.remove(0);
            }
            place.asked.push((number, now));
            place.times = place.times.saturating_add(1);
            let pause = if self.chosen.is_none() && place.times < MANY {
                OFTEN
            } else {
                LESS_OFTEN
            };
            place.due = later(now, pause);
        }
        Ok(std::mem::take(&mut self.messages))
    }

    /// When [`Ice::messages`] is to be called at the latest.
    pub(super) fn due(&self, now: Instant) -> Option<Instant> {
        if !self.messages.is_empty() {
            return Some(now);
        }
        let doubted = self.is_doubted(now);
        let asked = self.places.iter().enumerate().filter_map(|(index, place)| {
            (doubted || self.chosen == Some(index)).then_some(place.due)
        });
        asked.min()
    }
}

fn later(now: Instant, by: Duration) -> Instant {
    now.checked_add(by).unwrap_or(now)
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "tests fail on a fault")]
mod tests {
    use super::*;

    const HERE: (&str, &str) = ("here", "the password of this side");
    const THERE: (&str, &str) = ("there", "the password of the other");

    fn at(port: u16) -> SocketAddr {
        SocketAddr::from(([203, 0, 113, 1], port))
    }

    /// Answers a request as the volunteer does.
    fn answer(request: &[u8], sees: SocketAddr) -> Vec<u8> {
        let request = Message::read(request).unwrap();
        assert_eq!(request.kind, stun::REQUEST);
        assert_eq!(request.get(stun::USERNAME).unwrap(), b"there:here");
        assert!(request.get(stun::USE_CANDIDATE).is_some());
        assert!(request.is_from(&stun::key(THERE.1)));
        Writer::new(stun::SUCCESS, request.number)
            .with_mapped(sees)
            .sealed(&stun::key(THERE.1))
    }

    #[test]
    fn the_first_that_answers_is_the_way_and_another_takes_its_place() {
        let start = Instant::now();
        let after = |millis| start + Duration::from_millis(millis);
        let mut ice = Ice::new(HERE, THERE, vec![(at(1), 5), (at(2), 9)], start).unwrap();
        let asked = ice.messages(start).unwrap();
        let places: Vec<SocketAddr> = asked.iter().map(|(at, _)| *at).collect();
        assert_eq!(places, [at(2), at(1)]);
        assert_eq!(ice.due(start), Some(after(150)));
        assert_eq!(ice.messages(after(149)).unwrap(), []);

        // One that is not the volunteer's, or comes from elsewhere, is none.
        let genuine = answer(&asked[1].1, at(9));
        let mut forged = genuine.clone();
        forged[25] ^= 1;
        ice.input(&Message::read(&forged).unwrap(), at(1), after(20));
        ice.input(&Message::read(&genuine).unwrap(), at(2), after(20));
        assert_eq!(ice.way(), None);
        ice.input(&Message::read(&genuine).unwrap(), at(1), after(30));
        assert_eq!(ice.way(), Some(at(1)));
        assert_eq!(ice.round_trip(), Some(Duration::from_millis(30)));

        // It alone is asked from then on, until it no longer answers.
        assert_eq!(ice.due(after(30)), Some(after(1_530)));
        for missed in [1_530, 2_030, 2_530] {
            assert_eq!(ice.due(after(1_600)), Some(after(missed)));
            assert_eq!(ice.messages(after(missed)).unwrap().len(), 1);
        }
        let asked = ice.messages(after(3_050)).unwrap();
        let other = asked.iter().find(|(to, _)| *to == at(2)).unwrap();
        ice.input(
            &Message::read(&answer(&other.1, at(9))).unwrap(),
            at(2),
            after(3_070),
        );
        assert_eq!(ice.way(), Some(at(2)));
    }

    #[test]
    fn a_volunteer_at_an_address_it_did_not_name_is_asked_there() {
        let now = Instant::now();
        let mut ice = Ice::new(HERE, THERE, Vec::new(), now).unwrap();
        assert_eq!(ice.due(now), None);
        let request = |name: &str, key: &str| {
            Writer::new(stun::REQUEST, [3; 12])
                .with(stun::USERNAME, name.as_bytes())
                .sealed(&stun::key(key))
        };
        for (name, key) in [("here:there", "wrong"), ("here:other", HERE.1)] {
            ice.input(&Message::read(&request(name, key)).unwrap(), at(7), now);
            assert!(ice.messages(now).unwrap().is_empty() && !ice.knows(at(7)));
        }
        let genuine = request("here:there", HERE.1);
        ice.input(&Message::read(&genuine).unwrap(), at(7), now);
        let sent = ice.messages(now).unwrap();
        let answered = Message::read(&sent[0].1).unwrap();
        assert_eq!((answered.kind, answered.number), (stun::SUCCESS, [3; 12]));
        assert_eq!(answered.mapped(), Some(at(7)));
        ice.input(
            &Message::read(&answer(&sent[1].1, at(9))).unwrap(),
            at(7),
            now,
        );
        assert_eq!(ice.way(), Some(at(7)));
        // However many it asks from, few are kept.
        for port in 100..200 {
            ice.input(&Message::read(&genuine).unwrap(), at(port), now);
        }
        assert!(ice.places.len() <= MOST && ice.messages.len() <= MOST);
    }
}
