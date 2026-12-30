//! Where STUN servers see the client: the address outside that a volunteer
//! sends to, and what kind of address translation (RFC 4787) is in between.

use std::io::{ErrorKind, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use super::Shared;
use super::sockets::Sockets;
use super::stun::{self, Message, Number, Writer};
use crate::Connect;

/// When a server is asked again, and how often it is asked.
const AGAIN: Duration = Duration::from_millis(250);
const TIMES: u32 = 6;

/// How long another family of addresses is waited for once one is known, and
/// how long the first is.
const OTHER: Duration = Duration::from_millis(150);
const FIRST: Duration = Duration::from_millis(1_500);

/// How long a server is waited for that may not answer at all.
const SILENT: Duration = Duration::from_millis(1_500);

/// The kind of address translation, as the broker is told it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// Whoever sends to the address outside reaches the client.
    Open,
    /// Only those the client has sent to do.
    Moderate,
    /// The client has another address for each it sends to.
    Strict,
}

impl Kind {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Moderate => "moderate",
            Self::Strict => "strict",
        }
    }
}

/// A question to a STUN server.
struct Ask {
    to: SocketAddr,
    number: Number,
    times: u32,
    due: Instant,
    mapped: Option<SocketAddr>,
}

/// Asks STUN servers from one socket of each family.
pub(super) struct Gathering {
    asks: Vec<Ask>,
    began: Instant,
    /// When the first answer came.
    first: Option<Instant>,
}

impl Gathering {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            asks: Vec::new(),
            began: now,
            first: None,
        }
    }

    /// Asks a server that has `addresses`: at the first of each family.
    pub(super) fn add(&mut self, addresses: &[SocketAddr], now: Instant) -> Result<()> {
        for v6 in [false, true] {
            if let Some(to) = addresses.iter().find(|to| to.is_ipv6() == v6)
                && self.asks.iter().all(|ask| ask.to != *to)
            {
                self.asks.push(Ask {
                    to: *to,
                    number: stun::number()?,
                    times: 0,
                    due: now,
                    mapped: None,
                });
            }
        }
        Ok(())
    }

    /// Returns the next question that is due, and where it goes.
    pub(super) fn message(&mut self, now: Instant) -> Option<(SocketAddr, Vec<u8>)> {
        let ask = self.asks.iter_mut().find(|ask| ask.is_due(now))?;
        ask.times = ask.times.saturating_add(1);
        ask.due = now.checked_add(AGAIN).unwrap_or(now);
        Some((ask.to, Writer::new(stun::REQUEST, ask.number).plain()))
    }

    /// Takes in an answer.
    pub(super) fn input(&mut self, message: &Message<'_>, from: SocketAddr, now: Instant) {
        let ask = self.asks.iter_mut().find(|ask| {
            ask.to == from && ask.number == message.number && message.kind == stun::SUCCESS
        });
        if let Some(ask) = ask
            && let Some(mapped) = message.mapped()
            && mapped.is_ipv6() == from.is_ipv6()
        {
            ask.mapped = Some(mapped);
            self.first.get_or_insert(now);
        }
    }

    /// Returns the address outside of each family, as far as it is known.
    pub(super) fn seen(&self) -> Vec<SocketAddr> {
        [false, true]
            .into_iter()
            .filter_map(|v6| self.mapped().find(|mapped| mapped.is_ipv6() == v6))
            .collect()
    }

    fn mapped(&self) -> impl Iterator<Item = SocketAddr> {
        self.asks.iter().filter_map(|ask| ask.mapped)
    }

    /// Returns whether two servers see different addresses, if two of one
    /// family have answered.
    pub(super) fn differs(&self) -> Option<bool> {
        let mut of_ipv4 = self.mapped().filter(SocketAddr::is_ipv4);
        let first = of_ipv4.next()?;
        let mut others = of_ipv4.peekable();
        others.peek()?;
        Some(others.any(|other| other != first))
    }

    /// Returns when enough is known for an offer, if nothing more comes.
    /// `more` says whether servers are still being looked up.
    pub(super) fn enough(&self, more: bool) -> Instant {
        let of = |v6: bool| self.asks.iter().filter(move |ask| ask.to.is_ipv6() == v6);
        let is_known = |v6| of(v6).any(|ask| ask.mapped.is_some()) || of(v6).next().is_none();
        let waits = match self.first {
            Some(first) if is_known(false) && is_known(true) => return first,
            Some(first) => first.checked_add(OTHER),
            None if self.asks.is_empty() && !more => return self.began,
            None => self.began.checked_add(FIRST),
        };
        waits.unwrap_or(self.began)
    }

    /// When the next question is due.
    pub(super) fn due(&self) -> Option<Instant> {
        let asks = self.asks.iter();
        asks.filter(|ask| ask.is_open()).map(|ask| ask.due).min()
    }
}

impl Ask {
    fn is_open(&self) -> bool {
        self.mapped.is_none() && self.times < TIMES
    }

    fn is_due(&self, now: Instant) -> bool {
        self.is_open() && self.due <= now
    }
}

/// Finds out the kind of address translation, by the tests of RFC 5780 and by
/// comparing what the servers see. Returns `None` if they do not say.
pub(super) async fn kind<C: Connect>(shared: Arc<Shared<C>>) -> Option<Kind> {
    let mut sockets = Sockets::open(&*shared.connect, &[false]).await.ok()?;
    let mut others = Vec::new();
    let mut answered = Vec::new();
    let mut seen: Option<SocketAddr> = None;
    // One after the other: no more than two are needed as a rule.
    for server in 0..shared.stun.len() {
        let Some(to) = shared.found(server).await.and_then(of_ipv4) else {
            continue;
        };
        let Some((mapped, other)) = ask(&mut sockets, to, false).await else {
            continue;
        };
        match seen {
            Some(seen) if seen != mapped => return Some(Kind::Strict),
            Some(_) => {}
            None => seen = Some(mapped),
        }
        answered.push(to);
        if let Some(other) = other
            && other.ip() != to.ip()
            && other.port() != to.port()
        {
            others.push((to, other));
            break;
        }
    }
    let (to, other) = *others.first()?;
    if let Some((mapped, _)) = ask(&mut sockets, other, false).await
        && seen != Some(mapped)
    {
        return Some(Kind::Strict);
    }
    // From a socket that has sent nothing to the other address.
    let mut sockets = Sockets::open(&*shared.connect, &[false]).await.ok()?;
    let reached = ask(&mut sockets, to, true).await.is_some();
    Some(if reached { Kind::Open } else { Kind::Moderate })
}

fn of_ipv4(addresses: Vec<SocketAddr>) -> Option<SocketAddr> {
    addresses.into_iter().find(SocketAddr::is_ipv4)
}

/// Asks the server at `to`, and returns where it sees the client and the other
/// address it has. With `elsewhere` it is asked to answer from that one.
async fn ask<P: crate::Peers>(
    sockets: &mut Sockets<P>,
    to: SocketAddr,
    elsewhere: bool,
) -> Option<(SocketAddr, Option<SocketAddr>)> {
    let number = stun::number().ok()?;
    let mut question = Writer::new(stun::REQUEST, number);
    if elsewhere {
        // Another host and another port.
        question = question.with(stun::CHANGE_REQUEST, &[0, 0, 0, 6]);
    }
    let question = question.plain();
    let asking = async {
        let mut buffer = vec![0; 1500];
        loop {
            let waiting = std::future::poll_fn(|cx| {
                // One that cannot be sent is as one that is lost.
                let _ = sockets.poll_send(cx, to, &question);
                Poll::Ready(())
            });
            waiting.await;
            let answer = std::future::poll_fn(|cx| {
                loop {
                    let received = std::task::ready!(sockets.poll_receive(cx, &mut buffer));
                    let Ok((from, length)) = received else {
                        return Poll::Ready(Err(ErrorKind::NotConnected));
                    };
                    let answer = Message::read(buffer.get(..length).unwrap_or_default());
                    if let Some(answer) = answer
                        && answer.number == number
                        && answer.kind == stun::SUCCESS
                        && (from != to) == elsewhere
                        && let Some(mapped) = answer.mapped()
                    {
                        return Poll::Ready(Ok((mapped, answer.other_address())));
                    }
                }
            });
            if let Ok(answer) = tokio::time::timeout(AGAIN, answer).await {
                return answer.ok();
            }
        }
    };
    tokio::time::timeout(SILENT, asking).await.ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_offer_waits_for_little_more_than_the_first_answer() {
        let start = Instant::now();
        let after = |millis| start + Duration::from_millis(millis);
        let mut gathering = Gathering::new(start);
        assert_eq!(gathering.enough(false), start);
        assert_eq!(gathering.enough(true), after(1_500));
        let one = [at("192.0.2.1:3478"), at("[2001:db8::1]:3478")];
        gathering.add(&one, start).unwrap();
        gathering.add(&[at("192.0.2.2:3478")], start).unwrap();
        let mut asked = Vec::new();
        while let Some(message) = gathering.message(start) {
            asked.push(message);
        }
        assert_eq!(asked.len(), 3);
        assert_eq!(gathering.due(), Some(after(250)));
        let mut answer = |index: usize, sees: &str, now| {
            let (to, asked) = asked.get(index).unwrap();
            let number = Message::read(asked).unwrap().number;
            let answer = Writer::new(stun::SUCCESS, number)
                .with_mapped(at(sees))
                .plain();
            gathering.input(&Message::read(&answer).unwrap(), *to, now);
            (gathering.enough(false), gathering.differs())
        };
        let known = answer(0, "203.0.113.1:9", after(40));
        assert_eq!(known, (after(190), None));
        let known = answer(2, "203.0.113.1:10", after(50));
        assert_eq!(known, (after(190), Some(true)));
        let known = answer(1, "[2001:db8::9]:9", after(60));
        assert_eq!(known, (after(40), Some(true)));
        let seen = [at("203.0.113.1:9"), at("[2001:db8::9]:9")];
        assert_eq!(gathering.seen(), seen);
        assert_eq!(gathering.due(), None);
    }
}
