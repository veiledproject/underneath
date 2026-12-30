//! An association with another of its own, and with one of `sctp-proto`, which
//! is from another hand, over a link in memory.

use std::net::SocketAddr;
use std::sync::Arc;

use sctp_proto::{
    Association, AssociationHandle, ClientConfig, DatagramEvent, Endpoint, EndpointConfig, Event,
    Payload, PayloadProtocolIdentifier, ServerConfig, StreamEvent, TransportConfig,
};

use super::*;

const BYTES: u32 = 53;
const PACKET: usize = 1160;
const LONGEST_MESSAGE: usize = PACKET - AROUND;

/// One end of the link.
trait End {
    fn input(&mut self, packet: &[u8], now: Instant);
    fn tick(&mut self, now: Instant);
    fn packet(&mut self, now: Instant) -> Option<Vec<u8>>;
    fn send(&mut self, message: &[u8]) -> bool;
    fn received(&mut self) -> Vec<Vec<u8>>;
    fn due(&self) -> Option<Instant>;
    fn not_arrived(&mut self) -> usize;
}

impl End for Sctp {
    fn input(&mut self, packet: &[u8], now: Instant) {
        Self::input(self, packet, now).unwrap();
    }

    fn tick(&mut self, now: Instant) {
        Self::tick(self, now);
    }

    fn packet(&mut self, now: Instant) -> Option<Vec<u8>> {
        let packet = Self::packet(self, now)?;
        assert!(packet.len() <= PACKET);
        Some(packet)
    }

    fn send(&mut self, message: &[u8]) -> bool {
        self.is_open() && Self::send(self, BYTES, message).is_ok()
    }

    fn received(&mut self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| Self::received(self))
            .map(|(kind, message)| {
                assert_eq!(kind, BYTES);
                message
            })
            .collect()
    }

    fn due(&self) -> Option<Instant> {
        Self::due(self)
    }

    fn not_arrived(&mut self) -> usize {
        Self::not_arrived(self)
    }
}

const NOWHERE: &str = "192.0.2.1:5000";

/// An end of `sctp-proto`.
struct Other {
    endpoint: Endpoint,
    association: Option<(AssociationHandle, Association)>,
    is_open: bool,
}

impl Other {
    fn new(opens: bool, now: Instant) -> Self {
        let transport = Arc::new(
            TransportConfig::default()
                .with_max_init_retransmits(None)
                .with_max_data_retransmits(None),
        );
        let mut server = ServerConfig::default();
        server.transport = Arc::clone(&transport);
        let mut config = EndpointConfig::default();
        config.max_payload_size(u32::try_from(LONGEST_MESSAGE).unwrap());
        let mut endpoint = Endpoint::new(Arc::new(config), Some(Arc::new(server)));
        let association = opens.then(|| {
            let mut client = ClientConfig::default();
            client.transport = transport;
            let to = NOWHERE.parse().unwrap();
            endpoint.connect(now, client, to).unwrap()
        });
        Self {
            endpoint,
            association,
            is_open: false,
        }
    }

    fn go_on(&mut self) {
        let Some((handle, association)) = &mut self.association else {
            return;
        };
        while let Some(event) = association.poll_endpoint_event() {
            if let Some(event) = self.endpoint.handle_event(*handle, event) {
                association.handle_event(event);
            }
        }
        while let Some(event) = association.poll() {
            match event {
                Event::Connected => {
                    // The same stream from both sides, which may be there
                    // already: a message can come with the cookie.
                    let kind = PayloadProtocolIdentifier::Binary;
                    self.is_open =
                        association.open_stream(1, kind).is_ok() || association.stream(1).is_ok();
                }
                Event::Stream(StreamEvent::Opened { .. }) => {
                    let _ = association.accept_stream();
                }
                Event::AssociationLost { .. } | Event::HandshakeFailed { .. } => {
                    panic!("{event:?}")
                }
                _ => {}
            }
        }
    }
}

impl End for Other {
    fn input(&mut self, packet: &[u8], now: Instant) {
        let from: SocketAddr = NOWHERE.parse().unwrap();
        let packet = bytes::Bytes::copy_from_slice(packet);
        match self.endpoint.handle(now, from, None, None, packet) {
            Some((handle, DatagramEvent::NewAssociation(new))) => {
                self.association.get_or_insert((handle, new));
            }
            Some((_, DatagramEvent::AssociationEvent(event))) => {
                if let Some((_, association)) = &mut self.association {
                    association.handle_event(event);
                }
            }
            None => {}
        }
        self.go_on();
    }

    fn tick(&mut self, now: Instant) {
        if let Some((_, association)) = &mut self.association {
            association.handle_timeout(now);
        }
        self.go_on();
    }

    fn packet(&mut self, now: Instant) -> Option<Vec<u8>> {
        let next = self.endpoint.poll_transmit().or_else(|| {
            let (_, association) = self.association.as_mut()?;
            association.poll_transmit(now)
        })?;
        let Payload::RawEncode(packets) = next.payload else {
            panic!("it is not encoded")
        };
        // Several at once are taken apart by the link.
        let mut all = Vec::new();
        for packet in packets {
            all.extend(u16::try_from(packet.len()).unwrap().to_be_bytes());
            all.extend(&packet[..]);
        }
        Some(all)
    }

    fn send(&mut self, message: &[u8]) -> bool {
        self.is_open
            && self.association.as_mut().is_some_and(|(_, association)| {
                let mut stream = association.stream(1).unwrap();
                let kind = PayloadProtocolIdentifier::Binary;
                stream.write_with_ppi(message, kind).is_ok()
            })
    }

    fn received(&mut self) -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        if let Some((_, association)) = &mut self.association
            && let Ok(mut stream) = association.stream(1)
        {
            while let Ok(Some(mut message)) = stream.read_sctp() {
                let length = message.len();
                all.push(message.next(length).unwrap().bytes.to_vec());
            }
        }
        all
    }

    fn due(&self) -> Option<Instant> {
        self.association.as_ref()?.1.poll_timeout()
    }

    fn not_arrived(&mut self) -> usize {
        self.association
            .as_mut()
            .and_then(|(_, association)| association.stream(1).ok()?.buffered_amount().ok())
            .unwrap_or(0)
    }
}

fn ours(opens: bool) -> Sctp {
    let mut end = Sctp::new(1, PACKET).unwrap();
    if opens {
        end.open();
    }
    end
}

fn random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    // A length on a machine of 32 bits as well.
    *state >> 33
}

/// The link: how long it takes, and what happens to a packet.
struct Link {
    takes: Duration,
    /// Of a hundred packets.
    loses: u64,
    repeats: u64,
    /// By how much a packet may be late.
    varies: u64,
    seed: u64,
    /// By when, from which side and what; the count keeps the order.
    packets: BTreeMap<(Instant, u64), (bool, Vec<u8>)>,
    count: u64,
}

impl Link {
    fn new(loses: u64, varies: u64) -> Self {
        Self {
            takes: Duration::from_millis(20),
            loses,
            repeats: loses,
            varies,
            seed: 0x9e37_79b9_7f4a_7c15,
            packets: BTreeMap::new(),
            count: 0,
        }
    }

    fn send(&mut self, from_near: bool, packet: &[u8], now: Instant) {
        let lost = random(&mut self.seed) % 100 < self.loses;
        let twice = random(&mut self.seed) % 100 < self.repeats;
        for _ in 0..u8::from(!lost) + u8::from(twice) {
            let late = Duration::from_micros(random(&mut self.seed) % (self.varies * 1000 + 1));
            self.count += 1;
            self.packets.insert(
                (now + self.takes + late, self.count),
                (from_near, packet.to_vec()),
            );
        }
    }
}

/// Has each side send `messages` to the other, and returns how long that took.
/// `is_other` says that the far side is `sctp-proto`'s.
fn talk<'a>(
    near: &mut (dyn End + 'a),
    far: &mut (dyn End + 'a),
    is_other: bool,
    link: &mut Link,
    messages: [&[Vec<u8>]; 2],
) -> Duration {
    let start = Instant::now();
    let mut now = start;
    let mut sent = [0; 2];
    let mut came: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()];
    loop {
        for (side, end) in [&mut *near, &mut *far].into_iter().enumerate() {
            end.tick(now);
            while sent[side] < messages[side].len()
                && end.not_arrived() < 300_000
                && end.send(&messages[side][sent[side]])
            {
                sent[side] += 1;
            }
            while let Some(packet) = end.packet(now) {
                if side == 1 && is_other {
                    let mut rest = &packet[..];
                    while let Some((length, more)) = rest.split_first_chunk::<2>() {
                        let (one, more) = more.split_at(usize::from(u16::from_be_bytes(*length)));
                        link.send(false, one, now);
                        rest = more;
                    }
                } else {
                    link.send(side == 0, &packet, now);
                }
            }
            came[side].extend(end.received());
        }
        if came[0].len() >= messages[1].len() && came[1].len() >= messages[0].len() {
            break;
        }
        let next = [near.due(), far.due()].into_iter().flatten().min();
        let arrives = link.packets.first_key_value().map(|((at, _), _)| *at);
        now = now.max([next, arrives].into_iter().flatten().min().unwrap());
        assert!(now - start < Duration::from_secs(600), "it never ends");
        while let Some(first) = link.packets.first_entry()
            && first.key().0 <= now
        {
            let (from_near, packet) = first.remove();
            let to: &mut (dyn End + 'a) = if from_near { &mut *far } else { &mut *near };
            to.input(&packet, now);
        }
    }
    assert!(came[0] == messages[1] && came[1] == messages[0]);
    now - start
}

/// Messages of lengths up to `longest`, `bytes` in all.
fn messages(longest: usize, bytes: usize) -> Vec<Vec<u8>> {
    let mut seed = 7;
    let mut left = bytes;
    let mut all = Vec::new();
    while left > 0 {
        let length = usize::try_from(random(&mut seed)).unwrap() % longest + 1;
        let length = length.min(left);
        all.push(
            (0..length)
                .map(|_| random(&mut seed).to_le_bytes()[0])
                .collect(),
        );
        left -= length;
    }
    all
}

/// Whoever opens it, everything arrives whole, once and in order.
#[test]
fn messages_cross_both_ways() {
    let sent = messages(LONGEST_MESSAGE, 400_000);
    for (loses, varies) in [(0, 0), (0, 30), (3, 0), (10, 30), (30, 5)] {
        for (near, far) in [(true, true), (true, false), (false, true)] {
            let mut link = Link::new(loses, varies);
            talk(
                &mut ours(near),
                &mut ours(far),
                false,
                &mut link,
                [&sent, &sent],
            );
        }
    }
}

/// The same with an end from another hand, whose messages come in pieces too.
#[test]
fn messages_cross_to_and_from_another_kind_of_end() {
    let sent = messages(LONGEST_MESSAGE, 300_000);
    let long = messages(30_000, 300_000);
    for (loses, varies) in [(0, 0), (0, 30), (3, 0), (10, 30)] {
        for (near, far) in [(true, true), (true, false), (false, true)] {
            let mut link = Link::new(loses, varies);
            let mut other = Other::new(far, Instant::now());
            talk(&mut ours(near), &mut other, true, &mut link, [&long, &long]);
            let mut other = Other::new(far, Instant::now());
            let mut link = Link::new(loses, varies);
            talk(&mut ours(near), &mut other, true, &mut link, [&sent, &long]);
        }
    }
}

/// Opening takes two times there and back, and the first message goes with the
/// second.
#[test]
fn the_first_message_goes_with_the_cookie() {
    let first = [vec![1; 100]];
    let took = |far| {
        let mut link = Link::new(0, 0);
        talk(
            &mut ours(true),
            &mut ours(far),
            false,
            &mut link,
            [&first, &[]],
        )
    };
    assert_eq!(took(false), Duration::from_millis(60));
    assert_eq!(took(true), Duration::from_millis(60));
}

/// A link that loses one in a hundred is kept busy, since that says
/// nothing of how full it is, and what is sent again and lost again is found
/// without a timer.
#[test]
fn losses_do_not_stop_the_way() {
    let sent = messages(LONGEST_MESSAGE, 5_000_000);
    let took = |loses| {
        let mut link = Link::new(loses, 0);
        let took = talk(
            &mut ours(true),
            &mut ours(true),
            false,
            &mut link,
            [&sent, &[]],
        );
        took.as_millis()
    };
    let (sure, lossy, bad) = (took(0), took(1), took(10));
    assert!(sure < 1_500, "{sure} ms");
    assert!(lossy < 9_000, "{lossy} ms");
    assert!(bad < 45_000, "{bad} ms");
}

/// The last message is sent again after little more than the time there and
/// back, though nothing follows that shows it as lost.
#[test]
fn a_lost_end_is_sent_again_early() {
    let mut now = Instant::now();
    let (mut near, mut far) = opened(now);
    let trip = Duration::from_millis(40);
    for _ in 0..20 {
        assert!(End::send(&mut near, &[1; 100]));
        let packet = Sctp::packet(&mut near, now).unwrap();
        now += trip;
        Sctp::input(&mut far, &packet, now).unwrap();
        let answer = Sctp::packet(&mut far, now).unwrap();
        Sctp::input(&mut near, &answer, now).unwrap();
    }
    assert!(End::send(&mut near, &[2; 100]));
    let _lost = Sctp::packet(&mut near, now).unwrap();
    let due = Sctp::due(&near).unwrap();
    assert!(due - now <= trip * 2, "{:?}", due - now);
    Sctp::tick(&mut near, due);
    let again = Sctp::packet(&mut near, due).unwrap();
    Sctp::input(&mut far, &again, due).unwrap();
    assert_eq!(End::received(&mut far).last(), Some(&vec![2; 100]));
    // It says nothing of the way, and the next wait is the long one.
    assert!(near.window > near.longest);
    assert!(Sctp::due(&near).unwrap() - due >= SHORTEST_WAIT);
}

/// Brings both ends to where they are open.
fn opened(now: Instant) -> (Sctp, Sctp) {
    let (mut near, mut far) = (ours(true), ours(true));
    for _ in 0..4 {
        while let Some(packet) = Sctp::packet(&mut near, now) {
            Sctp::input(&mut far, &packet, now).unwrap();
        }
        while let Some(packet) = Sctp::packet(&mut far, now) {
            Sctp::input(&mut near, &packet, now).unwrap();
        }
    }
    assert!(near.state == State::Open && far.state == State::Open);
    (near, far)
}

/// A packet with `chunks`, for `end`.
fn packet_for(end: &Sctp, chunks: &[u8]) -> Vec<u8> {
    let mut packet = begun(end.tag);
    packet.extend(chunks);
    whole(packet)
}

fn data(end: &Sctp, after: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let number = end.came.wrapping_add(after).to_be_bytes();
    let mut chunk = Vec::new();
    add(
        &mut chunk,
        [DATA, flags],
        &[&number, &[0, 1, 0, 0, 0, 0, 0, 53], payload],
    );
    packet_for(end, &chunk)
}

/// Whatever comes, what is kept of it has its limit, and the association goes
/// on or ends.
#[test]
fn what_is_kept_is_limited() {
    let now = Instant::now();
    let (mut near, _) = opened(now);
    // Pieces after one that never comes, and far beyond what there is room for.
    for after in (2..2_400).step_by(2).chain([9_000, 1_000_000]) {
        let packet = data(&near, after, BEGINS | ENDS, &[1; 1000]);
        Sctp::input(&mut near, &packet, now).unwrap();
    }
    assert!(near.early_bytes > MOST_RECEIVED - 1_000 && near.early_bytes <= MOST_RECEIVED);
    // The same with as many as fit of the least length.
    let (mut near, _) = opened(now);
    for after in 2..8_400 {
        let packet = data(&near, after, 0, &[1]);
        Sctp::input(&mut near, &packet, now).unwrap();
    }
    assert_eq!(near.early.len() + 1, usize::try_from(MOST_EARLY).unwrap());
    // A message without an end.
    let (mut near, _) = opened(now);
    let mut flags = BEGINS;
    let ended = (0..400).any(|_| {
        let packet = data(&near, 1, flags, &[1; 1000]);
        flags = 0;
        Sctp::input(&mut near, &packet, now).is_err()
    });
    assert!(ended && Sctp::packet(&mut near, now).is_none());
    // Requests for an answer that is never taken.
    let (mut near, _) = opened(now);
    let mut chunk = Vec::new();
    add(&mut chunk, [HEARTBEAT, 0], &[&[7; 1000]]);
    for _ in 0..100 {
        let packet = packet_for(&near, &chunk);
        Sctp::input(&mut near, &packet, now).unwrap();
    }
    assert_eq!(near.answers.len(), MOST_ANSWERS);
}

/// Packets that are changed, cut or made up, with the right sum and tag, do no
/// more than end the association.
#[test]
fn packets_that_are_wrong_never_panic() {
    let mut seed = 0x1234_5678_9abc_def1;
    let start = Instant::now();
    let mut lasted = 0;
    for turn in 0..400 {
        let (mut near, mut far) = if turn % 2 == 0 {
            opened(start)
        } else {
            (ours(true), ours(turn % 4 == 1))
        };
        for step in 0..60 {
            let now = start + Duration::from_millis(step * 15);
            Sctp::tick(&mut near, now);
            Sctp::tick(&mut far, now);
            End::send(&mut near, &[1; 600]);
            End::send(&mut far, &[2; 900]);
            while let Some(packet) = Sctp::packet(&mut near, now) {
                let _ = Sctp::input(&mut far, &packet, now);
            }
            let mut packets: Vec<_> = std::iter::from_fn(|| Sctp::packet(&mut far, now)).collect();
            let kinds = [0, 1, 2, 3, 4, 6, 7, 10, 11, 14, 130, 192, 99];
            if random(&mut seed) % 4 == 0 {
                let kind = kinds[usize::try_from(random(&mut seed)).unwrap() % kinds.len()];
                let length = random(&mut seed) % 80;
                let body: Vec<u8> = (0..length)
                    .map(|_| random(&mut seed).to_le_bytes()[0])
                    .collect();
                let mut chunk = Vec::new();
                add(
                    &mut chunk,
                    [kind, random(&mut seed).to_le_bytes()[0]],
                    &[&body],
                );
                packets.push(packet_for(&near, &chunk));
            }
            for mut packet in packets {
                if random(&mut seed) % 5 == 0 {
                    let place = usize::try_from(random(&mut seed)).unwrap() % packet.len();
                    if random(&mut seed) % 3 == 0 {
                        packet.truncate(place.max(HEADER));
                    } else if place >= HEADER {
                        packet[place] ^= 1 << (random(&mut seed) % 8);
                    }
                    packet[8..HEADER].fill(0);
                    packet = whole(packet);
                }
                let _ = Sctp::input(&mut near, &packet, now);
            }
            let _ = std::iter::from_fn(|| Sctp::received(&mut near)).count();
        }
        lasted += u32::from(near.state != State::Ended);
    }
    assert!(lasted > 20, "{lasted}");
}

/// A sum that is wrong, or a tag, and nothing happens.
#[test]
fn packets_of_another_association_are_ignored() {
    let now = Instant::now();
    let (mut near, _) = opened(now);
    let mut chunk = Vec::new();
    add(&mut chunk, [ABORT, 0], &[]);
    let right = packet_for(&near, &chunk);
    let mut wrong = right.clone();
    wrong[9] ^= 1;
    Sctp::input(&mut near, &wrong, now).unwrap();
    let mut wrong = right.clone();
    wrong[5] ^= 1;
    wrong[8..HEADER].fill(0);
    Sctp::input(&mut near, &whole(wrong), now).unwrap();
    assert!(Sctp::input(&mut near, &right, now).is_err());
}
