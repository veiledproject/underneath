//! KCP: a stream of bytes over packets that may be lost, repeated or come in
//! another order.
//!
//! It follows the protocol of skywind3000's KCP, as xtaci's kcp-go speaks it
//! in stream mode, without its window for congestion. A packet holds one
//! segment or more, each with a header of 24 bytes, little-endian: the
//! conversation, the command, a count this mode leaves at zero, the room for
//! more segments, a time, the segment's number, the number of the first
//! segment not yet received, and the length of the data.
//!
//! Nothing here reads a clock or sends. The caller gives the time, in
//! milliseconds from any start, and asks for a packet when it can send one,
//! so what a packet acknowledges is as recent as it can be.

use std::collections::{BTreeMap, VecDeque};

/// The length of a segment's header.
const HEADER: usize = 24;

/// How many segments may be on their way in each direction.
const WINDOW: u32 = 64;

const PUSH: u8 = 81;
const ACKNOWLEDGE: u8 = 82;
const ASK_WINDOW: u8 = 83;
const TELL_WINDOW: u8 = 84;

/// How long an acknowledgement waits for others to go with it.
const GROUPED: u32 = 10;

/// The wait for an acknowledgement: before any is known, at least and at
/// most. The other side may hold its own back for a tenth of a second.
const FIRST_WAIT: u32 = 400;
const SHORTEST_WAIT: u32 = 200;
const LONGEST_WAIT: u32 = 5_000;

/// How many later segments have to arrive for one to be taken as lost.
const PASSED: u32 = 3;

/// Returns how far `later` is after `earlier`, if it is not before it. Both
/// numbers and times start again at zero after the largest.
fn since(later: u32, earlier: u32) -> Option<u32> {
    let far = later.wrapping_sub(earlier);
    (far <= u32::MAX / 2).then_some(far)
}

/// A segment sent and not yet acknowledged.
struct Segment {
    number: u32,
    data: Vec<u8>,
    /// When it is due, first or again.
    due: u32,
    /// How long it waits for its acknowledgement.
    wait: u32,
    sent: bool,
    /// How often a later one was acknowledged since it was sent.
    passed: u32,
}

/// The two directions of a stream.
pub(crate) struct Kcp {
    conversation: u32,
    /// The longest packet.
    longest: usize,
    /// What is not yet in a segment.
    waiting: VecDeque<u8>,
    on_the_way: VecDeque<Segment>,
    /// The number of the next segment to be made.
    next: u32,
    /// How many segments the other side has room for.
    their_room: u32,
    /// The number of the next segment to be received.
    expected: u32,
    /// Segments that came before one that is missing.
    early: BTreeMap<u32, Vec<u8>>,
    received: Vec<u8>,
    /// The numbers and times to acknowledge.
    acknowledge: VecDeque<(u32, u32)>,
    /// When the first of them came.
    acknowledge_since: u32,
    tell_window: bool,
    /// The time to the other side and back, and how much it varies.
    round_trip: Option<(u32, u32)>,
    wait: u32,
}

/// One segment as it is on the wire.
struct Read<'a> {
    command: u8,
    room: u16,
    time: u32,
    number: u32,
    before: u32,
    data: &'a [u8],
}

impl Kcp {
    /// Begins a stream whose packets have at most `longest` bytes, which has
    /// to be more than a header.
    pub(crate) fn new(conversation: u32, longest: usize) -> Self {
        Self {
            conversation,
            longest,
            waiting: VecDeque::new(),
            on_the_way: VecDeque::new(),
            next: 0,
            their_room: 32,
            expected: 0,
            early: BTreeMap::new(),
            received: Vec::new(),
            acknowledge: VecDeque::new(),
            acknowledge_since: 0,
            tell_window: false,
            round_trip: None,
            wait: FIRST_WAIT,
        }
    }

    /// Takes in `data` to send. The caller keeps [`Kcp::waiting`] small.
    pub(crate) fn send(&mut self, data: &[u8]) {
        self.waiting.extend(data);
    }

    /// Has everything on its way sent again at once, for when it was lost
    /// with what carried it.
    pub(crate) fn send_again(&mut self, now: u32) {
        for each in &mut self.on_the_way {
            each.due = now;
            each.wait = self.wait;
        }
    }

    /// Returns how many bytes are not yet in a segment.
    pub(crate) fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// Returns whether everything given to send has arrived.
    pub(crate) fn is_done(&self) -> bool {
        self.waiting.is_empty() && self.on_the_way.is_empty()
    }

    /// Returns what has come in order since the last call.
    pub(crate) fn received(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.received)
    }

    /// Takes in a packet. What is not a segment of this stream, and what
    /// follows it, is left out.
    pub(crate) fn input(&mut self, mut packet: &[u8], now: u32) {
        while let Some((segment, rest)) = read(packet, self.conversation) {
            packet = rest;
            self.take(&segment, now);
        }
    }

    fn take(&mut self, segment: &Read<'_>, now: u32) {
        self.their_room = segment.room.into();
        // Everything before this number has arrived. A number that was never
        // given out says nothing.
        if since(self.next, segment.before).is_some() {
            self.on_the_way
                .retain(|each| since(each.number, segment.before).is_some());
        }
        match segment.command {
            PUSH => self.push(segment, now),
            ACKNOWLEDGE => self.acknowledged(segment, now),
            ASK_WINDOW => self.tell_window = true,
            _ => {}
        }
    }

    fn push(&mut self, segment: &Read<'_>, now: u32) {
        let ahead = since(segment.number, self.expected);
        if ahead.is_some_and(|ahead| ahead >= WINDOW) {
            return;
        }
        // One that came before is acknowledged again: the other side has not
        // heard of it.
        if self.acknowledge.is_empty() {
            self.acknowledge_since = now;
        }
        if self.acknowledge.len() >= as_length(WINDOW) {
            self.acknowledge.pop_front();
        }
        self.acknowledge.push_back((segment.number, segment.time));
        if ahead.is_none() {
            return;
        }
        self.early
            .entry(segment.number)
            .or_insert_with(|| segment.data.to_vec());
        while let Some(data) = self.early.remove(&self.expected) {
            self.received.extend(data);
            self.expected = self.expected.wrapping_add(1);
        }
    }

    fn acknowledged(&mut self, segment: &Read<'_>, now: u32) {
        let known = self.on_the_way.iter().any(|each| {
            // Only of one that was sent is the time in it one of this side.
            each.number == segment.number && each.sent
        });
        self.on_the_way.retain(|each| each.number != segment.number);
        for each in &mut self.on_the_way {
            if each.sent && since(segment.number, each.number).is_some() {
                each.passed = each.passed.saturating_add(1);
            }
        }
        if let Some(took) = since(now, segment.time)
            && (known || self.round_trip.is_none())
            && took <= 60_000
        {
            self.learn(took);
        }
    }

    /// Learns that a segment took `took` to be acknowledged.
    fn learn(&mut self, took: u32) {
        let (average, varies) = match self.round_trip {
            None => (took, took / 2),
            Some((average, varies)) => (
                average.saturating_mul(7).saturating_add(took) / 8,
                varies
                    .saturating_mul(3)
                    .saturating_add(average.abs_diff(took))
                    / 4,
            ),
        };
        self.round_trip = Some((average, varies));
        self.wait = average
            .saturating_add(varies.saturating_mul(4).max(100))
            .clamp(SHORTEST_WAIT, LONGEST_WAIT);
    }

    /// Returns how long after `now` a packet is to be sent, if one is, and
    /// zero if it is due.
    pub(crate) fn due(&self, now: u32) -> Option<u32> {
        if self.tell_window || self.can_begin() {
            return Some(0);
        }
        let segments = self.on_the_way.iter().map(|each| {
            if each.passed >= PASSED {
                0
            } else {
                since(each.due, now).unwrap_or(0)
            }
        });
        let grouped = (!self.acknowledge.is_empty())
            .then(|| GROUPED.saturating_sub(since(now, self.acknowledge_since).unwrap_or(GROUPED)));
        segments.chain(grouped).min()
    }

    /// Returns whether another segment can be made.
    fn can_begin(&self) -> bool {
        // One goes even to a side with no room, whose answer says when it has.
        let window = self.their_room.clamp(1, WINDOW);
        !self.waiting.is_empty() && self.on_the_way.len() < as_length(window)
            // Those acknowledged out of order leave the first one waiting.
            && self
                .on_the_way
                .front()
                .is_none_or(|first| self.next.wrapping_sub(first.number) < window)
    }

    /// Returns the next packet to send, if one is due.
    pub(crate) fn packet(&mut self, now: u32) -> Option<Vec<u8>> {
        if self.due(now) != Some(0) {
            return None;
        }
        let mut packet = Vec::with_capacity(self.longest);
        if std::mem::take(&mut self.tell_window) {
            self.write(&mut packet, TELL_WINDOW, now, 0, &[]);
        }
        // Every packet says up to where everything has come, so only what
        // came after a gap is named, and one more, for its time.
        while packet.len().saturating_add(HEADER) <= self.longest
            && let Some((number, time)) = self.acknowledge.pop_front()
        {
            if self.acknowledge.is_empty() || since(number, self.expected).is_some() {
                self.write(&mut packet, ACKNOWLEDGE, time, number, &[]);
            }
        }
        loop {
            let room = self.longest.saturating_sub(packet.len());
            let Some(most) = room.checked_sub(HEADER).filter(|most| *most > 0) else {
                break;
            };
            let due = self.on_the_way.iter_mut().find(|each| {
                (each.passed >= PASSED || since(now, each.due).is_some()) && each.data.len() <= most
            });
            if let Some(segment) = due {
                if segment.passed >= PASSED {
                    // Lost alone, so the way is not slower than thought.
                    segment.wait = self.wait;
                } else if segment.sent {
                    segment.wait = segment
                        .wait
                        .saturating_add(segment.wait / 2)
                        .min(LONGEST_WAIT);
                }
                segment.sent = true;
                segment.passed = 0;
                segment.due = now.wrapping_add(segment.wait);
                let (number, data) = (segment.number, segment.data.clone());
                self.write(&mut packet, PUSH, now, number, &data);
                continue;
            }
            // A segment is made as long as fits, but not a sliver of what is
            // waiting.
            if !self.can_begin() || most < self.waiting.len().min(HEADER) {
                break;
            }
            let length = self.waiting.len().min(most);
            self.on_the_way.push_back(Segment {
                number: self.next,
                data: self.waiting.drain(..length).collect(),
                due: now,
                wait: self.wait,
                sent: false,
                passed: 0,
            });
            self.next = self.next.wrapping_add(1);
        }
        (!packet.is_empty()).then_some(packet)
    }

    fn write(&self, packet: &mut Vec<u8>, command: u8, time: u32, number: u32, data: &[u8]) {
        let early = u32::try_from(self.early.len()).unwrap_or(WINDOW);
        let room = u16::try_from(WINDOW.saturating_sub(early)).unwrap_or(0);
        packet.extend(self.conversation.to_le_bytes());
        packet.extend([command, 0]);
        packet.extend(room.to_le_bytes());
        packet.extend(time.to_le_bytes());
        packet.extend(number.to_le_bytes());
        packet.extend(self.expected.to_le_bytes());
        packet.extend(u32::try_from(data.len()).unwrap_or(0).to_le_bytes());
        packet.extend(data);
    }
}

/// Returns a count of segments as a length.
fn as_length(count: u32) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}

/// Reads the first segment of `packet`, and returns it with what follows.
fn read(packet: &[u8], conversation: u32) -> Option<(Read<'_>, &[u8])> {
    let (header, rest) = packet.split_first_chunk::<HEADER>()?;
    let (its_own, header) = header.split_first_chunk::<4>()?;
    let (&[command, _], header) = header.split_first_chunk::<2>()?;
    let (room, header) = header.split_first_chunk::<2>()?;
    let (time, header) = header.split_first_chunk::<4>()?;
    let (number, header) = header.split_first_chunk::<4>()?;
    let (before, header) = header.split_first_chunk::<4>()?;
    let length = u32::from_le_bytes(*header.first_chunk()?);
    if u32::from_le_bytes(*its_own) != conversation || !(PUSH..=TELL_WINDOW).contains(&command) {
        return None;
    }
    let (data, rest) = rest.split_at_checked(usize::try_from(length).ok()?)?;
    let read = Read {
        command,
        room: u16::from_le_bytes(*room),
        time: u32::from_le_bytes(*time),
        number: u32::from_le_bytes(*number),
        before: u32::from_le_bytes(*before),
        data,
    };
    Some((read, rest))
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests fail on a fault"
)]
mod tests {
    use super::*;

    /// A sequence of numbers that looks random and is the same in each run.
    pub(super) struct Dice(u64);

    impl Dice {
        fn throw(&mut self, sides: u32) -> u32 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            u32::try_from(self.0 >> 33).unwrap() % sides
        }
    }

    fn sample(length: usize) -> Vec<u8> {
        (0..251).cycle().take(length).collect()
    }

    /// Has both sides send `length` bytes over a way that takes 20 to 40 ms,
    /// so that packets pass each other, and loses `lost` in a hundred.
    /// Returns when all had come, and how many packets it took.
    fn carried(length: usize, lost: u32, start: u32) -> (u32, usize) {
        let mut dice = Dice(u64::from(lost) + 7);
        let mut sides = [Kcp::new(9, 130), Kcp::new(9, 1_000)];
        let mut on_the_way: Vec<(u32, usize, Vec<u8>)> = Vec::new();
        let mut came = [Vec::new(), Vec::new()];
        let sent = sample(length);
        let mut left = [&sent[..], &sent[..]];
        let mut packets = 0;
        for passed in 0..600_000_u32 {
            let now = start.wrapping_add(passed);
            for side in 0..2 {
                if sides[side].waiting() < 4096 {
                    let (first, rest) = left[side].split_at(left[side].len().min(4096));
                    sides[side].send(first);
                    left[side] = rest;
                }
                while let Some(packet) = sides[side].packet(now) {
                    assert!(packet.len() <= [130, 1_000][side]);
                    packets += 1;
                    if dice.throw(100) >= lost {
                        let takes = 20 + dice.throw(20);
                        on_the_way.push((passed + takes, 1 - side, packet));
                    }
                }
            }
            on_the_way.retain(|(at, side, packet)| {
                if *at <= passed {
                    sides[*side].input(packet, now);
                }
                *at > passed
            });
            for side in 0..2 {
                came[side].extend(sides[side].received());
            }
            if came.iter().all(|came| came.len() == length) && sides.iter().all(Kcp::is_done) {
                assert!(came.iter().all(|came| *came == sent));
                return (passed, packets);
            }
        }
        panic!("not carried in ten minutes");
    }

    #[test]
    fn every_byte_comes_once_and_in_order_over_a_way_that_loses_some() {
        let (whole, packets) = carried(100_000, 0, 0);
        // 64 segments of up to 106 bytes for each round trip of 60 ms or so.
        assert!(whole < 1_500, "{whole} ms");
        assert!(packets < 2_000, "{packets} packets");
        for (lost, longest) in [(1, 3_000), (10, 10_000), (40, 60_000)] {
            let (took, _) = carried(100_000, lost, 0);
            assert!(took < longest, "{took} ms with {lost} in a hundred lost");
        }
    }

    #[test]
    fn a_time_that_starts_again_changes_nothing() {
        assert_eq!(carried(50_000, 0, 0), carried(50_000, 0, u32::MAX - 500));
    }

    #[test]
    fn numbers_that_start_again_change_nothing() {
        let (mut one, mut other) = (Kcp::new(1, 100), Kcp::new(1, 100));
        (one.next, other.expected) = (u32::MAX - 5, u32::MAX - 5);
        let sent = sample(2_000);
        one.send(&sent);
        let mut came = Vec::new();
        for now in 0..2_000 {
            while let Some(packet) = one.packet(now) {
                other.input(&packet, now);
            }
            while let Some(packet) = other.packet(now) {
                one.input(&packet, now);
            }
            came.extend(other.received());
        }
        assert!(came == sent && one.is_done() && one.next < 100);
    }

    #[test]
    fn acknowledgements_go_together() {
        let (mut one, mut other) = (Kcp::new(1, 100), Kcp::new(1, 100));
        one.send(&sample(700));
        while let Some(packet) = one.packet(0) {
            other.input(&packet, 0);
        }
        assert_eq!(other.packet(0), None);
        assert_eq!(other.due(4), Some(6));
        // All have come, so one that says so is enough.
        let packet = other.packet(10).unwrap();
        assert_eq!(packet.len(), HEADER);
        assert_eq!((other.packet(10), other.due(10)), (None, None));
        one.input(&packet, 20);
        assert!(one.is_done());
    }

    #[test]
    fn a_side_without_room_is_asked_with_one_segment() {
        let mut one = Kcp::new(1, 100);
        one.their_room = 0;
        one.send(&sample(500));
        assert!(one.packet(0).is_some() && one.packet(0).is_none());
        // Until it has some.
        let mut told = Vec::new();
        Kcp::new(1, 100).write(&mut told, TELL_WINDOW, 0, 0, &[]);
        one.input(&told, 5);
        assert!(one.packet(5).is_some());
        let mut asked = Vec::new();
        Kcp::new(1, 100).write(&mut asked, ASK_WINDOW, 0, 0, &[]);
        let mut other = Kcp::new(1, 100);
        other.input(&asked, 5);
        assert_eq!(other.packet(5).unwrap()[4], TELL_WINDOW);
    }

    /// The bytes kcp-go writes for a segment of data, by its `encode`.
    #[test]
    fn a_segment_has_the_form_of_the_protocol() {
        let mut one = Kcp::new(0x0403_0201, 100);
        one.send(b"hello");
        assert_eq!(
            one.packet(0x0807_0605).unwrap(),
            [
                1, 2, 3, 4, 81, 0, 64, 0, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, b'h',
                b'e', b'l', b'l', b'o'
            ]
        );
    }

    #[test]
    fn whatever_comes_is_bounded_and_ends_nothing() {
        let mut dice = Dice(1);
        let mut one = Kcp::new(1, 100);
        one.send(&sample(5_000));
        for now in 0..200_000 {
            let mut packet = Vec::new();
            for _ in 0..=dice.throw(3) {
                packet.extend(1_u32.to_le_bytes());
                packet.extend([80 + u8::try_from(dice.throw(6)).unwrap(), 0]);
                for _ in 0..4 {
                    let small = dice.throw(2) == 0;
                    let number = dice.throw(if small { 100 } else { u32::MAX });
                    packet.extend(number.to_le_bytes());
                }
                packet.truncate(packet.len() - 2);
                packet.extend(dice.throw(12).to_le_bytes());
                packet.extend(sample(usize::try_from(dice.throw(12)).unwrap()));
            }
            one.input(&packet, now);
            one.packet(now);
            assert!(one.early.len() < 64 && one.acknowledge.len() <= 64);
            assert!(one.on_the_way.len() <= 64);
            assert!((SHORTEST_WAIT..=LONGEST_WAIT).contains(&one.wait));
            one.received();
        }
    }
}
