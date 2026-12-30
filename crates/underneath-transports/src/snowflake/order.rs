//! The order of a volunteer's packets.
//!
//! A volunteer sends some packets a little out of order, and so do some ways.
//! SCTP takes a packet that later ones overtake for lost: it has it sent again,
//! and the volunteer then sends half as fast. So a packet that comes before its
//! time is kept for a moment, until those before it have come.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// How long a packet is kept for those before it, and how many are.
const KEPT: Duration = Duration::from_millis(5);
const MOST: usize = 512;

/// How far ahead or behind a number can be and still belong to the same row.
const FAR: u64 = 4096;

/// The packets of DTLS 1.2, put in order by the numbers of their records. A
/// number is not authenticated, so all a wrong one does is that packets are
/// passed on as they come, or a moment later.
#[derive(Default)]
pub(super) struct Order {
    /// The number expected next, once one has come.
    next: Option<u64>,
    early: BTreeMap<u64, (Instant, Vec<u8>)>,
}

impl Order {
    /// Returns whether `packet` is to be used now. If not, it is kept, and
    /// [`Order::ready`] gives it back.
    pub(super) fn is_next(&mut self, packet: &[u8], now: Instant) -> bool {
        let Some((first, last)) = numbers(packet) else {
            return true;
        };
        let after = last.saturating_add(1);
        let Some(next) = self.next else {
            self.next = Some(after);
            return true;
        };
        if first.abs_diff(next) > FAR {
            // The row begins anew. What is kept of the old one goes first come,
            // first served.
            self.next = Some(after);
            return true;
        }
        if first > next && self.early.len() < MOST {
            self.early
                .entry(first)
                .or_insert_with(|| (now, packet.to_vec()));
            return false;
        }
        self.next = Some(next.max(after));
        true
    }

    /// Returns a packet that was kept and is to be used now: those before it
    /// have come, or it has waited long enough.
    pub(super) fn ready(&mut self, now: Instant) -> Option<Vec<u8>> {
        let (&number, _) = self.early.first_key_value()?;
        let is_next = self.next.is_none_or(|next| number <= next);
        if !is_next && self.due().is_none_or(|due| now < due) {
            return None;
        }
        let (_, (_, packet)) = self.early.pop_first()?;
        let last = numbers(&packet).map_or(number, |(_, last)| last);
        let after = last.saturating_add(1);
        self.next = Some(self.next.map_or(after, |next| next.max(after)));
        Some(packet)
    }

    /// When a packet has waited long enough, though nothing comes.
    pub(super) fn due(&self) -> Option<Instant> {
        let oldest = self.early.values().map(|(came, _)| *came).min()?;
        oldest.checked_add(KEPT)
    }
}

/// Returns the numbers of the first and the last record of a packet, if they
/// are records of DTLS 1.2 that are encrypted.
fn numbers(packet: &[u8]) -> Option<(u64, u64)> {
    let mut rest = packet;
    let mut found: Option<(u64, u64)> = None;
    while let Some((header, after)) = rest.split_first_chunk::<13>() {
        let [20..=23, 0xfe, 0xfd, 0, 1, number @ .., high, low] = *header else {
            break;
        };
        let number: [u8; 6] = number;
        let number = number
            .iter()
            .fold(0, |number, byte| (number << 8) | u64::from(*byte));
        found = Some((found.map_or(number, |(first, _)| first), number));
        let length = usize::from(u16::from_be_bytes([high, low]));
        rest = after.get(length..).unwrap_or_default();
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(number: u8) -> Vec<u8> {
        vec![23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, number, 0, 1, number]
    }

    /// Gives the packets of `numbers` and returns those used by then.
    fn used(order: &mut Order, numbers: &[u8], now: Instant) -> Vec<u8> {
        let mut used = Vec::new();
        for number in numbers {
            let packet = record(*number);
            if order.is_next(&packet, now) {
                used.push(*number);
            }
            while let Some(packet) = order.ready(now) {
                used.extend(packet.last());
            }
        }
        used
    }

    #[test]
    fn packets_are_put_in_order() {
        let now = Instant::now();
        let mut order = Order::default();
        assert_eq!(used(&mut order, &[1, 2, 5, 4], now), [1, 2]);
        assert_eq!(used(&mut order, &[3, 6, 6, 2], now), [3, 4, 5, 6, 6, 2]);
        assert_eq!(order.due(), None);
    }

    #[test]
    fn a_lost_packet_is_not_waited_for_long() {
        let now = Instant::now();
        let mut order = Order::default();
        assert_eq!(used(&mut order, &[1, 3, 4], now), [1]);
        let due = order.due().unwrap();
        assert_eq!(due, now + KEPT);
        assert!(order.ready(now).is_none());
        assert_eq!(order.ready(due).unwrap(), record(3));
        assert_eq!(order.ready(due).unwrap(), record(4));
        assert!(order.ready(due).is_none());
        // It is still used when it comes after all.
        assert_eq!(used(&mut order, &[2, 5], due), [2, 5]);
    }

    /// What is no such record, and a number far from the others, waits for
    /// nothing, and little is kept.
    #[test]
    fn a_strange_packet_holds_nothing_up() {
        let now = Instant::now();
        let mut order = Order::default();
        assert_eq!(used(&mut order, &[1], now), [1]);
        let far = [23, 0xfe, 0xfd, 0, 1, 1, 0, 0, 0, 0, 1, 0, 1, 1];
        assert!(order.is_next(&far, now));
        assert_eq!(used(&mut order, &[2, 3], now), [2, 3]);
        let mut cut = record(9);
        while cut.pop().is_some() {
            assert!(order.is_next(&cut, now) || cut.len() == 13);
        }
        assert!(order.is_next(&[0x2c; 40], now));
        for number in 0..=u16::MAX {
            let [high, low] = number.to_be_bytes();
            order.is_next(&[23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, high, low, 0, 0], now);
            assert!(order.early.len() <= MOST);
        }
    }
}
