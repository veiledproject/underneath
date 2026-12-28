//! What a session tries next on its way to the Tor network, and when it
//! gives up.
//!
//! The pathfinder is told how the way in use fares, and says whether to go
//! on with it. It touches no network and reads no clock, so its tests give
//! it both.

use std::time::Duration;

use crate::Blockage;
use crate::reach::Way;

/// How long a way may get nowhere before it is left.
const PATIENCE: Duration = Duration::from_secs(30);

/// How long a way may take in all, so that every start ends, and one that is
/// only let through in drops is left too.
pub(crate) const LONGEST: Duration = Duration::from_mins(5);

/// How much has to arrive for a way to count as getting somewhere. Tor's
/// directory comes in documents of hundreds of kilobytes, and nothing else
/// shows that one is on its way.
const ENOUGH: u64 = 16 * 1024;

/// How the way in use fares.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Reading {
    /// Whether the Tor client is connected and can carry traffic.
    pub(crate) ready: bool,
    /// How far the client has come, from 0 to 1.
    pub(crate) fraction: f32,
    /// The bytes that have arrived from relays.
    pub(crate) arrived: u64,
    /// What the client finds wrong.
    pub(crate) blockage: Option<Blockage>,
    /// How many connections failed for want of a network.
    pub(crate) no_network: u64,
    /// How many others were begun: made, failed for another reason, given up
    /// on, or still waited for.
    pub(crate) others: u64,
    /// How many of those were made.
    pub(crate) made: u64,
    /// How many lookups of a bridge's server failed.
    pub(crate) not_found: u64,
}

/// What to do about the way in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// It works.
    Ready,
    /// Go on with it.
    GoOn,
    /// Leave it.
    Leave(Blockage),
}

/// How long after a start was cut short the next one is taken to go on with
/// it. After longer, the network may be another.
const TOGETHER: Duration = Duration::from_secs(10);

/// How much of [`PATIENCE`] such a later start has at least.
const AGAIN: Duration = Duration::from_secs(8);

/// How long after such a start the machine may be on another network, where
/// what failed before may work. The Tor Project is then asked for bridges
/// only after the other ways have been tried again.
const ELSEWHERE: Duration = Duration::from_mins(5);

/// Goes through the ways of a session, in their order. It outlasts a start
/// that is cut short, so that the next goes on where that one was.
#[derive(Debug)]
pub(crate) struct Pathfinder {
    /// At least one.
    ways: Vec<Way>,
    /// Which of them is in use.
    at: usize,
    /// The reading when the way last got somewhere.
    last: Reading,
    /// How long it has got nowhere.
    idle: Duration,
    /// How long it has been in use.
    used: Duration,
    /// How long it has been looked for a bridge that works, to go by.
    pub(crate) sought: Duration,
    /// How long it may get nowhere.
    patience: Duration,
    /// Whether the clock was found to be wrong on a way left before.
    skewed: bool,
    /// When it was last looked at, which the caller sets.
    pub(crate) looked: Option<std::time::Instant>,
}

impl Pathfinder {
    /// Returns a pathfinder for `ways`, beginning with `last`, the one that
    /// worked last, if it is among them. There is none without ways.
    pub(crate) fn new(mut ways: Vec<Way>, last: Option<Way>) -> Option<Self> {
        if let Some(last) = last
            && let Some(at) = ways.iter().position(|way| *way == last)
        {
            ways[..=at].rotate_right(1);
        }
        (!ways.is_empty()).then(|| Self {
            ways,
            at: 0,
            last: Reading::default(),
            idle: Duration::ZERO,
            used: Duration::ZERO,
            sought: Duration::ZERO,
            patience: PATIENCE,
            skewed: false,
            looked: None,
        })
    }

    /// Returns the pathfinder with another patience than [`PATIENCE`].
    #[cfg(test)]
    pub(crate) fn patient_for(mut self, patience: Duration) -> Self {
        self.patience = patience;
        self
    }

    /// Returns the way in use.
    pub(crate) fn way(&self) -> Way {
        self.ways[self.at]
    }

    /// Goes on `away` after a start was cut short. If that was a while ago,
    /// the way gets some of its time back. Returns whether it begins with the
    /// first way again.
    pub(crate) fn resume(&mut self, away: Duration) -> bool {
        if away >= ELSEWHERE && self.way() == Way::Fetched {
            self.at = 0;
            self.start_over();
            self.used = Duration::ZERO;
            self.sought = Duration::ZERO;
            return true;
        }
        if away >= TOGETHER {
            self.idle = self.idle.min(self.patience.saturating_sub(AGAIN));
            self.used = Duration::ZERO;
            self.sought = Duration::ZERO;
        }
        false
    }

    /// Gives the way its time to get somewhere again, for a client that
    /// starts from nothing after one could not start with the kept state.
    pub(crate) fn start_over(&mut self) {
        self.idle = Duration::ZERO;
        self.last = Reading::default();
    }

    /// Gives the way in use its time to get somewhere again, by another
    /// bridge. Returns whether it has any left: all of them together have as
    /// long as one way.
    pub(crate) fn another_bridge(&mut self) -> bool {
        self.start_over();
        self.used < LONGEST && self.sought < LONGEST
    }

    /// Notes that the Tor client starts from the beginning, on the way in
    /// use. How long the way has got nowhere is kept: an application that
    /// gives up on each start early would otherwise never see another way.
    pub(crate) fn begin(&mut self) {
        self.last = Reading {
            fraction: self.last.fraction,
            ..Reading::default()
        };
    }

    /// Returns what to do, given how the way fares after `passed` more time.
    pub(crate) fn look(&mut self, now: Reading, passed: Duration) -> Verdict {
        if now.ready {
            return Verdict::Ready;
        }
        self.idle += passed;
        self.used += passed;
        if now.fraction > self.last.fraction || now.arrived >= self.last.arrived + ENOUGH {
            self.advance(now);
        }
        if self.idle < self.patience && self.used < LONGEST {
            Verdict::GoOn
        } else {
            Verdict::Leave(self.why(now))
        }
    }

    /// Leaves the way in use because of `why`. Returns whether there is
    /// another to try; if not, the search has ended.
    pub(crate) fn leave(&mut self, why: Blockage) -> bool {
        self.last = Reading::default();
        self.idle = Duration::ZERO;
        self.used = Duration::ZERO;
        self.sought = Duration::ZERO;
        // Every way needs a network, and none is at fault without one.
        if why == Blockage::NoNetwork {
            self.at = 0;
            return false;
        }
        self.skewed |= why == Blockage::ClockSkewed;
        self.at = (self.at + 1) % self.ways.len();
        // Bridges are few, and none helps against a wrong clock.
        if self.skewed && self.way() == Way::Fetched {
            self.at = 0;
        }
        if self.at == 0 {
            self.skewed = false;
        }
        self.at != 0
    }

    fn advance(&mut self, now: Reading) {
        self.last = Reading {
            fraction: now.fraction.max(self.last.fraction),
            ..now
        };
        self.idle = Duration::ZERO;
    }

    /// Returns what is wrong with a way that got nowhere since the last
    /// reading kept.
    fn why(&self, now: Reading) -> Blockage {
        if now.no_network > self.last.no_network && now.others <= self.last.others {
            return Blockage::NoNetwork;
        }
        if now.not_found > self.last.not_found && now.others <= self.last.others {
            return Blockage::ServerNotFound;
        }
        match now.blockage {
            Some(why @ (Blockage::ClockSkewed | Blockage::NoRelayList)) => why,
            // The client says there is no network when no connection is
            // made, which here has another reason. And a way that ran out
            // of time while it got somewhere is slow, not filtered.
            _ if now.made == 0 || self.idle < self.patience => Blockage::TorUnreachable,
            _ => Blockage::Filtered,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reach::Mode;

    const SECOND: Duration = Duration::from_secs(1);

    /// Looks each second until something other than going on is said, for
    /// ten minutes at most, and returns it with the seconds it took.
    fn after(finder: &mut Pathfinder, reading: impl Fn(u64) -> Reading) -> Option<(u64, Verdict)> {
        (1..=600).find_map(|second| {
            let said = finder.look(reading(second), SECOND);
            (said != Verdict::GoOn).then_some((second, said))
        })
    }

    fn both() -> Pathfinder {
        Pathfinder::new(vec![Way::Bridges, Way::Relays], None).unwrap()
    }

    fn failing(seconds: u64) -> Reading {
        Reading {
            others: seconds,
            ..Reading::default()
        }
    }

    #[test]
    fn each_mode_has_its_ways_in_order() {
        use Way::{Bridges, Fetched, Kept, Relays};
        let automatic = |relays, openly| Mode::Automatic { relays, openly };
        for (mode, ways) in [
            (Mode::Direct, &[Relays][..]),
            (Mode::Bridges, &[Bridges]),
            (automatic(true, true), &[Bridges, Relays, Kept, Fetched]),
            (automatic(false, true), &[Bridges, Kept, Fetched]),
            (automatic(false, false), &[Bridges, Kept, Fetched]),
        ] {
            assert_eq!(mode.ways(true, true, true), ways, "{mode:?}");
            // Without one, the others stay in their order.
            let without = |left: Way| -> Vec<Way> {
                ways.iter().copied().filter(|way| *way != left).collect()
            };
            assert_eq!(mode.ways(false, true, true), without(Bridges));
            assert_eq!(mode.ways(true, false, true), without(Kept));
            assert_eq!(mode.ways(true, true, false), without(Fetched));
        }
    }

    #[test]
    fn the_bridges_of_a_way_have_its_time_together() {
        let mut finder = both();
        let mut seconds = 0;
        loop {
            let (took, said) = after(&mut finder, failing).unwrap();
            seconds += took;
            assert_eq!(said, Verdict::Leave(Blockage::TorUnreachable));
            if !finder.another_bridge() {
                break;
            }
            assert_eq!(finder.way(), Way::Bridges);
        }
        assert_eq!(seconds, LONGEST.as_secs());
        assert!(finder.leave(Blockage::TorUnreachable) && finder.another_bridge());
        finder.sought = LONGEST;
        assert!(!finder.another_bridge());
    }

    #[test]
    fn no_bridge_is_asked_for_with_a_wrong_clock_or_without_a_network() {
        let ways = vec![Way::Relays, Way::Kept, Way::Fetched];
        let mut finder = Pathfinder::new(ways, None).unwrap();
        for _ in 0..2 {
            assert!(finder.leave(Blockage::ClockSkewed));
            assert_eq!(finder.way(), Way::Kept);
            assert!(!finder.leave(Blockage::TorUnreachable));
            assert_eq!(finder.way(), Way::Relays);
        }
        assert!(finder.leave(Blockage::Filtered));
        assert!(!finder.leave(Blockage::NoNetwork));
        assert!(finder.leave(Blockage::Filtered) && finder.leave(Blockage::Filtered));
        assert_eq!(finder.way(), Way::Fetched);
    }

    #[test]
    fn a_mode_never_gives_a_way_it_excludes_whatever_worked_last() {
        for mode in [
            Mode::Direct,
            Mode::Bridges,
            Mode::Automatic {
                relays: true,
                openly: true,
            },
            Mode::Automatic {
                relays: false,
                openly: true,
            },
        ] {
            let ways = mode.ways(true, true, true);
            for last in [None, Some(Way::Relays), Some(Way::Bridges), Some(Way::Kept)] {
                let mut finder = Pathfinder::new(ways.clone(), last).unwrap();
                for _ in 0..10 {
                    let mut seen = Vec::new();
                    for step in 1..=ways.len() {
                        seen.push(finder.way());
                        let more = finder.leave(Blockage::Filtered);
                        assert_eq!(more, step < ways.len());
                    }
                    assert!(ways.iter().all(|way| seen.contains(way)));
                    if let Some(last) = last.filter(|last| ways.contains(last)) {
                        assert_eq!(seen[0], last);
                    }
                }
            }
        }
        assert!(Pathfinder::new(Vec::new(), Some(Way::Relays)).is_none());
    }

    #[test]
    fn a_way_that_gets_nowhere_is_left() {
        let left = |why| Some((30, Verdict::Leave(why)));
        assert_eq!(after(&mut both(), failing), left(Blockage::TorUnreachable));
        let silent = after(&mut both(), |_| Reading::default());
        assert_eq!(silent, left(Blockage::TorUnreachable));
        let filtered = after(&mut both(), |second| Reading {
            made: second,
            ..Reading::default()
        });
        assert_eq!(filtered, left(Blockage::Filtered));
        let skewed = after(&mut both(), |second| Reading {
            made: second,
            blockage: Some(Blockage::ClockSkewed),
            ..Reading::default()
        });
        assert_eq!(skewed, left(Blockage::ClockSkewed));
    }

    #[test]
    fn a_way_that_gets_somewhere_is_kept_for_a_time() {
        // A document arrives slowly: nothing but its bytes shows it.
        let slow = after(&mut both(), |second| Reading {
            made: 1,
            arrived: second * 1000,
            ..Reading::default()
        });
        assert_eq!(slow, Some((300, Verdict::Leave(Blockage::TorUnreachable))));
        // Too little arrives for anything.
        let drops = after(&mut both(), |second| Reading {
            made: 1,
            arrived: second * 100,
            ..Reading::default()
        });
        assert_eq!(drops, Some((30, Verdict::Leave(Blockage::Filtered))));
        let ready = after(&mut both(), |second| Reading {
            ready: second == 200,
            fraction: if second < 190 { 0.5 } else { 0.9 },
            arrived: second * 1000,
            ..Reading::default()
        });
        assert_eq!(ready, Some((200, Verdict::Ready)));
    }

    #[test]
    fn a_missing_network_ends_the_start_and_leaves_no_way() {
        let mut finder = both();
        let none = |second| Reading {
            no_network: second,
            blockage: Some(Blockage::NoNetwork),
            ..Reading::default()
        };
        let said = after(&mut finder, none);
        assert_eq!(said, Some((30, Verdict::Leave(Blockage::NoNetwork))));
        assert!(!finder.leave(Blockage::NoNetwork));
        assert_eq!(finder.way(), Way::Bridges);
        // The way after the first is no different: the next start begins
        // with the first again.
        assert!(finder.leave(Blockage::TorUnreachable));
        assert_eq!(finder.way(), Way::Relays);
        assert!(!finder.leave(Blockage::NoNetwork));
        assert_eq!(finder.way(), Way::Bridges);
        // One connection that did not fail for want of a network shows one,
        // even if nothing more is heard of it.
        let blocked = after(&mut finder, |second| Reading {
            others: 1,
            ..none(second)
        });
        assert_eq!(
            blocked,
            Some((30, Verdict::Leave(Blockage::TorUnreachable)))
        );
    }

    #[test]
    fn a_start_long_after_one_cut_short_has_time_of_its_own() {
        let mut finder = both();
        let cut = |finder: &mut Pathfinder, seconds| {
            (1..=seconds).find(|_| finder.look(Reading::default(), SECOND) != Verdict::GoOn)
        };
        assert_eq!(cut(&mut finder, 28), None);
        finder.resume(SECOND * 3600);
        finder.begin();
        assert_eq!(cut(&mut finder, 30), Some(8));
        assert!(finder.leave(Blockage::TorUnreachable));
        // At once after it, no time is given back.
        assert_eq!(cut(&mut finder, 28), None);
        finder.resume(SECOND);
        finder.begin();
        assert_eq!(cut(&mut finder, 30), Some(2));
    }

    /// On another network the relays may work, and the Tor Project is not
    /// asked before they have been tried there.
    #[test]
    fn a_start_much_later_begins_anew_rather_than_ask_for_bridges() {
        for (before, away, way) in [
            (1, ELSEWHERE, Way::Relays),
            (1, SECOND * 299, Way::Fetched),
            (0, ELSEWHERE, Way::Bridges),
        ] {
            let ways = vec![Way::Relays, Way::Fetched];
            let mut finder = Pathfinder::new(ways, None).unwrap();
            if before == 0 {
                finder = both();
            } else {
                assert!(finder.leave(Blockage::TorUnreachable));
            }
            let anew = finder.resume(away);
            assert_eq!((anew, finder.way()), (way == Way::Relays, way));
        }
    }

    #[test]
    fn starts_cut_short_add_up() {
        let mut finder = both();
        for _ in 0..2 {
            finder.begin();
            for second in 1..=12 {
                // Each gets as far as the one before it.
                let now = Reading {
                    fraction: 0.075,
                    ..failing(second)
                };
                assert_eq!(finder.look(now, SECOND), Verdict::GoOn);
            }
        }
        finder.begin();
        let left = after(&mut finder, |second| Reading {
            fraction: 0.075,
            ..failing(second)
        });
        // The first second of all got somewhere.
        assert_eq!(left, Some((7, Verdict::Leave(Blockage::TorUnreachable))));
    }
}
