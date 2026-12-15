//! Compares the Tor subprotocols this build supports as a client with what
//! the network asks of clients. Lacking a recommended subprotocol is a
//! warning; lacking a required one stops the client.
//!
//! Arti keeps its supported set and its release date private, and uses
//! them to decide when a consensus is recent enough to obey. Both are
//! copied here the way arti-client assembles them, and
//! `cargo xtask standalone` fails when the arti-client being built no
//! longer matches.

use std::time::SystemTime;

use tor_netdoc::doc::netstatus::{ProtoStatuses, ProtocolSupportError};
use tor_protover::Protocols;

/// The release date of arti-client, as its `release_date.rs` gives it.
///
/// A consensus older than this is not obeyed, because the release itself
/// shows that a newer consensus allows it.
pub(crate) const RELEASED: &str = "2026-12-01";

/// Returns the subprotocols of `recommended` and `required` that this build
/// lacks, in Tor's notation, or `None` if it lacks none.
pub(crate) fn lacking(recommended: &Protocols, required: &Protocols) -> Option<String> {
    let missing = recommended.union(required).difference(&supported());
    (!missing.is_empty()).then(|| missing.to_string())
}

/// Returns the subprotocols required of clients by `statuses` that this
/// build lacks, in the case where arti-client would end the process for
/// it: when the consensus they come from, published at `published`, is not
/// older than the release. Returns `None` otherwise.
pub(crate) fn required_and_lacking(
    published: SystemTime,
    statuses: &ProtoStatuses,
) -> Option<String> {
    if published < released() {
        return None;
    }
    match statuses.client().check_protocols(&supported()) {
        Err(ProtocolSupportError::MissingRequired(missing)) => Some(missing.to_string()),
        Err(other) if other.should_shutdown() => Some(other.to_string()),
        _ => None,
    }
}

/// Returns the start of the day of [`RELEASED`], in UTC.
fn released() -> SystemTime {
    let mut parts = RELEASED
        .split('-')
        .map(|part| part.parse::<i64>().unwrap_or(0));
    let (year, month, day) = (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    );
    // Days from the civil date, by Howard Hinnant's algorithm.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let of_cycle = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    let days = era * 146_097 + of_cycle - 719_468;
    let seconds = u64::try_from(days * 86_400).unwrap_or(0);
    SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds)
}

/// Returns the subprotocols Arti supports as a client, assembled as
/// arti-client's private `supported_protocols` does for a build that
/// connects to and listens on onion addresses: the onion service
/// subprotocols are added to whatever it was built with.
fn supported() -> Protocols {
    use tor_protover::named::{HSDIR_V3, HSINTRO_RATELIM, HSINTRO_V3, HSREND_V3};
    let onion: Protocols = [HSINTRO_V3, HSINTRO_RATELIM, HSREND_V3, HSDIR_V3]
        .into_iter()
        .collect();
    tor_proto::supported_client_protocols()
        .union(&tor_netdoc::supported_protocols())
        .union(&tor_dirmgr::supported_client_protocols())
        .union(&tor_hsservice::supported_hsservice_protocols())
        .union(&tor_hsclient::supported_hsclient_protocols())
        .union(&onion)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_network_recommends_and_arti_lacks_is_named() {
        let protocols = |text: &str| text.parse::<Protocols>().unwrap();
        // What the network recommended and required of clients in
        // February 2026.
        let recommended = protocols(
            "Cons=2 Desc=2 DirCache=2 FlowCtrl=1-2 HSDir=2 HSIntro=4 HSRend=2 Link=4-5 \
             Microdesc=2 Relay=2-4",
        );
        let required = protocols("Cons=2 Desc=2 FlowCtrl=1 Link=4 Microdesc=2 Relay=2");
        assert_eq!(lacking(&recommended, &required), None);
        assert_eq!(
            lacking(&protocols("Relay=2-9"), &protocols("Link=4-7")),
            Some("Link=6-7 Relay=7-9".to_owned())
        );
    }

    #[test]
    fn the_release_day_is_read_as_utc() {
        assert_eq!(
            released()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            // 2026-12-01T00:00:00Z
            1_796_083_200
        );
    }

    /// Returns a consensus that asks things of clients and nothing of
    /// relays.
    fn asking(recommended: &str, required: &str) -> ProtoStatuses {
        let protocols = |text: &str| text.parse::<Protocols>().unwrap();
        ProtoStatuses {
            client: tor_netdoc::doc::netstatus::ProtoStatus {
                recommended: protocols(recommended),
                required: protocols(required),
                __non_exhaustive: (),
            },
            relay: tor_netdoc::doc::netstatus::ProtoStatus::default(),
            __non_exhaustive: (),
        }
    }

    #[test]
    fn a_requirement_stops_the_client_only_from_a_consensus_after_the_release() {
        let statuses = asking("Relay=2-4", "Relay=2 Link=60");
        let day = std::time::Duration::from_hours(24);
        assert_eq!(required_and_lacking(released() - day, &statuses), None);
        assert_eq!(
            required_and_lacking(released() + day, &statuses).as_deref(),
            Some("Link=60")
        );
        let met = asking("", "Relay=2");
        assert_eq!(required_and_lacking(released() + day, &met), None);
    }

    /// What the network requires is reported as soon as the client starts
    /// following the directory. The directory itself reports only later
    /// changes, so a requirement that came with the first consensus would
    /// otherwise never be heard of.
    #[tokio::test]
    async fn a_requirement_already_there_is_told_to_whoever_begins_to_listen() {
        use tor_netdir::DirEvent;

        use super::super::{Change, changes_of};
        use crate::combinators::next;
        let day = std::time::Duration::from_hours(24);
        let lacking = std::sync::Arc::new(asking("Relay=2-4", "Relay=2 Link=60"));
        let mut changes = changes_of(Events([DirEvent::NewConsensus].into(), true), move || {
            Some((released() + day, std::sync::Arc::clone(&lacking)))
        });
        assert_eq!(
            next(&mut changes).await,
            Some(Change::Obsolete("Link=60".to_owned()))
        );
        assert_eq!(next(&mut changes).await, Some(Change::Consensus));
        // Nothing is reported when the network asks for nothing more.
        let met = std::sync::Arc::new(asking("", "Relay=2"));
        let mut changes = changes_of(
            Events(
                [DirEvent::NewProtocolRecommendation, DirEvent::NewConsensus].into(),
                false,
            ),
            move || Some((released() + day, std::sync::Arc::clone(&met))),
        );
        assert_eq!(next(&mut changes).await, Some(Change::Consensus));
        assert_eq!(next(&mut changes).await, None);
    }

    /// A directory's events, in order, followed by an end or, if the flag
    /// is set, by waiting forever.
    struct Events(std::collections::VecDeque<tor_netdir::DirEvent>, bool);

    impl futures_core::Stream for Events {
        type Item = tor_netdir::DirEvent;

        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            match self.0.pop_front() {
                Some(event) => std::task::Poll::Ready(Some(event)),
                None if self.1 => std::task::Poll::Pending,
                None => std::task::Poll::Ready(None),
            }
        }
    }
}
