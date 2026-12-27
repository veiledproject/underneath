//! What the Tor client remembers of its bridges.

use std::path::Path;

use arti_client::config::{ChannelMethod, HasChanMethod as _};
use serde_json::Value;
use tor_guardmgr::bridge::BridgeConfig;
use tor_linkspec::{HasRelayIds as _, PtTarget, RelayIds};

use crate::bridge::Bridge;

/// Has the client that is to start in the state folder `state` forget those
/// of its bridges that `bridges` has in another place, or by another
/// transport.
///
/// Arti knows a bridge by its identity. One it remembers from before under
/// another line is none of those it is given, and keeps the one with the same
/// identity from being tried, for as long as it is remembered: weeks.
pub(super) fn forget_moved(state: &Path, bridges: &[Bridge]) {
    if bridges.is_empty() {
        return;
    }
    let file = state.join(crate::state::GUARDS);
    // Restored within the limits of a kept state, or written by Arti.
    let Ok(read) = std::fs::read(&file) else {
        return;
    };
    if let Some(left) = without_moved(&read, bridges) {
        let _ = std::fs::write(&file, left);
    }
}

/// Returns `guards`, as Arti writes them, without the bridges that `bridges`
/// has elsewhere, or `None` if there are none of those.
fn without_moved(guards: &[u8], bridges: &[Bridge]) -> Option<Vec<u8>> {
    let given: Vec<BridgeConfig> = bridges
        .iter()
        .filter_map(|bridge| bridge.line().parse().ok())
        .collect();
    let mut all: Value = serde_json::from_slice(guards).ok()?;
    let set = all.get_mut("bridges")?;
    let mut moved = Vec::new();
    set.get_mut("guards")?.as_array_mut()?.retain(|guard| {
        let gone = has_moved(guard, &given).unwrap_or(false);
        if gone {
            moved.extend(guard.get("id").cloned());
        }
        !gone
    });
    if moved.is_empty() {
        return None;
    }
    if let Some(confirmed) = set.get_mut("confirmed").and_then(Value::as_array_mut) {
        confirmed.retain(|id| !moved.contains(id));
    }
    serde_json::to_vec(&all).ok()
}

/// Returns whether `guard` is one of the bridges `given`, and at none of the
/// places they are at. `None` if it cannot be read.
fn has_moved(guard: &Value, given: &[BridgeConfig]) -> Option<bool> {
    let read = |field| guard.get(field).cloned();
    let ids: RelayIds = serde_json::from_value(read("id")?).ok()?;
    let targets: Vec<PtTarget> = match read("pt_targets") {
        Some(targets) => serde_json::from_value(targets).ok()?,
        None => Vec::new(),
    };
    let method = match targets.into_iter().next() {
        Some(target) => ChannelMethod::Pluggable(target),
        None => ChannelMethod::Direct(serde_json::from_value(read("orports")?).ok()?),
    };
    let same: Vec<_> = given
        .iter()
        .filter(|bridge| ids.has_any_relay_id_from(*bridge))
        .collect();
    let stays = |bridge: &&BridgeConfig| bridge.chan_method().contained_by(&method);
    Some(!same.is_empty() && !same.iter().any(stays))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    const TWO: &str = "4352E58420E68F5E40BF7C74FADDCCD9D1349413";

    /// Returns `lines` as Arti remembers them.
    fn remembered(lines: &[&str]) -> Vec<u8> {
        let mut guards = Vec::new();
        let mut confirmed = Vec::new();
        for line in lines {
            let bridge: BridgeConfig = line.parse().unwrap();
            let id = serde_json::to_value(RelayIds::from_relay_ids(&bridge)).unwrap();
            confirmed.push(id.clone());
            guards.push(match bridge.chan_method() {
                ChannelMethod::Direct(addrs) => serde_json::json!({"id": id, "orports": addrs}),
                ChannelMethod::Pluggable(target) => {
                    serde_json::json!({"id": id, "orports": [], "pt_targets": [target]})
                }
                _ => Value::Null,
            });
        }
        let set = serde_json::json!({"guards": guards, "confirmed": confirmed});
        serde_json::to_vec(&serde_json::json!({"default": {"guards": [1]}, "bridges": set}))
            .unwrap()
    }

    fn bridges(lines: &[&str]) -> Vec<Bridge> {
        lines.iter().map(|line| line.parse().unwrap()).collect()
    }

    #[test]
    fn a_bridge_given_at_another_place_is_forgotten_and_no_other() {
        let plain = format!("192.0.2.7:443 {ONE}");
        let moved = format!("192.0.2.8:443 {ONE}");
        let carried = format!("obfs4 192.0.2.7:443 {ONE} cert=a iat-mode=0");
        let renewed = format!("obfs4 192.0.2.7:443 {ONE} cert=b iat-mode=0");
        let other = format!("192.0.2.9:443 {TWO}");
        for (before, now) in [
            (&plain, &moved),
            (&plain, &carried),
            (&carried, &plain),
            (&carried, &renewed),
        ] {
            let left = without_moved(&remembered(&[before, &other]), &bridges(&[now]));
            let left: Value = serde_json::from_slice(&left.expect("it has moved")).unwrap();
            let expected: Value = serde_json::from_slice(&remembered(&[&other])).unwrap();
            assert_eq!(left, expected, "{before} -> {now}");
        }
        let guards = remembered(&[&plain, &other]);
        // As it was, among others, or not given at all.
        for now in [
            &[&*plain][..],
            &[&*moved, &*plain],
            &["192.0.2.1:1 89ABCDEF0123456789ABCDEF0123456789ABCDEF"],
        ] {
            assert_eq!(without_moved(&guards, &bridges(now)), None, "{now:?}");
        }
        // Whatever cannot be read is Arti's to judge.
        for guards in [
            "",
            "[]",
            "{}",
            r#"{"bridges": 1}"#,
            r#"{"bridges": {"guards": [1]}}"#,
        ] {
            assert_eq!(without_moved(guards.as_bytes(), &bridges(&[&moved])), None);
        }
    }
}
