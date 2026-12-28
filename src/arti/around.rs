//! Has Arti go round a relay: enter the Tor network by another one, while the
//! connection to the first stays open for the streams it carries.
//!
//! Arti puts every new circuit on a connection that is open, and has no way to
//! keep one for its open streams alone. Its configuration can say which
//! addresses are reachable, though, and that decides only by which relay a new
//! circuit enters. So the relay's addresses are left out of them for a while.

use std::net::{IpAddr, SocketAddr};
use std::sync::Weak;

use arti_client::TorClient;
use arti_client::config::TorClientConfigBuilder;
use tor_linkspec::HasAddrs as _;
use tor_netdir::Timeliness;
use tor_netdoc::types::policy::{AddrPortPattern, IpPattern, PortRange};

/// Has `client`, which `config` configured, enter by none of `relays` from here
/// on, and by any other. Returns whether it does.
pub(super) fn go<R: tor_rtcompat::Runtime>(
    client: &Weak<TorClient<R>>,
    config: &TorClientConfigBuilder,
    relays: &[SocketAddr],
) -> bool {
    let Some(client) = client.upgrade() else {
        return false;
    };
    let Some(avoided) = addresses(&client, relays) else {
        return false;
    };
    let mut config = config.clone();
    if !avoided.is_empty() {
        *config.path_rules().reachable_addrs() = all_but(&avoided).collect();
    }
    config.build().is_ok_and(|config| {
        let how = tor_config::Reconfigure::AllOrNothing;
        client.reconfigure(&config, how).is_ok()
    })
}

/// Returns `relays`' addresses, with every other that the directory gives for
/// each: a relay is reachable if any of its addresses is. `None` if there is no
/// directory.
fn addresses<R: tor_rtcompat::Runtime>(
    client: &TorClient<R>,
    relays: &[SocketAddr],
) -> Option<Vec<IpAddr>> {
    let mut all: Vec<IpAddr> = relays.iter().map(SocketAddr::ip).collect();
    if relays.is_empty() {
        return Some(all);
    }
    let netdir = client.dirmgr().ok()?.netdir(Timeliness::Timely).ok()?;
    for listed in netdir.relays() {
        if listed.addrs().any(|addr| relays.contains(&addr)) {
            all.extend(listed.addrs().map(|addr| addr.ip()));
        }
    }
    Some(all)
}

/// Returns patterns that match every address but `avoided`.
fn all_but(avoided: &[IpAddr]) -> impl Iterator<Item = AddrPortPattern> {
    let v4 = avoided.iter().filter_map(|address| match address {
        IpAddr::V4(address) => Some(u128::from(address.to_bits()) << 96),
        IpAddr::V6(_) => None,
    });
    let v6 = avoided.iter().filter_map(|address| match address {
        IpAddr::V4(_) => None,
        IpAddr::V6(address) => Some(address.to_bits()),
    });
    let v4 = split(&v4.collect::<Vec<_>>(), 32);
    let v6 = split(&v6.collect::<Vec<_>>(), 128);
    let v4 = v4.into_iter().map(|(bits, length)| {
        let first = u32::try_from(bits >> 96).unwrap_or_default();
        (IpAddr::from(first.to_be_bytes()), length)
    });
    let v6 = v6
        .into_iter()
        .map(|(bits, length)| (IpAddr::from(bits.to_be_bytes()), length));
    v4.chain(v6).filter_map(|(first, length)| {
        let addresses = IpPattern::from_addr_and_prefix_len(first, length).ok()?;
        Some(AddrPortPattern::new(addresses, PortRange::new_all()))
    })
}

/// Splits all addresses of `width` bits into the fewest prefixes that hold none
/// of `avoided`. An address is in the topmost bits of its number.
fn split(avoided: &[u128], width: u8) -> Vec<(u128, u8)> {
    let mut free = Vec::new();
    let mut left = vec![(0_u128, 0_u8)];
    while let Some((first, length)) = left.pop() {
        let host_bits = u128::MAX.checked_shr(length.into()).unwrap_or(0);
        if avoided.iter().all(|address| address & !host_bits != first) {
            free.push((first, length));
        } else if length < width {
            let longer = length + 1;
            left.push((first, longer));
            left.push((first | (1 << (128 - u32::from(longer))), longer));
        }
    }
    free
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_address_but_those_avoided_is_reachable() {
        let one: IpAddr = "198.51.100.7".parse().unwrap();
        let next: IpAddr = "198.51.100.6".parse().unwrap();
        let v6: IpAddr = "2001:db8::7".parse().unwrap();
        let ends = ["0.0.0.0", "255.255.255.255", "::", "2001:db8::6"];
        let ends = ends.map(|end| end.parse::<IpAddr>().unwrap());
        for avoided in [&[one][..], &[v6], &[one, v6], &[one, next, v6], &[]] {
            let patterns: Vec<_> = all_but(avoided).collect();
            let reachable =
                |address: &IpAddr| patterns.iter().any(|each| each.matches(address, 443));
            for address in [one, next, v6].iter().chain(&ends) {
                assert_eq!(reachable(address), !avoided.contains(address), "{address}");
            }
        }
        assert_eq!(all_but(&[one]).count(), 32 + 1);
    }
}
