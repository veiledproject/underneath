//! Trials of bridges, apart from the client: a connection to the bridge
//! and Tor's handshake with it, closed again.
//!
//! Each trial has a channel manager of its own, so it counts for nothing in
//! what a running client knows of its bridges and its network, and leaves
//! no connection behind.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tor_guardmgr::bridge::BridgeConfig;
use tor_linkspec::{HasAddrs as _, HasChanMethod as _, OwnedChanTarget};
use tor_proto::memquota::{ChannelAccount, SpecificAccount as _};

use super::{Ender, relays, runtime, runtime_of};
use crate::bridge::{Bridge, Stage, Transport};
use crate::direct::ConnectRelay;
use crate::error::{Error, ErrorKind};
use crate::locked;

/// How long a trial may take in all. Arti waits up to 30 seconds for a
/// transport's program to start, and 10 for the connection through it.
const TRIAL: Duration = Duration::from_secs(45);

/// How far the connection to a bridge has come, as the crate's own code saw
/// it.
#[derive(Debug, Default)]
pub(super) struct Progress {
    /// The number of stages passed.
    passed: AtomicU8,
    /// Why the crate's own code could not pass a stage.
    failure: Mutex<Option<std::io::Error>>,
}

impl Progress {
    /// Notes that `stage` has been passed, whatever failed on the way: the
    /// first of two addresses, for one.
    pub(super) fn pass(&self, stage: Stage) {
        *locked(&self.failure) = None;
        self.passed.fetch_max(number(stage) + 1, Ordering::SeqCst);
    }

    /// Notes what `tried` failed of, if it did, and returns it unchanged
    /// but for the failure, of which only the kind goes on to Arti.
    pub(super) fn note<T>(&self, tried: std::io::Result<T>) -> std::io::Result<T> {
        tried.map_err(|error| {
            let kind = error.kind();
            locked(&self.failure).get_or_insert(error);
            kind.into()
        })
    }

    /// Returns the stage the connection is at.
    fn stage(&self) -> Stage {
        match self.passed.load(Ordering::SeqCst) {
            0 => Stage::Connection,
            1 => Stage::Transport,
            _ => Stage::Handshake,
        }
    }
}

/// Returns the place of `stage` in the order they come.
fn number(stage: Stage) -> u8 {
    match stage {
        Stage::Connection => 0,
        Stage::Transport => 1,
        Stage::Handshake => 2,
        Stage::Identity => 3,
    }
}

/// The programs of a session's transports, run for its trials alone.
///
/// A program outlives what started it until it next writes to its standard
/// output, so all trials of a session share one of each.
pub(crate) struct Programs {
    manager: Arc<dyn tor_chanmgr::factory::AbstractPtMgr>,
    runtime: runtime::Ending,
}

impl std::fmt::Debug for Programs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Programs").finish_non_exhaustive()
    }
}

impl Programs {
    /// Prepares the programs of `transports`, which keep what they keep in
    /// `dir`. Each is started when a trial first needs it.
    pub(crate) fn new(
        dir: &Path,
        transports: &[Transport],
        connect: Arc<dyn ConnectRelay>,
    ) -> Result<Self, Error> {
        let refused = || Error::new(ErrorKind::InvalidConfig);
        let transports = transports
            .iter()
            .map(|transport| super::program(transport)?.build().ok())
            .collect::<Option<Vec<_>>>()
            .ok_or_else(refused)?;
        let held = held()?;
        let relays = relays::Relays::new(connect, Arc::default());
        let manager = {
            let _entered = held.enter();
            manager(dir, transports, &held, relays).ok_or_else(refused)?
        };
        Ok(Self {
            manager,
            runtime: runtime::Ending(held),
        })
    }

    /// Returns what ends them.
    pub(crate) fn ender(&self) -> Ender {
        Ender(self.runtime.0.clone())
    }
}

/// Returns the manager of `transports`, on `held`.
fn manager(
    dir: &Path,
    transports: Vec<tor_ptmgr::config::TransportConfig>,
    held: &runtime::Held,
    relays: relays::Relays,
) -> Option<Arc<dyn tor_chanmgr::factory::AbstractPtMgr>> {
    // The programs are given by their literal paths: nothing is expanded.
    let paths = Arc::new(tor_config_path::CfgPathResolver::default());
    let runtime = runtime_of(held, relays);
    let made = tor_ptmgr::PtMgr::new(transports, dir.to_owned(), paths, None, runtime).ok()?;
    Some(Arc::new(made))
}

fn held() -> Result<runtime::Held, Error> {
    runtime::Held::new().map_err(|error| Error::io(ErrorKind::Failed, error))
}

/// Connects to `bridge` through `connect`, or through `programs` if one of
/// them serves its transport, and shakes hands with it as the client does.
/// Returns how long that took.
///
/// `begun` is given the means to end the trial from outside. A trial whose
/// future is dropped ends what it began.
pub(crate) async fn try_bridge(
    bridge: &Bridge,
    connect: Arc<dyn ConnectRelay>,
    programs: Option<Arc<Programs>>,
    begun: impl FnOnce(Ender),
) -> Result<Duration, Error> {
    // As the client does before it makes its TLS configuration.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let refused = || Error::new(ErrorKind::InvalidConfig);
    let bridge_config: BridgeConfig = bridge.line().parse().map_err(|_| refused())?;
    // Without the identities of the line, which are compared once the bridge
    // has proved its own: Arti reports one that differs as any other failure
    // of the handshake.
    let target = OwnedChanTarget::builder()
        .addrs(bridge_config.addrs().collect())
        .method(bridge_config.chan_method())
        .build()
        .map_err(|_| refused())?;
    let progress = Arc::new(Progress::default());
    let relays = relays::Relays::watched(connect, Arc::clone(&progress));
    let held = held()?;
    let ending = runtime::Ending(held.clone());
    begun(Ender(held.clone()));
    let channels = {
        let _entered = held.enter();
        let channels = tor_chanmgr::ChanMgr::new(
            runtime_of(&held, relays.clone()),
            tor_chanmgr::ChanMgrConfig::new(tor_chanmgr::ChannelConfig::default()),
            // The channel is closed as soon as it is made, so it sends
            // nothing of its own accord.
            tor_chanmgr::Dormancy::Dormant,
            &tor_netdir::params::NetParameters::default(),
            tor_memquota::MemoryQuotaTracker::new_noop(),
        )
        .map_err(|_| Error::new(ErrorKind::Failed))?;
        if let Some(programs) = &programs {
            // The program connects to the bridge, out of the crate's sight.
            // Its stage lasts until Tor's handshake fails or succeeds.
            progress.pass(Stage::Connection);
            channels.set_pt_mgr(Arc::clone(&programs.manager));
        } else if let Some(name) = bridge.transport() {
            let transport = super::built_in(name)
                .and_then(|transport| transport.build().ok())
                .ok_or_else(refused)?;
            // It runs no program, so it is given no folder to use.
            let manager =
                manager(Path::new(""), vec![transport], &held, relays).ok_or_else(refused)?;
            channels.set_pt_mgr(manager);
        }
        channels
    };
    let started = Instant::now();
    let tried = held
        .unless_stopped(async {
            let account = ChannelAccount::new_noop();
            // Once: the client tries a second time, which would show the
            // bridge twice to whoever watches.
            let made = channels.build_unmanaged_channel(&target, account);
            Ok(match tokio::time::timeout(TRIAL, made).await {
                Ok(Ok(channel)) => {
                    let took = started.elapsed();
                    let matches = channel.check_match(&bridge_config);
                    channel.terminate();
                    matches.map(|()| took).map_err(|_| Stage::Identity)
                }
                Ok(Err(error)) => Err(stage_of(&error, &progress)),
                Err(_) => Err(progress.stage()),
            })
        })
        .await?;
    drop(ending);
    tried.map_err(|stage| {
        let kind = ErrorKind::Bridge(stage);
        match locked(&progress.failure).take() {
            Some(why) => Error::io(kind, why),
            None => Error::new(kind),
        }
    })
}

/// Returns the stage a trial that failed with `error` had reached.
fn stage_of(error: &tor_chanmgr::Error, progress: &Progress) -> Stage {
    match error {
        // Tor's handshake had begun, which a program's stage does not show.
        tor_chanmgr::Error::Proto { source, .. } => {
            if matches!(source, tor_proto::Error::HandshakeCertsExpired { .. }) {
                let _ = progress.note::<()>(Err(std::io::Error::other(
                    "this machine's clock is ahead of the bridge's, whose certificate has expired \
                     by it",
                )));
            }
            Stage::Handshake
        }
        tor_chanmgr::Error::Io { .. } => Stage::Handshake,
        _ => progress.stage(),
    }
}

/// Connects to relays as `connect` does, and notes how it goes.
pub(super) struct Watched {
    pub(super) connect: Arc<dyn ConnectRelay>,
    pub(super) progress: Arc<Progress>,
}

impl ConnectRelay for Watched {
    fn connect(&self, relay: SocketAddr) -> crate::direct::RelayConnecting<'_> {
        Box::pin(async move {
            let stream = self.progress.note(self.connect.connect(relay).await)?;
            self.progress.pass(Stage::Connection);
            Ok(stream)
        })
    }

    fn datagrams(&self, server: SocketAddr) -> crate::direct::RelayOpening<'_> {
        Box::pin(async move {
            let opened = self.progress.note(self.connect.datagrams(server).await)?;
            let progress = Arc::clone(&self.progress);
            Ok(opened.once_answered(move || progress.pass(Stage::Connection)))
        })
    }

    // That one of the machines answers says nothing of the bridge.
    fn peers(&self, v6: bool) -> crate::direct::PeersOpening<'_> {
        Box::pin(async move { self.progress.note(self.connect.peers(v6).await) })
    }

    fn find_server<'a>(&'a self, server: &'a str, port: u16) -> crate::direct::Finding<'a> {
        Box::pin(async move {
            self.progress
                .note(self.connect.find_server(server, port).await)
        })
    }
}
