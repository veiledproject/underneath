//! The crate's async types in the runtimes an application may already run:
//! tokio's, with every driver, with one or with none, a runtime started on
//! another runtime's blocking thread, and the crate's own. In each, sockets
//! on loopback and in a scratch folder carry bytes both ways, the Tor
//! client starts and fails without reaching any network, and the session
//! is dropped inside the runtime before the runtime is shut down. Nothing
//! may panic, on the test's threads or on any other.

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use underneath::io::{AsyncReadExt as _, AsyncWriteExt as _};
use underneath::net::{TcpListener, TcpStream, UdpSocket};
use underneath::{Config, Keep, Session};

/// A scenario, run to its end inside a host runtime.
type Scenario = fn() -> Pin<Box<dyn Future<Output = ()> + Send>>;

/// How long a scenario may take in one runtime, its shutdown included.
const LIMIT: Duration = Duration::from_secs(60);

/// The panics of every thread since the hook was installed.
static PANICS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Installs a hook that records every panic in the process, then shows it
/// as the default hook does. tokio catches a panic in a task, so a hook is
/// the only place a panic on one of its threads is seen.
fn record_panics() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let shown = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let place = info.location().map(ToString::to_string).unwrap_or_default();
            let message = info
                .payload()
                .downcast_ref::<&str>()
                .map(|message| (*message).to_owned())
                .or_else(|| info.payload().downcast_ref::<String>().cloned())
                .unwrap_or_default();
            if let Ok(mut panics) = PANICS.lock() {
                panics.push(format!("{place}: {message}"));
            }
            shown(info);
        }));
    });
}

/// Runs a scenario to its end in a host runtime, then drops the runtime
/// outside it.
type Host = fn(Scenario);

/// The runtimes an application may run the crate's types in, by name.
const HOSTS: &[(&str, Host)] = &[
    ("multi-threaded, every driver", |scenario| {
        on(
            tokio::runtime::Builder::new_multi_thread().enable_all(),
            scenario,
        );
    }),
    ("current-thread, every driver", |scenario| {
        on(
            tokio::runtime::Builder::new_current_thread().enable_all(),
            scenario,
        );
    }),
    ("current-thread, time only", |scenario| {
        on(
            tokio::runtime::Builder::new_current_thread().enable_time(),
            scenario,
        );
    }),
    ("current-thread, I/O only", |scenario| {
        on(
            tokio::runtime::Builder::new_current_thread().enable_io(),
            scenario,
        );
    }),
    ("current-thread, no driver", |scenario| {
        on(&mut tokio::runtime::Builder::new_current_thread(), scenario);
    }),
    ("started on another runtime's blocking thread", |scenario| {
        let outer = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        outer.block_on(async move {
            tokio::task::spawn_blocking(move || {
                on(
                    tokio::runtime::Builder::new_current_thread().enable_all(),
                    scenario,
                );
            })
            .await
            .unwrap();
        });
        drop(outer);
    }),
    ("underneath::runtime", |scenario| {
        let runtime = underneath::runtime::Runtime::new().unwrap();
        runtime.block_on(scenario());
        drop(runtime);
    }),
];

/// Runs `scenario` to its end on the tokio runtime `builder` builds, then
/// drops the runtime outside it.
fn on(builder: &mut tokio::runtime::Builder, scenario: Scenario) {
    let runtime = builder.build().unwrap();
    runtime.block_on(scenario());
    drop(runtime);
}

/// Runs `scenario` in every host runtime, each on a thread of its own
/// within [`LIMIT`], and fails if it does not end in time or if anything
/// panicked meanwhile, on any thread.
///
/// The scenarios run one at a time, so that a panic on a thread of no
/// scenario's own, such as a runtime's, is that scenario's.
fn in_every_host(scenario: Scenario) {
    use std::sync::mpsc::RecvTimeoutError;
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    record_panics();
    for &(host, run) in HOSTS {
        let before = PANICS.lock().unwrap().len();
        let (done, ended) = std::sync::mpsc::channel();
        let running = std::thread::spawn(move || {
            run(scenario);
            let _ = done.send(());
        });
        let ended = ended.recv_timeout(LIMIT);
        // Copied out first: a failed assertion's panic takes the lock.
        let panics = PANICS.lock().unwrap()[before..].to_vec();
        assert_ne!(
            ended,
            Err(RecvTimeoutError::Disconnected),
            "{host}: the scenario panicked: {panics:#?}"
        );
        assert_ne!(
            ended,
            Err(RecvTimeoutError::Timeout),
            "{host}: the scenario did not end within {LIMIT:?}: {panics:#?}"
        );
        running.join().unwrap();
        assert!(panics.is_empty(), "{host}: panicked: {panics:#?}");
    }
}

/// Returns a session that keeps nothing.
fn session() -> Session {
    Session::new(Config::new("underneath-test-host").keep(Keep::Nothing)).unwrap()
}

#[test]
fn tcp_carries_bytes_both_ways() {
    in_every_host(|| {
        Box::pin(async {
            let session = session();
            let net = session.net();
            let listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (connected, accepted) =
                tokio::join!(TcpStream::connect(&net, address), listener.accept());
            let (mut near, (mut far, _)) = (connected.unwrap(), accepted.unwrap());
            near.write_all(b"ping").await.unwrap();
            let mut read = [0; 4];
            far.read_exact(&mut read).await.unwrap();
            assert_eq!(&read, b"ping");
            far.write_all(b"pong").await.unwrap();
            near.read_exact(&mut read).await.unwrap();
            assert_eq!(&read, b"pong");
            drop((near, far, listener, net, session));
        })
    });
}

#[test]
fn udp_carries_a_datagram() {
    in_every_host(|| {
        Box::pin(async {
            let session = session();
            let net = session.net();
            let one = UdpSocket::bind(&net, "127.0.0.1:0").await.unwrap();
            let other = UdpSocket::bind(&net, "127.0.0.1:0").await.unwrap();
            one.send_to(b"ping", other.local_addr().unwrap())
                .await
                .unwrap();
            let mut read = [0; 8];
            let (length, from) = other.recv_from(&mut read).await.unwrap();
            assert_eq!(&read[..length], b"ping");
            assert_eq!(from, one.local_addr().unwrap());
            drop((one, other, net, session));
        })
    });
}

#[cfg(unix)]
#[test]
fn unix_sockets_carry_bytes_both_ways() {
    use underneath::net::{UnixListener, UnixStream};
    in_every_host(|| {
        Box::pin(async {
            let (mut one, mut other) = UnixStream::pair().unwrap();
            one.write_all(b"ping").await.unwrap();
            let mut read = [0; 4];
            other.read_exact(&mut read).await.unwrap();
            assert_eq!(&read, b"ping");
            other.write_all(b"pong").await.unwrap();
            one.read_exact(&mut read).await.unwrap();
            assert_eq!(&read, b"pong");

            let session = session();
            let net = session.net();
            let folder = scratch();
            let path = folder.join("socket");
            let listener = UnixListener::bind(&net, &path).unwrap();
            let (connected, accepted) =
                tokio::join!(UnixStream::connect(&net, &path), listener.accept());
            let (mut near, (mut far, _)) = (connected.unwrap(), accepted.unwrap());
            near.write_all(b"ping").await.unwrap();
            far.read_exact(&mut read).await.unwrap();
            assert_eq!(&read, b"ping");
            far.write_all(b"pong").await.unwrap();
            near.read_exact(&mut read).await.unwrap();
            assert_eq!(&read, b"pong");
            drop((near, far, listener, net, session, one, other));
            std::fs::remove_dir_all(folder).unwrap();
        })
    });
}

/// Returns a new, empty folder for a scenario's files, with a short name
/// so that a Unix socket's path in it stays within the system's limit.
#[cfg(unix)]
fn scratch() -> std::path::PathBuf {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let folder = std::env::temp_dir().join(format!("uh-host-{}-{number}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir(&folder).unwrap();
    folder
}

/// The Tor client starts on a private network whose only authority is at a
/// loopback port where nothing listens, so it runs its tasks and timers
/// and reaches nothing beyond this machine. The start fails, on its own or
/// once the session is stopped from another thread.
#[cfg(feature = "private-network")]
#[test]
fn the_tor_client_starts_and_fails_without_a_network() {
    in_every_host(|| {
        Box::pin(async {
            let probe = session();
            // A port that was free a moment ago, where nothing listens now.
            let closed = TcpListener::bind(&probe.net(), "127.0.0.1:0")
                .await
                .unwrap()
                .local_addr()
                .unwrap();
            drop(probe);
            let authority = underneath::private_network::DirectoryAuthority::new(
                closed,
                "6AAEF07C151A471448123805617269B2C0E8D788",
                "88584302E35882D30E4D42861FBEE0486276BC39",
                "lHnbJGPofM3jXXeMasE7lNSpS8MI7aH8X4l6RQXPRwo",
            )
            .unwrap();
            let session = Session::new(
                Config::new("underneath-test-host")
                    .keep(Keep::Nothing)
                    .private_network([authority]),
            )
            .unwrap();
            let stopping = session.clone();
            let stopper = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(2));
                stopping.stop();
            });
            let started = session.start().await;
            assert!(started.is_err(), "the client started: {started:?}");
            let net = session.net();
            drop((net, session));
            // Joined off the runtime's thread, which it would hold.
            tokio::task::spawn_blocking(move || stopper.join().unwrap())
                .await
                .unwrap();
        })
    });
}
