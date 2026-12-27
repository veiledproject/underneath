//! The runtime Arti runs on: the crate's own runtime, never the
//! application's, with every Arti task held by this crate so the client
//! can be ended at once, and with timers of this crate's own so that no
//! Arti timer fires once Tor is to stop.
//!
//! The application may poll the client's work from any runtime, including
//! one without timers. That work is polled with the crate's runtime
//! entered, so the timers and sockets Arti makes for it are that runtime's.
//!
//! The timers are what keep Arti from ending the process. When a consensus
//! newer than the Arti release requires a subprotocol the build lacks,
//! arti-client writes a message, waits five seconds on its runtime's timer,
//! and calls `std::process::exit`. On this runtime, a timer that runs out
//! while the network requires what the build lacks never fires, and the
//! crate stops the client in the meantime, so the call is never reached.
//!
//! Code that waits on Arti for the application is told when the client
//! ends, or when the network turns out to require what the build lacks.
//! Arti's own time limits run on these timers and would otherwise never
//! run out.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime};

use futures_task::{FutureObj, Spawn, SpawnError};
use tor_rtcompat::{Blocking, JoinSetProvider, PreferredRuntime, SleepProvider};

use crate::error::{Error, ErrorKind};
use crate::locked;

/// The crate's own runtime, with Arti's tasks held and its timers guarded.
/// Every clone holds the same tasks.
#[derive(Clone)]
pub(crate) struct Held {
    runtime: PreferredRuntime,
    tokio: tokio::runtime::Handle,
    hold: Arc<Hold>,
}

struct Hold {
    /// The client's tasks and whether it has been ended, kept under one
    /// lock so that no task starts after the others have been ended.
    tasks: Mutex<Tasks>,
    /// Whether the client has been ended, as `tasks` records it, for the
    /// timers, which read it without waiting: none of them fires.
    ended: AtomicBool,
    /// Reports whether the network requires what the build lacks, read
    /// from the client's directory once there is one. Dropped when the
    /// client ends.
    obsolete: Mutex<Option<Box<dyn Fn() -> bool + Send + Sync>>>,
    /// Whether the network was found to require what the build lacks.
    lacking: AtomicBool,
    /// Whether the session left the client for another.
    left: AtomicBool,
    /// Whether the client has ended or was found to lack what the network
    /// requires, which releases everything waiting on Arti for the
    /// application.
    stopped: tokio::sync::watch::Sender<bool>,
}

impl Hold {
    /// Returns what ended the client.
    fn why_ended(&self) -> ErrorKind {
        if self.lacking.load(Ordering::SeqCst) {
            ErrorKind::Obsolete
        } else if self.left.load(Ordering::SeqCst) {
            ErrorKind::WayChanged
        } else {
            ErrorKind::Stopped
        }
    }
}

/// How long the client's tasks are waited for once they have been ended,
/// before the folder they work in is sealed and removed: as long as a
/// runtime that is shut down waits for its own.
const ENDING: Duration = Duration::from_millis(500);

#[derive(Default)]
struct Tasks {
    /// The tasks that have not ended.
    running: Vec<tokio::task::AbortHandle>,
    /// The tasks that were ended, which may still be in the middle of a
    /// step: an ended task stops where it next waits, and a step that
    /// writes a file finishes first.
    ending: Vec<tokio::task::AbortHandle>,
    /// Whether the client has been ended.
    ended: bool,
}

/// Ends the client it holds when dropped.
///
/// Whatever starts the client holds this for as long as the client is to
/// run, so a start that is cut short at any point leaves nothing of the
/// client running.
#[derive(Debug)]
pub(crate) struct Ending(pub(crate) Held);

impl Drop for Ending {
    fn drop(&mut self) {
        self.0.end();
    }
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Held")
            .field("ended", &self.hold.ended.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl Held {
    /// Returns the crate's own runtime, held.
    pub(crate) fn new() -> std::io::Result<Self> {
        Self::on(crate::runtime::own()?.clone())
    }

    /// Returns the runtime `tokio`, held: the crate's own, or a test's.
    pub(crate) fn on(tokio: tokio::runtime::Handle) -> std::io::Result<Self> {
        let runtime = {
            let _entered = tokio.enter();
            PreferredRuntime::current()?
        };
        Ok(Self {
            runtime,
            tokio,
            hold: Arc::new(Hold {
                tasks: Mutex::default(),
                ended: AtomicBool::new(false),
                obsolete: Mutex::new(None),
                lacking: AtomicBool::new(false),
                left: AtomicBool::new(false),
                stopped: tokio::sync::watch::Sender::new(false),
            }),
        })
    }

    /// Returns the plain runtime that Arti's other parts take.
    pub(crate) fn plain(&self) -> PreferredRuntime {
        self.runtime.clone()
    }

    /// Enters the runtime until the guard is dropped, for a call into Arti
    /// that may make a timer, spawn a task or register a socket.
    pub(crate) fn enter(&self) -> tokio::runtime::EnterGuard<'_> {
        self.tokio.enter()
    }

    /// Sets the check of whether the network requires what the build
    /// lacks. From then on, no Arti timer fires while it does.
    ///
    /// `obsolete` must not hold anything that holds this runtime, as the
    /// client does, or the two would keep each other alive forever.
    pub(crate) fn watch_obsolete(&self, obsolete: impl Fn() -> bool + Send + Sync + 'static) {
        *locked(&self.hold.obsolete) = Some(Box::new(obsolete));
    }

    /// Ends the client: each of its tasks is ended where it waits, none
    /// starts again, none of its timers fires, and everything waiting on it
    /// for the application fails.
    ///
    /// Outside async code, it also waits for the tasks to stop, as
    /// [`Held::wait_ended`] does. Inside async code it does not, since that
    /// would block a thread that other tasks need: whoever goes on to seal
    /// or remove the client's folder calls [`Held::wait_ended`] first.
    pub(crate) fn end(&self) {
        let running = {
            let mut tasks = locked(&self.hold.tasks);
            tasks.ended = true;
            self.hold.ended.store(true, Ordering::SeqCst);
            let running = std::mem::take(&mut tasks.running);
            tasks.ending.extend(running.iter().cloned());
            running
        };
        for task in &running {
            task.abort();
        }
        *locked(&self.hold.obsolete) = None;
        self.hold.stopped.send_replace(true);
        if tokio::runtime::Handle::try_current().is_err() {
            let _ = self.wait_ended();
        }
    }

    /// Waits up to [`ENDING`] for the tasks that were ended to stop, so
    /// that none of them still works in the client's folder when the
    /// caller seals or removes it. It blocks, in async code too: it is
    /// called where the folder is sealed and removed, which blocks anyway.
    /// The tasks run on the crate's own runtime, on threads of its own, so
    /// blocking another thread does not keep them from finishing.
    ///
    /// Returns whether they all stopped in time.
    pub(crate) fn wait_ended(&self) -> bool {
        let until = Instant::now() + ENDING;
        while !self.has_ended() {
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }

    /// Waits as [`Held::wait_ended`] does, without blocking: for a task on
    /// the crate's own runtime, which may have no other thread for the tasks
    /// waited for to finish on.
    pub(crate) async fn ended(&self) -> bool {
        let until = Instant::now() + ENDING;
        while !self.has_ended() {
            if Instant::now() >= until {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        true
    }

    /// Returns whether every task that was ended has stopped.
    pub(crate) fn has_ended(&self) -> bool {
        let mut tasks = locked(&self.hold.tasks);
        tasks.ending.retain(|task| !task.is_finished());
        tasks.ending.is_empty()
    }

    /// Ends the client because the network requires what the build lacks.
    /// Everything waiting on it fails with [`ErrorKind::Obsolete`].
    pub(crate) fn end_obsolete(&self) {
        self.hold.lacking.store(true, Ordering::SeqCst);
        self.end();
    }

    /// Ends the client because the session leaves it for another.
    /// Everything waiting on it fails with [`ErrorKind::WayChanged`].
    pub(crate) fn end_left(&self) {
        self.hold.left.store(true, Ordering::SeqCst);
        self.end();
    }

    /// Runs `task` on the runtime as one of the client's tasks, which ends
    /// with the client.
    ///
    /// Returns `None` once the client has ended, and drops the task unrun.
    /// The decision is made with the tasks locked, as the end is, so no
    /// task starts after the others were ended.
    pub(crate) fn spawn(
        &self,
        task: impl Future<Output = ()> + Send + 'static,
    ) -> Option<tokio::task::AbortHandle> {
        let mut tasks = locked(&self.hold.tasks);
        if tasks.ended {
            // Dropped after the lock is released, since what it drops may
            // spawn.
            drop(tasks);
            drop(task);
            return None;
        }
        tasks.running.retain(|task| !task.is_finished());
        let task = self.tokio.spawn(task).abort_handle();
        tasks.running.push(task.clone());
        Some(task)
    }

    /// Runs `task` on the client's runtime, alongside the client: it does
    /// not end with the client.
    pub(crate) fn spawn_beside(&self, task: impl Future<Output = ()> + Send + 'static) {
        drop(self.tokio.spawn(task));
    }

    /// Runs `work`, which waits on Arti for the application, unless the
    /// client ends first or the network turns out to require what the build
    /// lacks. In those cases it fails with [`ErrorKind::Stopped`],
    /// [`ErrorKind::WayChanged`] or [`ErrorKind::Obsolete`] instead of waiting on timers that never run
    /// out.
    ///
    /// `work` is polled with the runtime entered, so what Arti makes for it
    /// belongs to this runtime, whichever runtime the caller polls from.
    pub(crate) async fn unless_stopped<T>(
        &self,
        work: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        let mut stopped = std::pin::pin!(self.stopped());
        let mut work = std::pin::pin!(work);
        let tokio = &self.tokio;
        let hold = &self.hold;
        std::future::poll_fn(move |cx| {
            if let Poll::Ready(why) = stopped.as_mut().poll(cx) {
                return Poll::Ready(Err(Error::new(why)));
            }
            let _entered = tokio.enter();
            match work.as_mut().poll(cx) {
                // The end aborts the client's tasks before it signals, so
                // the work can fail of the end before the signal arrives:
                // the end, not that failure, is why it stopped.
                Poll::Ready(Err(_)) if hold.lacking.load(Ordering::SeqCst) => {
                    Poll::Ready(Err(Error::new(ErrorKind::Obsolete)))
                }
                Poll::Ready(Err(_)) if hold.ended.load(Ordering::SeqCst) => {
                    Poll::Ready(Err(Error::new(hold.why_ended())))
                }
                other => other,
            }
        })
        .await
    }

    /// Waits until the client has ended or the network turns out to require
    /// what the build lacks, and returns which.
    async fn stopped(&self) -> ErrorKind {
        let mut stopped = self.hold.stopped.subscribe();
        // The sender is held here, so it cannot have been dropped.
        let _ = stopped.wait_for(|stopped| *stopped).await;
        self.hold.why_ended()
    }

    /// Returns how many of the client's tasks have not ended.
    #[cfg(test)]
    pub(crate) fn running(&self) -> usize {
        locked(&self.hold.tasks)
            .running
            .iter()
            .filter(|task| !task.is_finished())
            .count()
    }

    /// Returns whether anything still holds the client's tasks after this
    /// is dropped.
    #[cfg(test)]
    pub(crate) fn held(&self) -> impl Fn() -> bool + use<> {
        let hold = Arc::downgrade(&self.hold);
        move || hold.strong_count() > 0
    }

    /// Returns whether a timer of `duration` that has run out is kept from
    /// firing.
    ///
    /// The network's requirements are read only for timers of a second or
    /// more: the timer before the process would be ended is five seconds,
    /// and reading them for each of Arti's many short timers would cost
    /// time for nothing.
    fn halts(&self, duration: Duration) -> bool {
        if self.hold.ended.load(Ordering::SeqCst) {
            return true;
        }
        if duration < Duration::from_secs(1) {
            return false;
        }
        let obsolete = locked(&self.hold.obsolete)
            .as_ref()
            .is_some_and(|obsolete| obsolete());
        if obsolete {
            // Arti's own time limits are among the timers held from now
            // on, so everything waiting on Arti for the application is told.
            self.hold.lacking.store(true, Ordering::SeqCst);
            self.hold.stopped.send_replace(true);
        }
        obsolete
    }
}

impl Spawn for Held {
    /// Runs `future` as one of the client's tasks or, once the client has
    /// ended, drops it unrun.
    ///
    /// Arti treats a refusal to spawn as a bug and panics, whereas a
    /// dropped task is ended, like all its other tasks.
    fn spawn_obj(&self, future: FutureObj<'static, ()>) -> Result<(), SpawnError> {
        self.spawn(future);
        Ok(())
    }
}

impl Blocking for Held {
    type ThreadHandle<T: Send + 'static> = <PreferredRuntime as Blocking>::ThreadHandle<T>;

    fn spawn_blocking<F, T>(&self, f: F) -> Self::ThreadHandle<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        self.runtime.spawn_blocking(f)
    }

    fn reenter_block_on<F>(&self, future: F) -> F::Output
    where
        F: Future,
        F::Output: Send + 'static,
    {
        self.runtime.reenter_block_on(future)
    }
}

impl JoinSetProvider for Held {
    type JoinSet<T: Send + Sync + 'static> = <PreferredRuntime as JoinSetProvider>::JoinSet<T>;

    fn new_join_set<T>(&self) -> Self::JoinSet<T>
    where
        T: Send + Sync + 'static,
    {
        self.runtime.new_join_set()
    }
}

impl SleepProvider for Held {
    type SleepFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

    fn sleep(&self, duration: Duration) -> Self::SleepFuture {
        // A timer belongs to the runtime entered when it is made, and Arti
        // makes some of them while the application polls its work.
        let timer = {
            let _entered = self.enter();
            self.runtime.sleep(duration)
        };
        let held = self.clone();
        Box::pin(async move {
            timer.await;
            if held.halts(duration) {
                std::future::pending::<()>().await;
            }
        })
    }

    fn now(&self) -> Instant {
        self.runtime.now()
    }

    fn wallclock(&self) -> SystemTime {
        self.runtime.wallclock()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Were the one thread blocked, no task could stop on it.
    #[tokio::test(flavor = "current_thread")]
    async fn tasks_stop_on_the_only_thread_of_who_waits_for_them() {
        let held = Held::on(tokio::runtime::Handle::current()).unwrap();
        held.spawn_obj(FutureObj::new(Box::new(std::future::pending::<()>())))
            .unwrap();
        tokio::task::yield_now().await;
        held.end();
        assert!(!held.has_ended());
        assert!(held.ended().await && held.has_ended());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_task_in_the_middle_of_a_step_is_waited_for_before_its_folder_goes() {
        let held = Held::on(tokio::runtime::Handle::current()).unwrap();
        let (started, mut began) = tokio::sync::mpsc::unbounded_channel();
        let wrote = Arc::new(AtomicBool::new(false));
        let writing = Arc::clone(&wrote);
        held.spawn_obj(FutureObj::new(Box::new(async move {
            let _ = started.send(());
            // A step that writes a file, as Arti's directory does: an ended
            // task finishes it before it stops.
            std::thread::sleep(Duration::from_millis(100));
            writing.store(true, Ordering::SeqCst);
            std::future::pending::<()>().await;
        })))
        .unwrap();
        began.recv().await.unwrap();
        // Ending the client in async code does not wait for the step.
        held.end();
        assert!(!wrote.load(Ordering::SeqCst));
        // Whoever goes on to remove the folder waits for it.
        assert!(held.wait_ended());
        assert!(wrote.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn an_ended_runtime_ends_its_tasks_and_keeps_its_timers_from_ending() {
        let held = Held::on(tokio::runtime::Handle::current()).unwrap();
        let (sent, mut ran) = tokio::sync::mpsc::unbounded_channel();
        let task = {
            let sent = sent.clone();
            async move {
                let _ = sent.send("started");
                std::future::pending::<()>().await;
            }
        };
        held.spawn_obj(FutureObj::new(Box::new(task))).unwrap();
        assert_eq!(ran.recv().await, Some("started"));
        assert!(
            tokio::time::timeout(Duration::from_secs(5), held.sleep(Duration::from_millis(1)))
                .await
                .is_ok()
        );
        held.end();
        // The task was ended and dropped what it held.
        drop(sent);
        assert_eq!(ran.recv().await, None);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(50),
                held.sleep(Duration::from_millis(1))
            )
            .await
            .is_err()
        );
        // A task spawned after the client has ended is dropped and never
        // runs.
        let (sent, mut ran) = tokio::sync::mpsc::unbounded_channel();
        held.spawn_obj(FutureObj::new(Box::new(async move {
            let _ = sent.send("started");
        })))
        .unwrap();
        assert_eq!(ran.recv().await, None);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn no_timer_ends_while_the_network_requires_what_the_build_lacks() {
        let held = Held::on(tokio::runtime::Handle::current()).unwrap();
        let obsolete = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&obsolete);
        held.watch_obsolete(move || seen.load(Ordering::SeqCst));
        tokio::time::pause();
        let five = || held.sleep(Duration::from_secs(5));
        assert!(
            tokio::time::timeout(Duration::from_secs(6), five())
                .await
                .is_ok()
        );
        obsolete.store(true, Ordering::SeqCst);
        assert!(
            tokio::time::timeout(Duration::from_secs(60), five())
                .await
                .is_err()
        );
        // A short Arti timer still fires: the crate stops the client, not
        // its timers.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), held.sleep(Duration::from_millis(1)))
                .await
                .is_ok()
        );
    }

    /// A task spawned while the client ends is either ended with the others
    /// or never run, whichever comes first; none is left over.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_task_given_as_the_client_ends_outlives_it() {
        for _ in 0..20 {
            let held = Held::on(tokio::runtime::Handle::current()).unwrap();
            let alive = Arc::new(());
            let spawners: Vec<_> = (0..4)
                .map(|_| {
                    let held = held.clone();
                    let alive = Arc::clone(&alive);
                    std::thread::spawn(move || {
                        for _ in 0..500 {
                            let alive = Arc::clone(&alive);
                            let task = async move {
                                std::future::pending::<()>().await;
                                drop(alive);
                            };
                            held.spawn_obj(FutureObj::new(Box::new(task))).unwrap();
                        }
                    })
                })
                .collect();
            std::thread::yield_now();
            held.end();
            for spawner in spawners {
                spawner.join().unwrap();
            }
            for _ in 0..500 {
                if Arc::strong_count(&alive) == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(Arc::strong_count(&alive), 1, "a task outlived the client");
            assert_eq!(held.running(), 0);
        }
    }

    /// Work that fails because the client was ended reports the end, even
    /// when the failure arrives before the end's signal: the end aborts the
    /// client's tasks first, and only then signals.
    #[tokio::test(flavor = "current_thread")]
    async fn work_failed_by_the_end_reports_the_end() {
        let failing = || async { Err::<(), _>(Error::new(ErrorKind::TorUnreachable)) };
        let held = Held::on(tokio::runtime::Handle::current()).unwrap();
        // A failure of its own, while the client runs, is kept.
        assert_eq!(
            held.unless_stopped(failing()).await.unwrap_err().kind(),
            ErrorKind::TorUnreachable
        );
        // Between the end's abort and its signal.
        held.hold.ended.store(true, Ordering::SeqCst);
        assert_eq!(
            held.unless_stopped(failing()).await.unwrap_err().kind(),
            ErrorKind::Stopped
        );
        // A network that requires what the build lacks is the reason, too.
        held.hold.lacking.store(true, Ordering::SeqCst);
        assert_eq!(
            held.unless_stopped(failing()).await.unwrap_err().kind(),
            ErrorKind::Obsolete
        );
        // Work that succeeds keeps its value.
        assert!(
            held.unless_stopped(async { Ok::<_, Error>(7) })
                .await
                .is_ok()
        );
    }

    /// Code waiting on Arti for the application is told when the client
    /// ends, and when a timer finds that the network requires what the
    /// build lacks, since the timers that its own time limits run on never
    /// run out.
    #[tokio::test(flavor = "current_thread")]
    async fn what_waits_for_the_application_fails_once_the_client_cannot_go_on() {
        let waits = |held: &Held| {
            let held = held.clone();
            tokio::spawn(async move {
                let timer = held.clone();
                held.unless_stopped(async move {
                    timer.sleep(Duration::from_secs(3600)).await;
                    Ok(())
                })
                .await
            })
        };
        let held = Held::on(tokio::runtime::Handle::current()).unwrap();
        assert!(
            held.unless_stopped(async { Ok::<_, Error>(7) })
                .await
                .is_ok()
        );
        let waiting = waits(&held);
        tokio::task::yield_now().await;
        held.end();
        assert_eq!(
            waiting.await.unwrap().unwrap_err().kind(),
            ErrorKind::Stopped
        );

        let held = Held::on(tokio::runtime::Handle::current()).unwrap();
        let waiting = waits(&held);
        tokio::task::yield_now().await;
        held.end_left();
        assert_eq!(
            waiting.await.unwrap().unwrap_err().kind(),
            ErrorKind::WayChanged
        );

        let held = Held::on(tokio::runtime::Handle::current()).unwrap();
        let obsolete = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&obsolete);
        held.watch_obsolete(move || seen.load(Ordering::SeqCst));
        tokio::time::pause();
        let waiting = waits(&held);
        // As the timer before Arti would end the process runs out.
        obsolete.store(true, Ordering::SeqCst);
        let five = tokio::spawn({
            let held = held.clone();
            async move { held.sleep(Duration::from_secs(5)).await }
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(60), waiting)
                .await
                .expect("it waits on")
                .unwrap()
                .unwrap_err()
                .kind(),
            ErrorKind::Obsolete
        );
        assert!(!five.is_finished());
        five.abort();
    }
}
