//! The runtime that async code runs on: building it, blocking on a future,
//! and spawning tasks.
//!
//! A program starts its async code with `#[underneath::main]`, from the
//! default `macros` feature, or builds a [`Runtime`] itself, and spawns
//! tasks with [`spawn`]. The
//! types follow tokio's `runtime` and `task` modules in name and meaning,
//! and keep only what a networking program needs to run: no timers,
//! channels, files or processes.
//!
//! The runtime is tokio's multi-threaded or current-thread runtime inside,
//! with its I/O and time drivers on. A library built on tokio runs in it
//! unchanged: its calls to `tokio::spawn`, `tokio::time` or `tokio::sync`
//! find the runtime as they would find one tokio built. A program that
//! wants timers or channels imports them from tokio itself, and they work
//! here.
//!
//! A program that already runs a tokio runtime needs none of this: the
//! types of [`net`](crate::net) work inside any tokio runtime, whichever
//! drivers it has, multi-threaded or current-thread. The crate does its own
//! background work on a runtime of its own, which it starts the first time
//! it is needed and which runs until the process ends: its sockets are
//! registered with that runtime's I/O driver, and the Tor client's tasks
//! and timers run there. A task on any runtime polls them as it polls its
//! own.
//!
//! # Examples
//!
//! ```
//! use underneath::runtime::Runtime;
//!
//! let runtime = Runtime::new()?;
//! let task = runtime.spawn(async { 6 * 7 });
//! let answer = runtime.block_on(task)?;
//! assert_eq!(answer, 42);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};

/// The crate's own runtime, once it has started.
static OWN: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

/// Held while the crate's own runtime is built, so that only one is.
static BUILDING: Mutex<()> = Mutex::new(());

/// The most worker threads the crate's own runtime has. Its work is the Tor
/// client's cryptography and the readiness of the crate's sockets, which a
/// few threads carry, so it does not take one of each core from the
/// application.
const OWN_THREADS: usize = 4;

/// Returns the crate's own runtime, starting it the first time.
///
/// The runtime has its I/O and time drivers on, whatever runtime the
/// application runs, and none of its threads runs the application's code.
/// It is held in a static, which is never dropped: it outlives every
/// session, handle and socket, and it is never shut down, so nothing ever
/// waits for it to stop, inside async code or out.
///
/// A resource registered with it, such as a socket or a timer, can be
/// polled from a task on any other runtime, or from no runtime at all.
pub(crate) fn own() -> std::io::Result<&'static tokio::runtime::Handle> {
    if let Some(runtime) = OWN.get() {
        return Ok(runtime.handle());
    }
    let _building = crate::locked(&BUILDING);
    if let Some(runtime) = OWN.get() {
        return Ok(runtime.handle());
    }
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(OWN_THREADS);
    // Built on a thread of its own: if the system refuses one of its
    // threads, tokio drops the unfinished runtime, which panics inside
    // async code, where the first socket is usually made.
    let runtime = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("underneath".to_owned())
            .spawn_scoped(scope, || {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(threads)
                    .thread_name("underneath")
                    .enable_all()
                    .build()
            })?
            .join()
            .unwrap_or_else(|_| {
                Err(std::io::Error::other(
                    "the crate's runtime could not be started",
                ))
            })
    })?;
    Ok(OWN.get_or_init(|| runtime).handle())
}

/// Enters the crate's own runtime until the guard is dropped, so that the
/// sockets and timers made meanwhile are registered with it.
pub(crate) fn enter_own() -> std::io::Result<tokio::runtime::EnterGuard<'static>> {
    Ok(own()?.enter())
}

/// Runs `future` with the crate's own runtime entered each time it is
/// polled, so that whatever it registers, at any point, is registered with
/// that runtime and not with the one the caller runs on.
pub(crate) async fn on_own<F: Future>(future: F) -> std::io::Result<F::Output> {
    let own = own()?;
    let mut future = std::pin::pin!(future);
    Ok(std::future::poll_fn(move |cx| {
        let _entered = own.enter();
        future.as_mut().poll(cx)
    })
    .await)
}

/// A runtime: the threads, I/O driver and timers that run async code.
///
/// Dropping it ends its tasks. Dropping it inside async code panics, as it
/// would block the thread that runs that code.
#[derive(Debug)]
pub struct Runtime {
    inner: tokio::runtime::Runtime,
    handle: Handle,
}

impl Runtime {
    /// Creates a multi-threaded runtime, with one worker thread for each
    /// core. The number is never taken from the environment, so
    /// `TOKIO_WORKER_THREADS` has no effect.
    ///
    /// This is what `#[underneath::main]` builds. Use
    /// [`Builder`] for other settings.
    ///
    /// # Errors
    ///
    /// Returns an error from the system as it sets up the runtime, such as
    /// one for its I/O driver or its first thread.
    ///
    /// # Panics
    ///
    /// Panics as [`Builder::build`] does.
    pub fn new() -> std::io::Result<Runtime> {
        Builder::new_multi_thread().build()
    }

    /// Runs `future` to completion on the current thread, and returns its
    /// output.
    ///
    /// Tasks spawned on the runtime run alongside it, on the worker threads
    /// of a multi-threaded runtime or on this thread for a current-thread
    /// one.
    ///
    /// # Panics
    ///
    /// Panics if called inside async code, which it would block.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.inner.block_on(future)
    }

    /// Spawns `future` as a task on the runtime, and returns a handle that
    /// waits for its output.
    ///
    /// The task is scheduled at once and runs whether or not the handle is
    /// awaited: on a multi-threaded runtime as soon as a worker is free,
    /// and on a current-thread runtime only while [`Runtime::block_on`]
    /// runs. Dropping the handle lets the task run on, detached.
    #[track_caller]
    pub fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.handle.spawn(future)
    }

    /// Returns a handle to the runtime, which spawns tasks on it from
    /// anywhere.
    pub fn handle(&self) -> &Handle {
        &self.handle
    }
}

/// A handle to a runtime, which can be cloned and sent to other threads to
/// spawn tasks on it.
#[derive(Clone, Debug)]
pub struct Handle {
    inner: tokio::runtime::Handle,
}

impl Handle {
    /// Returns a handle to the runtime the current code runs on.
    ///
    /// Inside a tokio runtime that the program built without this crate,
    /// it returns a handle to that runtime.
    ///
    /// # Panics
    ///
    /// Panics if called outside a runtime.
    #[track_caller]
    pub fn current() -> Handle {
        let Ok(inner) = tokio::runtime::Handle::try_current() else {
            #[expect(
                clippy::panic,
                reason = "the documented failure, as tokio's own `Handle::current` has it"
            )]
            {
                panic!(
                    "no runtime is running: this must be called inside a runtime, such as the \
                     one `#[underneath::main]` builds"
                )
            }
        };
        Handle { inner }
    }

    /// Spawns `future` as a task on the runtime, as [`Runtime::spawn`]
    /// does.
    #[track_caller]
    pub fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        JoinHandle {
            inner: self.inner.spawn(future),
        }
    }
}

/// Spawns `future` as a task on the runtime the current code runs on, as
/// [`Runtime::spawn`] does.
///
/// # Examples
///
#[cfg_attr(feature = "macros", doc = "```no_run")]
#[cfg_attr(not(feature = "macros"), doc = "```ignore")]
/// use underneath::io::AsyncWriteExt;
/// use underneath::net::TcpListener;
/// use underneath::{Config, Session, runtime};
///
/// #[underneath::main]
/// async fn main() -> std::io::Result<()> {
///     let session = Session::new(Config::new("myapp"))?;
///     let listener = TcpListener::bind(&session.net(), "127.0.0.1:8080").await?;
///     loop {
///         let (mut stream, _) = listener.accept().await?;
///         // Each connection is served on a task of its own.
///         runtime::spawn(async move {
///             let _ = stream.write_all(b"hello\n").await;
///         });
///     }
/// }
/// ```
///
/// # Panics
///
/// Panics if called outside a runtime.
#[track_caller]
pub fn spawn<F>(future: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    Handle::current().spawn(future)
}

/// Builds a runtime with settings other than [`Runtime::new`]'s.
///
/// Every runtime it builds has its I/O and time drivers on, which the
/// crate's types and the libraries a program uses need.
///
/// # Examples
///
/// ```
/// use underneath::runtime::Builder;
///
/// let runtime = Builder::new_multi_thread()
///     .worker_threads(2)
///     .thread_name("myapp-worker")
///     .build()?;
/// # drop(runtime);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Builder {
    inner: tokio::runtime::Builder,
    /// The worker threads asked for, if any; one for each core otherwise.
    workers: Option<usize>,
    /// What makes [`Builder::build`] fail, kept until it is called.
    invalid: Option<&'static str>,
}

/// The longest name the runtime's threads are given, in bytes.
const LONGEST_THREAD_NAME: usize = 1024;

/// The most worker threads a runtime is built with.
const MOST_WORKERS: usize = 4096;

impl Builder {
    /// Returns a builder for a runtime with worker threads, which run tasks
    /// in parallel.
    pub fn new_multi_thread() -> Builder {
        Builder {
            inner: tokio::runtime::Builder::new_multi_thread(),
            workers: None,
            invalid: None,
        }
    }

    /// Returns a builder for a runtime that runs every task on the thread
    /// that calls [`Runtime::block_on`], and only while it does.
    ///
    /// This is what `#[underneath::test]` builds.
    pub fn new_current_thread() -> Builder {
        Builder {
            inner: tokio::runtime::Builder::new_current_thread(),
            workers: None,
            invalid: None,
        }
    }

    /// Sets the number of worker threads of a multi-threaded runtime. The
    /// default is one for each core. A current-thread runtime ignores it.
    ///
    /// [`Builder::build`] fails for 0, or for more than 4096.
    pub fn worker_threads(&mut self, val: usize) -> &mut Self {
        if (1..=MOST_WORKERS).contains(&val) {
            self.workers = Some(val);
        } else {
            self.invalid = Some("a runtime needs from 1 to 4096 worker threads");
        }
        self
    }

    /// Sets the name of the threads the runtime starts.
    ///
    /// [`Builder::build`] fails for a name with a NUL byte, which the
    /// standard library refuses, or one longer than 1024 bytes.
    pub fn thread_name(&mut self, val: impl Into<String>) -> &mut Self {
        let name = val.into();
        if name.len() > LONGEST_THREAD_NAME || name.contains('\0') {
            self.invalid = Some("a thread name holds a NUL byte or is longer than 1024 bytes");
        } else {
            self.inner.thread_name(name);
        }
        self
    }

    /// Builds the runtime.
    ///
    /// The number of workers is the one set, or one for each core; it is
    /// never taken from the environment, so `TOKIO_WORKER_THREADS` has no
    /// effect.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` for a value set before that
    /// [`Builder::worker_threads`] or [`Builder::thread_name`] refuses, and
    /// an error from the system as it sets up the runtime, such as one for
    /// its I/O driver or its first thread.
    ///
    /// # Panics
    ///
    /// Panics, as tokio's does, if the system refuses a thread the runtime
    /// starts later, as it needs one, or refuses its first when this is
    /// called inside async code, where the unfinished runtime cannot be
    /// dropped.
    pub fn build(&mut self) -> std::io::Result<Runtime> {
        if let Some(why) = self.invalid {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, why));
        }
        let workers = self.workers.unwrap_or_else(|| {
            std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
        });
        let inner = self
            .inner
            .worker_threads(workers)
            .enable_io()
            .enable_time()
            .build()?;
        let handle = Handle {
            inner: inner.handle().clone(),
        };
        Ok(Runtime { inner, handle })
    }
}

/// A handle that waits for a spawned task's output.
///
/// It is a future of the task's output, or of a [`JoinError`] if the task
/// panicked or was aborted. Dropping it lets the task run on, detached.
#[derive(Debug)]
pub struct JoinHandle<T> {
    inner: tokio::task::JoinHandle<T>,
}

impl<T> JoinHandle<T> {
    /// Aborts the task. It stops the next time it yields, at an await that
    /// waits, and the handle then gives a [`JoinError`] that is cancelled.
    /// A task that finishes before it next yields gives its output instead,
    /// as one that had already finished does.
    pub fn abort(&self) {
        self.inner.abort();
    }

    /// Returns whether the task has finished, by completing, panicking or
    /// being aborted.
    pub fn is_finished(&self) -> bool {
        self.inner.is_finished()
    }
}

impl<T> Future for JoinHandle<T> {
    type Output = Result<T, JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.inner)
            .poll(cx)
            .map(|output| output.map_err(|inner| JoinError { inner }))
    }
}

/// Why a task gave no output: it panicked, or it was aborted.
#[derive(Debug)]
pub struct JoinError {
    inner: tokio::task::JoinError,
}

impl JoinError {
    /// Returns whether the task was aborted.
    pub fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }

    /// Returns whether the task panicked.
    pub fn is_panic(&self) -> bool {
        self.inner.is_panic()
    }
}

impl std::fmt::Display for JoinError {
    /// Writes whether the task was aborted or panicked, with the panic's
    /// message if it has one.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl std::error::Error for JoinError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_builder_refuses_what_would_panic_with_an_error() {
        let refused = |builder: &mut Builder| {
            let error = builder.build().err().map(|error| error.kind());
            assert_eq!(error, Some(std::io::ErrorKind::InvalidInput));
        };
        refused(Builder::new_multi_thread().thread_name("a\0b"));
        refused(Builder::new_multi_thread().thread_name("x".repeat(LONGEST_THREAD_NAME + 1)));
        refused(Builder::new_multi_thread().worker_threads(0));
        refused(Builder::new_current_thread().worker_threads(usize::MAX));
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("x".repeat(LONGEST_THREAD_NAME))
            .build()
            .unwrap();
        assert_eq!(runtime.block_on(async { 7 }), 7);
    }

    #[test]
    fn a_spawned_task_gives_its_output_to_its_handle() {
        let runtime = Runtime::new().unwrap();
        let task = runtime.spawn(async { 42 });
        assert_eq!(runtime.block_on(task).unwrap(), 42);
    }

    #[test]
    fn a_task_spawned_from_inside_runs_on_the_same_runtime() {
        let runtime = Builder::new_current_thread().build().unwrap();
        // A current-thread runtime runs its tasks on the thread that blocks.
        let here = || std::thread::current().id();
        let threads = runtime.block_on(async {
            let inner = spawn(async move {
                let innermost = Handle::current().spawn(async move { here() });
                (here(), innermost.await.unwrap())
            });
            inner.await.unwrap()
        });
        assert_eq!(threads, (here(), here()));
    }

    #[test]
    fn an_aborted_task_is_cancelled_and_a_panicked_one_is_a_panic() {
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("runtime-test")
            .build()
            .unwrap();
        let aborted = runtime.spawn(std::future::pending::<()>());
        aborted.abort();
        let error = runtime.block_on(aborted).unwrap_err();
        assert!(error.is_cancelled() && !error.is_panic());

        let panicked = runtime.spawn(async { panic!("on purpose") });
        let error = runtime.block_on(panicked).unwrap_err();
        assert!(error.is_panic() && !error.is_cancelled());
        assert!(error.to_string().contains("on purpose"), "{error}");

        let quick = runtime.handle().spawn(async {});
        while !quick.is_finished() {
            std::thread::yield_now();
        }
    }

    #[test]
    fn the_runtime_has_its_timers_and_io() {
        let runtime = Builder::new_current_thread().build().unwrap();
        runtime.block_on(async {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            #[cfg(unix)]
            let _pair = crate::net::UnixStream::pair().unwrap();
        });
    }

    #[test]
    #[should_panic(expected = "no runtime is running")]
    fn the_current_handle_outside_a_runtime_panics() {
        let _ = Handle::current();
    }
}
