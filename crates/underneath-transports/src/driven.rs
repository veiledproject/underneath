//! A stream whose transport does more than pass bytes on, such as make
//! requests, without a task of its own.

use std::future::Future;
use std::io::{Error, Result};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

/// A stream whose transport works while the stream is read, written or flushed,
/// and ends with it. A flush or shutdown does not wait for the other side to
/// have anything, so what is written in the last moment before the stream is
/// dropped may be lost. Tor's protocol
/// ends its connections inside, and needs nothing of it.
pub(crate) struct Carried {
    near: DuplexStream,
    /// The transport at work, until it has ended. The lock is never
    /// contended: it only lets the stream be shared between threads.
    driver: Mutex<Option<Driver>>,
    /// Who is woken when it can go on.
    waiting: Arc<Waiting>,
    /// Why it ended, until that has been told.
    failed: Option<Error>,
}

type Driver = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

/// The tasks that read and write the stream, which may be two.
#[derive(Default)]
struct Waiting(Mutex<[Option<Waker>; 2]>);

/// Which of them polls.
#[derive(Clone, Copy)]
enum Side {
    Reads,
    Writes,
}

impl Waiting {
    fn wait(&self, side: Side, waker: &Waker) {
        let mut waiting = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let [reads, writes] = &mut *waiting;
        let place = match side {
            Side::Reads => reads,
            Side::Writes => writes,
        };
        match place {
            Some(known) => known.clone_from(waker),
            None => *place = Some(waker.clone()),
        }
    }
}

impl Wake for Waiting {
    fn wake(self: Arc<Self>) {
        let waiting = {
            let mut waiting = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *waiting)
        };
        waiting.into_iter().flatten().for_each(Waker::wake);
    }
}

impl Carried {
    /// Returns the stream of which `near` is this end, and at whose other end
    /// `driver` works.
    pub(crate) fn new(
        near: DuplexStream,
        driver: impl Future<Output = Result<()>> + Send + 'static,
    ) -> Self {
        Self {
            near,
            driver: Mutex::new(Some(Box::pin(driver))),
            waiting: Arc::default(),
            failed: None,
        }
    }

    /// Has the transport go on as far as it can.
    fn drive(&mut self, side: Side, cx: &Context<'_>) {
        self.waiting.wait(side, cx.waker());
        let driver = self
            .driver
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        let waker = Waker::from(Arc::clone(&self.waiting));
        if let Some(running) = driver
            && let Poll::Ready(ended) = running.as_mut().poll(&mut Context::from_waker(&waker))
        {
            // Its end of the stream goes with it, so both sides see an end.
            *driver = None;
            self.failed = ended.err();
        }
    }
}

impl AsyncRead for Carried {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        self.drive(Side::Reads, cx);
        let before = buffer.filled().len();
        let polled = Pin::new(&mut self.near).poll_read(cx, buffer);
        if matches!(polled, Poll::Ready(Ok(())))
            && buffer.filled().len() == before
            && buffer.remaining() > 0
            && let Some(error) = self.failed.take()
        {
            return Poll::Ready(Err(error));
        }
        polled
    }
}

impl AsyncWrite for Carried {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<Result<usize>> {
        let written = Pin::new(&mut self.near).poll_write(cx, data);
        self.drive(Side::Writes, cx);
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.drive(Side::Writes, cx);
        Pin::new(&mut self.near).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let shut = Pin::new(&mut self.near).poll_shutdown(cx);
        self.drive(Side::Writes, cx);
        shut
    }
}
