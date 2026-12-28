//! A stream returned before the exit relay has confirmed its connection:
//! learns from Arti's stream whether the connection was made, and reports a
//! failure to make it as a connection that waits does.
//!
//! Arti offers a wait for the confirmation, `wait_for_connection`, which
//! this does not use: dropped before it ends, it leaves a stream that
//! panics at its next read, and nothing can be written while it runs.
//! Reading learns the same, since the confirmation comes before any data.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;
use tor_proto::Error as ProtoError;

use crate::error::{Error, ErrorKind};
use crate::stream::Opening;

/// How much is read at most to learn the outcome while a write waits.
const PROBE: usize = 512;

/// An Arti stream whose connection may not be confirmed yet.
///
/// Until it is, the stream is subject to the time limit of every
/// connection, and any end or failure is a failure to connect, which every
/// later call returns. Once it is, this passes everything through.
pub(super) struct Early<S, C> {
    /// Arti's stream, dropped once the connection has failed, which ends it.
    stream: Option<S>,
    /// Whether Arti has seen the confirmation.
    confirmed: C,
    opening: Arc<Opening>,
    /// Called if it fails for a reason that may be its circuit's.
    failed: Option<Box<dyn FnOnce() + Send + Sync>>,
    limit: Pin<Box<Sleep>>,
    /// What was read to learn the outcome, for the next reads:
    /// `held[taken..]`.
    held: Vec<u8>,
    taken: usize,
    /// Whether the stream was found to have ended after what is held.
    ended: bool,
}

impl<S, C> Early<S, C>
where
    S: AsyncRead + AsyncWrite + Unpin,
    C: Fn() -> bool + Unpin,
{
    /// Wraps `stream`, whose connection has to be confirmed within `limit`,
    /// and tells `opening` the outcome. Called with a runtime entered, which
    /// keeps the time.
    pub(super) fn new(
        stream: S,
        confirmed: C,
        limit: Duration,
        opening: Arc<Opening>,
        failed: impl FnOnce() + Send + Sync + 'static,
    ) -> Self {
        Self {
            stream: Some(stream),
            confirmed,
            opening,
            failed: Some(Box::new(failed)),
            limit: Box::pin(tokio::time::sleep(limit)),
            held: Vec::new(),
            taken: 0,
            ended: false,
        }
    }

    /// Returns Arti's stream, or the failure to connect.
    fn stream(&mut self) -> io::Result<Pin<&mut S>> {
        match (&mut self.stream, self.opening.outcome()) {
            (Some(stream), None | Some(Ok(()))) => Ok(Pin::new(stream)),
            (_, Some(Err(kind))) => Err(Error::new(kind).into()),
            (None, _) => Err(Error::new(ErrorKind::Closed).into()),
        }
    }

    /// Records that the connection was made.
    fn confirm(&mut self) {
        self.opening.settle(Ok(()));
        self.failed = None;
    }

    /// Records that the connection failed, ends the stream, and returns the
    /// failure.
    fn fail(&mut self, kind: ErrorKind) -> io::Error {
        self.opening.settle(Err(kind));
        self.stream = None;
        // What the destination itself answers is no fault of the circuit's.
        let answered = matches!(
            kind,
            ErrorKind::ConnectionRefused | ErrorKind::NameNotFound | ErrorKind::Reset
        );
        if let Some(failed) = self.failed.take().filter(|_| !answered) {
            failed();
        }
        Error::new(kind).into()
    }

    /// Reads into `buffer`, which has room, learning the outcome from what
    /// comes.
    fn read(&mut self, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let polled = self.stream()?.poll_read(cx, buffer);
        if self.opening.outcome().is_some() {
            return polled;
        }
        match polled {
            // Data comes only after the confirmation. An end is given as
            // one only for the reason DONE, with which an exit relay ends a
            // connection that was open, so the confirmation came just
            // before it.
            Poll::Ready(Ok(())) => {
                self.confirm();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.fail(kind_of(&error)))),
            Poll::Pending if (self.confirmed)() => {
                self.confirm();
                Poll::Pending
            }
            Poll::Pending => {
                ready!(self.limit.as_mut().poll(cx));
                Poll::Ready(Err(self.fail(ErrorKind::TimedOut)))
            }
        }
    }

    /// Learns the outcome, if it is there, for a write that did not
    /// succeed at once, and keeps what is read for the next reads.
    fn learn(&mut self, cx: &mut Context<'_>) {
        let mut room = [0; PROBE];
        let mut buffer = ReadBuf::new(&mut room);
        if let Poll::Ready(Ok(())) = self.read(cx, &mut buffer) {
            self.held.extend_from_slice(buffer.filled());
            self.ended = buffer.filled().is_empty();
        }
    }

    /// Returns `written`, what a call that writes gave, or the failure to
    /// connect if that is why it did not succeed.
    fn wrote<T>(
        &mut self,
        cx: &mut Context<'_>,
        written: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if self.opening.outcome().is_some() || matches!(written, Poll::Ready(Ok(_))) {
            return written;
        }
        self.learn(cx);
        match (self.opening.outcome(), written) {
            (Some(Err(kind)), _) => Poll::Ready(Err(Error::new(kind).into())),
            (None, Poll::Ready(Err(error))) => Poll::Ready(Err(self.fail(kind_of(&error)))),
            (_, written) => written,
        }
    }
}

/// Returns the kind `connect` gives for `error`, a failure of Arti's stream
/// before its connection was confirmed.
fn kind_of(error: &io::Error) -> ErrorKind {
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ProtoError>())
    {
        // The stream has closed, and nothing says why.
        Some(ProtoError::NotConnected) => ErrorKind::Closed,
        Some(error) => super::failure(arti_client::HasKind::kind(error)).kind(),
        None => ErrorKind::Failed,
    }
}

impl<S, C> AsyncRead for Early<S, C>
where
    S: AsyncRead + AsyncWrite + Unpin,
    C: Fn() -> bool + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // A read with no room says nothing of the connection.
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.taken < this.held.len() {
            let given = (this.held.len() - this.taken).min(buffer.remaining());
            buffer.put_slice(&this.held[this.taken..this.taken + given]);
            this.taken += given;
            if this.taken == this.held.len() {
                this.held = Vec::new();
                this.taken = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if this.ended {
            return Poll::Ready(Ok(()));
        }
        this.read(cx, buffer)
    }
}

impl<S, C> AsyncWrite for Early<S, C>
where
    S: AsyncRead + AsyncWrite + Unpin,
    C: Fn() -> bool + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = self.stream()?.poll_write(cx, data);
        self.wrote(cx, written)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = self.stream()?.poll_flush(cx);
        self.wrote(cx, flushed)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let shut = self.stream()?.poll_shutdown(cx);
        self.wrote(cx, shut)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::task::Waker;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::task::yield_now;
    use tor_cell::relaycell::msg::EndReason;

    use super::*;
    use crate::stream::Stream;

    const LIMIT: Duration = Duration::from_secs(10);

    /// What an exit relay sends on a stream.
    enum Message {
        Connected,
        Data(&'static [u8]),
        End(EndReason),
    }

    /// The far side of a [`Relayed`] stream, as the test plays it.
    #[derive(Default)]
    #[expect(
        clippy::struct_excessive_bools,
        reason = "each is a fact of its own, and none follows from another"
    )]
    struct Relay {
        messages: VecDeque<Message>,
        connected: bool,
        closed: bool,
        /// Whether flow control holds back every flush.
        full: bool,
        written: Vec<u8>,
        dropped: bool,
        waker: Option<Waker>,
    }

    fn send(relay: &Arc<Mutex<Relay>>, messages: impl IntoIterator<Item = Message>) {
        let waker = {
            let mut relay = relay.lock().unwrap();
            relay.messages.extend(messages);
            relay.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// A stream that reads and fails as Arti's does: the confirmation is
    /// taken in on the way to the next data or end, an end for the reason
    /// DONE is given once as the end, and every call after an end fails.
    struct Relayed(Arc<Mutex<Relay>>);

    impl Drop for Relayed {
        fn drop(&mut self) {
            self.0.lock().unwrap().dropped = true;
        }
    }

    impl AsyncRead for Relayed {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut relay = self.0.lock().unwrap();
            loop {
                if relay.closed {
                    return Poll::Ready(Err(io::Error::other(ProtoError::NotConnected)));
                }
                match relay.messages.pop_front() {
                    Some(Message::Connected) => relay.connected = true,
                    Some(Message::Data(data)) => {
                        buffer.put_slice(data);
                        return Poll::Ready(Ok(()));
                    }
                    Some(Message::End(reason)) => {
                        relay.closed = true;
                        relay.connected = false;
                        return Poll::Ready(if reason == EndReason::DONE {
                            Ok(())
                        } else {
                            Err(io::Error::other(ProtoError::EndReceived(reason)))
                        });
                    }
                    None => {
                        relay.waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                }
            }
        }
    }

    impl Relayed {
        fn send(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut relay = self.0.lock().unwrap();
            // Arti's reactor closes the sending side as the end arrives,
            // before it is read.
            let ended = relay
                .messages
                .iter()
                .any(|message| matches!(message, Message::End(_)));
            if relay.closed || ended {
                return Poll::Ready(Err(io::Error::other(ProtoError::NotConnected)));
            }
            if relay.full {
                relay.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Relayed {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            ready!(self.send(cx))?;
            self.0.lock().unwrap().written.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.send(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.send(cx)
        }
    }

    /// Returns an early stream as the client makes one, and its far side.
    fn early() -> (Stream, Arc<Mutex<Relay>>) {
        let relay = Arc::<Mutex<Relay>>::default();
        let opening = Arc::new(Opening::default());
        let seen = Arc::clone(&relay);
        let stream = super::super::ending::stream(Early::new(
            Relayed(Arc::clone(&relay)),
            move || seen.lock().unwrap().connected,
            LIMIT,
            Arc::clone(&opening),
            || {},
        ));
        stream.opens_by(opening);
        (stream, relay)
    }

    fn kind(error: &io::Error) -> ErrorKind {
        Error::of(error).expect("the crate's error").kind()
    }

    #[tokio::test]
    async fn data_leaves_before_the_connection_is_confirmed() {
        let (mut stream, relay) = early();
        stream.write_all(b"hello").await.unwrap();
        assert_eq!(relay.lock().unwrap().written, b"hello");
        assert!(futures_pending(stream.connected()).await);
        send(&relay, [Message::Connected]);
        stream.connected().await.unwrap();
        // Known for good.
        stream.connected().await.unwrap();
        send(
            &relay,
            [Message::Data(b"answer"), Message::End(EndReason::DONE)],
        );
        let mut read = String::new();
        stream.read_to_string(&mut read).await.unwrap();
        assert_eq!(read, "answer");
        stream.connected().await.unwrap();
    }

    /// Polls `future` a few times, drops it, and returns whether it was
    /// still waiting.
    async fn futures_pending(future: impl Future) -> bool {
        let mut future = std::pin::pin!(future);
        for _ in 0..3 {
            if std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx).is_ready())).await {
                return false;
            }
            yield_now().await;
        }
        true
    }

    #[tokio::test]
    async fn waiting_for_the_outcome_keeps_the_data_that_comes_with_it() {
        let (mut stream, relay) = early();
        send(&relay, [Message::Connected, Message::Data(b"greeting")]);
        stream.connected().await.unwrap();
        send(&relay, [Message::End(EndReason::DONE)]);
        let mut read = String::new();
        stream.read_to_string(&mut read).await.unwrap();
        assert_eq!(read, "greeting");
    }

    #[tokio::test]
    async fn everyone_waiting_learns_the_outcome() {
        let (stream, relay) = early();
        let waits: Vec<_> = (0..3)
            .map(|_| {
                let stream = stream.clone();
                tokio::spawn(async move { stream.connected().await })
            })
            .collect();
        let mut reader = stream.clone();
        let read = tokio::spawn(async move { reader.read_u8().await });
        yield_now().await;
        send(&relay, [Message::Connected]);
        for wait in waits {
            wait.await.unwrap().unwrap();
        }
        send(&relay, [Message::Data(b"x")]);
        assert_eq!(read.await.unwrap().unwrap(), b'x');
    }

    #[tokio::test]
    async fn a_failure_has_the_kind_a_connection_that_waits_gives() {
        for (reason, expected) in [
            (EndReason::CONNECTREFUSED, ErrorKind::ConnectionRefused),
            (EndReason::EXITPOLICY, ErrorKind::ExitRefused),
            (EndReason::TIMEOUT, ErrorKind::TimedOut),
            (EndReason::CONNRESET, ErrorKind::Reset),
        ] {
            let (mut stream, relay) = early();
            stream.write_all(b"lost").await.unwrap();
            send(&relay, [Message::End(reason)]);
            // Every call reports it, whichever comes first.
            assert_eq!(kind(&stream.read_u8().await.unwrap_err()), expected);
            assert_eq!(kind(&stream.connected().await.unwrap_err()), expected);
            assert_eq!(kind(&stream.read_u8().await.unwrap_err()), expected);
            assert_eq!(kind(&stream.write_u8(0).await.unwrap_err()), expected);
            assert!(relay.lock().unwrap().dropped, "the stream is ended");
        }
    }

    #[tokio::test]
    async fn an_end_without_a_reason_is_a_failure_until_the_connection_is_confirmed() {
        let (mut stream, relay) = early();
        send(&relay, [Message::End(EndReason::MISC)]);
        stream.connected().await.unwrap_err();
        stream.read_u8().await.unwrap_err();

        let (mut stream, relay) = early();
        send(&relay, [Message::Connected]);
        stream.connected().await.unwrap();
        send(&relay, [Message::End(EndReason::MISC)]);
        assert_eq!(stream.read(&mut [0; 8]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_connection_made_and_closed_at_once_was_made() {
        let (mut stream, relay) = early();
        send(&relay, [Message::Connected, Message::End(EndReason::DONE)]);
        stream.connected().await.unwrap();
        assert_eq!(stream.read(&mut [0; 8]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_write_finds_why_the_connection_failed() {
        let (mut stream, relay) = early();
        send(&relay, [Message::End(EndReason::CONNECTREFUSED)]);
        let error = stream.write_all(b"late").await.unwrap_err();
        assert_eq!(kind(&error), ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn a_failed_write_loses_nothing_that_came_before() {
        let (mut stream, relay) = early();
        send(
            &relay,
            [
                Message::Connected,
                Message::Data(b"goodbye"),
                Message::End(EndReason::DONE),
            ],
        );
        stream.write_all(b"late").await.unwrap_err();
        stream.connected().await.unwrap();
        let mut read = String::new();
        stream.read_to_string(&mut read).await.unwrap();
        assert_eq!(read, "goodbye");
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_never_answered_times_out() {
        let (mut stream, relay) = early();
        stream.write_all(b"hello").await.unwrap();
        let started = tokio::time::Instant::now();
        let error = stream.connected().await.unwrap_err();
        assert_eq!(kind(&error), ErrorKind::TimedOut);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= LIMIT);
        assert!(relay.lock().unwrap().dropped, "the stream is ended");
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_held_back_times_out_only_without_an_answer() {
        // The first write is taken and its flush held back, so the second
        // waits.
        let (mut stream, relay) = early();
        relay.lock().unwrap().full = true;
        let error = stream.write_all(&[0; 4096]).await;
        let error = match error {
            Ok(()) => stream.write_all(&[0; 4096]).await.unwrap_err(),
            Err(error) => error,
        };
        assert_eq!(kind(&error), ErrorKind::TimedOut);

        // Confirmed, though nobody has read that yet, it waits on.
        let (mut stream, relay) = early();
        send(&relay, [Message::Connected]);
        relay.lock().unwrap().full = true;
        let writing = tokio::spawn(async move {
            stream.write_all(&[0; 4096]).await?;
            stream.write_all(&[0; 4096]).await
        });
        tokio::time::sleep(LIMIT * 3).await;
        assert!(!writing.is_finished());
        relay.lock().unwrap().full = false;
        send(&relay, []);
        writing.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn the_outcome_is_learnt_after_reading_was_shut_down() {
        let (mut stream, relay) = early();
        stream.shutdown_reading();
        assert!(futures_pending(stream.connected()).await);
        send(&relay, [Message::Connected, Message::Data(b"unread")]);
        stream.connected().await.unwrap();
        assert_eq!(stream.read(&mut [0; 8]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_stream_ended_here_first_was_not_connected() {
        let (stream, _relay) = early();
        stream.end();
        let error = stream.connected().await.unwrap_err();
        assert_eq!(kind(&error), ErrorKind::Closed);
    }

    #[tokio::test]
    async fn a_read_with_no_room_settles_nothing() {
        let (mut stream, relay) = early();
        assert_eq!(stream.read(&mut []).await.unwrap(), 0);
        send(&relay, [Message::End(EndReason::CONNECTREFUSED)]);
        let error = stream.connected().await.unwrap_err();
        assert_eq!(kind(&error), ErrorKind::ConnectionRefused);
    }
}
