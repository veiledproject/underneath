//! obfs4: a connection of random-looking bytes, in packets of random
//! lengths.
//!
//! It follows the specification in the Tor Project's lyrebird,
//! `doc/obfs4-spec.txt`, and what lyrebird does where the specification
//! leaves room.

use std::io::{Error, ErrorKind, Result};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker, ready};
use std::time::Duration;

use aws_lc_rs::digest;
use bytes::{Buf as _, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::time::Sleep;

mod frame;
mod handshake;
mod keys;
mod random;
mod shape;
#[cfg(test)]
#[expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "tests build their inputs by index, and fail on a fault"
)]
mod tests;
#[cfg(test)]
mod vectors;

use frame::{Opener, Sealer};
use handshake::{Asked, Identity, Material};
pub(crate) use keys::Keys;
use shape::Distribution;

/// A bridge, as its line describes it.
pub(super) struct Bridge {
    identity: Identity,
    pace: Pace,
}

/// How the client writes, which the bridge's operator chooses: the
/// `iat-mode` of its line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pace {
    /// 0: at once, with padding at the end of each write.
    AtOnce,
    /// 1: a segment at a time, with a short pause after each.
    Paused,
    /// 2: in random lengths, with a short pause after each.
    Shaped,
}

impl Bridge {
    /// Reads the parameters of a bridge line: `cert`, the bridge's node ID
    /// and identity key, and `iat-mode`.
    pub(super) fn read<'a>(
        parameters: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> std::result::Result<Self, &'static str> {
        let mut cert = None;
        let mut pace = None;
        // The first of each counts, and what is not known is left alone, as
        // lyrebird has it.
        for (key, value) in parameters {
            match key {
                "cert" => cert = cert.or(Some(value)),
                "iat-mode" => pace = pace.or(Some(value)),
                _ => {}
            }
        }
        let cert = cert.ok_or("an obfs4 bridge line has no cert")?;
        let cert = certificate(cert).ok_or("the cert of an obfs4 bridge line cannot be read")?;
        let pace = match pace.ok_or("an obfs4 bridge line has no iat-mode")? {
            "0" => Pace::AtOnce,
            "1" => Pace::Paused,
            "2" => Pace::Shaped,
            _ => return Err("the iat-mode of an obfs4 bridge line is not 0, 1 or 2"),
        };
        let mut identity = Identity {
            node: [0; 20],
            key: [0; 32],
        };
        let (node, key) = cert.split_at(20);
        identity.node.copy_from_slice(node);
        identity.key.copy_from_slice(key);
        Ok(Self { identity, pace })
    }
}

/// Reads the 52 bytes of a `cert`: Base64 without its two padding
/// characters.
fn certificate(text: &str) -> Option<[u8; 52]> {
    let mut bytes = [0; 52];
    if text.len() != 70 {
        return None;
    }
    let mut left = bytes.iter_mut();
    for group in text.as_bytes().chunks(4) {
        let mut number = 0_u32;
        for index in 0..4 {
            let digit = match group.get(index) {
                Some(byte @ b'A'..=b'Z') => byte.checked_sub(b'A')?,
                Some(byte @ b'a'..=b'z') => byte.checked_sub(b'a')?.checked_add(26)?,
                Some(byte @ b'0'..=b'9') => byte.checked_sub(b'0')?.checked_add(52)?,
                Some(b'+') => 62,
                Some(b'/') => 63,
                Some(_) => return None,
                None => 0,
            };
            number = number << 6 | u32::from(digit);
        }
        let [_, decoded @ ..] = number.to_be_bytes();
        for (byte, place) in decoded.into_iter().zip(left.by_ref()) {
            *place = byte;
        }
    }
    Some(bytes)
}

/// Makes the handshake with `bridge` over `stream`, with new `keys`.
pub(super) async fn shake_hands<S>(bridge: Bridge, keys: Keys, mut stream: S) -> Result<Shaped<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut asked, request) = Asked::new(bridge.identity, keys)?;
    stream.write_all(&request).await?;
    stream.flush().await?;
    let mut received = BytesMut::with_capacity(handshake::LONGEST);
    loop {
        // Never more than the longest answer, so the search ends.
        let room = handshake::LONGEST.saturating_sub(received.len());
        let read = (&mut stream)
            .take(u64::try_from(room).unwrap_or_default())
            .read_buf(&mut received)
            .await;
        match read {
            Ok(0) => return Err(unanswered()),
            Err(error) if error.kind() == ErrorKind::ConnectionReset => return Err(unanswered()),
            Err(error) => return Err(error),
            Ok(_) => {}
        }
        if let Some((length, material)) = asked.answered(&received)? {
            received.advance(length);
            return Shaped::new(stream, &material, bridge.pace, received);
        }
    }
}

/// The error for a bridge that ends the connection without an answer, which
/// is all that obfs4 tells whoever it does not recognize.
fn unanswered() -> Error {
    Error::new(
        ErrorKind::ConnectionRefused,
        "the bridge ended the connection without an answer: its line may be wrong or out of \
         date, or this machine's clock more than an hour off",
    )
}

/// How many bytes are read from the connection at once.
const READ: usize = 16 * 1024;

/// How many bytes of data are sealed at once, with one padding after them:
/// as many as lyrebird reads at once.
const BURST: usize = 32 * 1024;

/// The longest pause after a write, in steps of 100 microseconds.
const LONGEST_PAUSE: u16 = 100;

/// A connection to a bridge, after the handshake.
pub(super) struct Shaped<S> {
    stream: S,
    /// What was received and is not opened yet: less than one frame, once
    /// a read has ended.
    received: BytesMut,
    opener: Opener,
    /// The payload that was opened and is not read yet.
    opened: Bytes,
    /// Whether a frame could not be opened, after which none is.
    broken: bool,
    sealer: Sealer,
    /// The frames that are not written yet.
    sealed: BytesMut,
    /// How many bytes are left of the write under way.
    writing: usize,
    pace: Pace,
    lengths: Distribution,
    pauses: Distribution,
    /// Whether the bridge has sent the seed of its distributions.
    seeded: bool,
    /// The pause after a write.
    pause: Option<Pin<Box<Sleep>>>,
    /// Who waits for the frames to be written.
    waiting: Arc<Waiting>,
}

/// The tasks to wake when more can be written: the last to read and the
/// last to write.
///
/// A paced stream takes data before it can write it. A program that flushes
/// once and then only reads, as TLS does while it shakes hands, still has
/// to see its data written, as on a socket. So reading writes too, and
/// whichever task is still there carries on.
#[derive(Default)]
struct Waiting {
    reader: Mutex<Option<Waker>>,
    writer: Mutex<Option<Waker>>,
}

impl Waiting {
    fn set(side: &Mutex<Option<Waker>>, cx: &Context<'_>) {
        let mut side = side.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut *side {
            Some(waker) => waker.clone_from(cx.waker()),
            None => *side = Some(cx.waker().clone()),
        }
    }

    fn wake_side(side: &Mutex<Option<Waker>>) {
        let waker = side.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl Wake for Waiting {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        Self::wake_side(&self.reader);
        Self::wake_side(&self.writer);
    }
}

impl<S> Shaped<S> {
    fn new(stream: S, material: &Material, pace: Pace, received: BytesMut) -> Result<Self> {
        Ok(Self {
            stream,
            received,
            opener: Opener::new(&material.from_bridge),
            opened: Bytes::new(),
            broken: false,
            sealer: Sealer::new(&material.to_bridge),
            sealed: BytesMut::new(),
            writing: 0,
            pace,
            lengths: Distribution::random(frame::LONGEST)?,
            pauses: Distribution::random(LONGEST_PAUSE)?,
            seeded: false,
            pause: None,
            waiting: Arc::default(),
        })
    }

    /// Opens frames until one holds data. Returns whether one did.
    fn open(&mut self) -> Result<bool> {
        if self.broken {
            return Err(frame::not_obfs4());
        }
        while let Some(packet) = self
            .opener
            .open(&mut self.received)
            .inspect_err(|_| self.broken = true)?
        {
            match packet.kind {
                frame::DATA if !packet.payload.is_empty() => {
                    self.opened = packet.payload;
                    return Ok(true);
                }
                // A bridge sends its seed once. Drawing the distributions
                // is work, so it is done once, whatever the bridge sends.
                frame::SHAPE if !self.seeded => {
                    if let Ok(seed) = <[u8; shape::SEED]>::try_from(&*packet.payload) {
                        self.seeded = true;
                        self.lengths = Distribution::new(&seed, frame::LONGEST);
                        let hashed = digest::digest(&digest::SHA256, &seed);
                        if let Some(seed) = hashed.as_ref().first_chunk() {
                            self.pauses = Distribution::new(seed, LONGEST_PAUSE);
                        }
                    }
                }
                // Padding, or a type of a later version.
                _ => {}
            }
        }
        Ok(false)
    }

    /// Seals padding, so that the last segment of what is to be written is
    /// `length` bytes long.
    fn pad(&mut self, length: u16) -> Result<()> {
        let longest = usize::from(frame::LONGEST);
        let last = self.sealed.len().checked_rem(longest).unwrap_or_default();
        let last = u16::try_from(last).unwrap_or_default();
        let padding = match length.checked_sub(last) {
            Some(padding) => padding,
            None => frame::LONGEST.saturating_sub(last).saturating_add(length),
        };
        if padding > frame::EMPTY {
            let padding = padding.saturating_sub(frame::EMPTY);
            self.sealer
                .seal(frame::DATA, &[], padding, &mut self.sealed)
        } else if padding > 0 {
            // Too little for a frame of its own. lyrebird adds a full one
            // and one more, which this does too, to look the same.
            self.sealer
                .seal(frame::DATA, &[], frame::MOST, &mut self.sealed)?;
            self.sealer
                .seal(frame::DATA, &[], padding, &mut self.sealed)
        } else {
            Ok(())
        }
    }

    /// Returns how long the next write is.
    fn next_write(&mut self) -> Result<usize> {
        match self.pace {
            Pace::AtOnce => Ok(self.sealed.len()),
            Pace::Paused => Ok(self.sealed.len().min(frame::LONGEST.into())),
            // Padding makes what is left long enough for a second length,
            // whatever that is, if not for the first.
            Pace::Shaped => loop {
                let length = match self.lengths.pick()? {
                    0 => frame::LONGEST,
                    length => length,
                };
                if self.sealed.len() < length.into() {
                    self.pad(length)?;
                    if self.sealed.len() != usize::from(length) {
                        continue;
                    }
                }
                return Ok(length.into());
            },
        }
    }
}

impl<S: AsyncWrite + Unpin> Shaped<S> {
    /// Writes every frame that was sealed, for a task that writes.
    fn poll_write_out(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        if self.sealed.is_empty() && self.pause.is_none() {
            return Poll::Ready(Ok(()));
        }
        Waiting::set(&self.waiting.writer, cx);
        self.poll_sealed()
    }

    /// Writes every frame that was sealed. If it cannot yet, it wakes the
    /// tasks that wait for it once it can.
    fn poll_sealed(&mut self) -> Poll<Result<()>> {
        let waker = Waker::from(Arc::clone(&self.waiting));
        let cx = &mut Context::from_waker(&waker);
        loop {
            if let Some(pause) = &mut self.pause {
                ready!(pause.as_mut().poll(cx));
                self.pause = None;
            }
            if self.sealed.is_empty() {
                return Poll::Ready(Ok(()));
            }
            if self.writing == 0 {
                self.writing = self.next_write()?;
            }
            let (next, _) = self.sealed.split_at(self.writing.min(self.sealed.len()));
            let written = ready!(Pin::new(&mut self.stream).poll_write(cx, next))?;
            if written == 0 {
                return Poll::Ready(Err(ErrorKind::WriteZero.into()));
            }
            self.sealed.advance(written.min(self.sealed.len()));
            self.writing = self.writing.saturating_sub(written);
            if self.writing == 0 && self.pace != Pace::AtOnce {
                let steps = self.pauses.pick()?;
                let pause = Duration::from_micros(u64::from(steps).saturating_mul(100));
                self.pause = Some(Box::pin(tokio::time::sleep(pause)));
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Shaped<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        let this = self.get_mut();
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.sealed.is_empty() {
            Waiting::set(&this.waiting.reader, cx);
            // An error is for the next write to find: what the bridge sent
            // before it can still be read.
            if this.poll_sealed().is_ready() {
                Waiting::wake_side(&this.waiting.writer);
            }
        }
        while this.opened.is_empty() && !this.open()? {
            let mut chunk = [0; READ];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                // The end, unless it is in the middle of a frame.
                return Poll::Ready(if this.opener.is_within() || !this.received.is_empty() {
                    Err(ErrorKind::UnexpectedEof.into())
                } else {
                    Ok(())
                });
            }
            this.received.extend_from_slice(read.filled());
        }
        let length = this.opened.len().min(buffer.remaining());
        buffer.put_slice(&this.opened.split_to(length));
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Shaped<S> {
    /// Takes what several buffers hold as one, so that they share their
    /// padding: TLS writes each of its records from a buffer of its own.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[std::io::IoSlice<'_>],
    ) -> Poll<Result<usize>> {
        let mut filled = data.iter().filter(|buffer| !buffer.is_empty());
        let first: &[u8] = filled.next().map_or(&[], |buffer| buffer);
        if filled.next().is_none() || first.len() >= BURST {
            return self.poll_write(cx, first);
        }
        let this = self.get_mut();
        ready!(this.poll_write_out(cx))?;
        let mut joined = Vec::new();
        for buffer in data {
            let room = BURST.saturating_sub(joined.len());
            joined.extend(buffer.iter().take(room));
        }
        Pin::new(this).poll_write(cx, &joined)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_write_out(cx))?;
        let (data, _) = data.split_at(data.len().min(BURST));
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        for payload in data.chunks(frame::MOST.into()) {
            this.sealer
                .seal(frame::DATA, payload, 0, &mut this.sealed)?;
        }
        if this.pace != Pace::Shaped {
            let length = this.lengths.pick()?;
            this.pad(length)?;
        }
        // The data is taken. What cannot be written now is written by the
        // next write or flush, which also finds an error of this one.
        if let Poll::Ready(Err(error)) = this.poll_write_out(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_write_out(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_write_out(cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}
