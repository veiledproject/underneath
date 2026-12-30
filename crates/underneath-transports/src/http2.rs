//! HTTP/2, as much of it as many small requests to one server take.
//!
//! It follows RFC 9113, and RFC 7541 for the headers. Every request is a
//! `POST` with a short body to one address. The headers they share go into the
//! server's table with the first of them, so each further request takes a
//! frame of a few bytes for them. The server is told to keep no table for its
//! answers, of which only the status and `Retry-After` are read.

use std::collections::BTreeMap;
use std::io::{Error, ErrorKind, Result};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::http::Answer;

/// What a client begins a connection with.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The longest frame either side sends.
const FRAME: usize = 16_384;

/// The longest headers of an answer, all frames of them together.
const LONGEST_HEADERS: usize = 16 * 1024;

/// How much the server may send ahead, on the whole connection.
const AHEAD: u32 = 1 << 20;

/// The window of a connection or stream before anything is said of it.
const WINDOW: i64 = 65_535;

/// The most that may wait to be written: a server that reads nothing, but
/// asks for answers to its own frames, gets no more than this.
const MOST_WAITING: usize = 256 * 1024;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const PRIORITY: u8 = 2;
const RESET: u8 = 3;
const SETTINGS: u8 = 4;
const PROMISE: u8 = 5;
const PING: u8 = 6;
const LEAVE: u8 = 7;
const MORE_WINDOW: u8 = 8;
const CONTINUED: u8 = 9;

/// The flags of a frame: that it is the last of its stream, or the answer to
/// one of this side; that the headers end with it; that it is padded; and that
/// it has a priority.
const LAST: u8 = 1;
const COMPLETE: u8 = 4;
const PADDED: u8 = 8;
const RANKED: u8 = 32;

/// What requests have in common.
pub(crate) struct Target {
    pub(crate) host: String,
    pub(crate) path: String,
    /// The media type of the body and of the answer.
    pub(crate) media: &'static str,
}

/// How far the server's table is.
enum Table {
    /// The headers are not in it.
    Empty,
    /// They are in it.
    Filled,
    /// The server wants another size than what is usual, and has to be told
    /// that none is used.
    Refused,
    Unused,
}

/// A request on its way.
struct Request {
    status: Option<u16>,
    retry_after: Option<u64>,
    body: Vec<u8>,
}

/// What came of a request.
pub(crate) enum Came {
    Answer(u32, Answer),
    /// The server did not take it, or gave it up.
    Refused(u32),
}

/// A connection.
pub(crate) struct Connection<S> {
    stream: S,
    target: Target,
    /// The longest body of an answer.
    most: usize,
    read: Vec<u8>,
    write: Vec<u8>,
    /// Whether something written has not been flushed.
    unflushed: bool,
    requests: BTreeMap<u32, Request>,
    next: u32,
    table: Table,
    /// How many requests the server takes at once, and how much it takes on
    /// the connection and on each stream.
    at_once: usize,
    room: i64,
    room_each: i64,
    /// Whether the server's settings have come, which have to be first.
    settled: bool,
    /// Headers whose end has not come: the stream, whether it ends with them,
    /// and what there is of them.
    headers: Option<(u32, bool, Vec<u8>)>,
    /// How much was read that the server has not been told of.
    untold: u32,
    /// Whether the server takes no more requests.
    leaving: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    /// Begins a connection on `stream`. An answer's body may have `most`
    /// bytes.
    pub(crate) fn new(stream: S, target: Target, most: usize) -> Self {
        let mut write = PREFACE.to_vec();
        // No table for the server's headers, and no pushed answers.
        frame(
            &mut write,
            SETTINGS,
            0,
            0,
            &[0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0],
        );
        frame(&mut write, MORE_WINDOW, 0, 0, &AHEAD.to_be_bytes());
        Self {
            stream,
            target,
            most,
            read: Vec::new(),
            write,
            unflushed: false,
            requests: BTreeMap::new(),
            next: 1,
            table: Table::Empty,
            at_once: 100,
            room: WINDOW,
            room_each: WINDOW,
            settled: false,
            headers: None,
            untold: 0,
            leaving: false,
        }
    }

    /// Returns how many more requests with bodies of up to `length` bytes can
    /// be made now.
    pub(crate) fn room(&self, length: usize) -> usize {
        let length = i64::try_from(length.max(1)).unwrap_or(i64::MAX);
        if self.leaving || self.next > u32::MAX / 4 || self.room_each < length {
            return 0;
        }
        let fit = self.room.max(0).checked_div(length).unwrap_or(0);
        self.at_once
            .saturating_sub(self.requests.len())
            .min(usize::try_from(fit).unwrap_or(0))
    }

    /// Returns whether the server takes no more requests on it.
    pub(crate) fn is_leaving(&self) -> bool {
        self.leaving
    }

    /// Returns whether a request has no answer.
    pub(crate) fn has_requests(&self) -> bool {
        !self.requests.is_empty()
    }

    /// Makes a request with `body`, which there has to be room for, and
    /// returns its number.
    pub(crate) fn ask(&mut self, body: &[u8]) -> u32 {
        let number = self.next;
        self.next = self.next.saturating_add(2);
        let headers = self.headers_of(body.len());
        frame(&mut self.write, HEADERS, COMPLETE, number, &headers);
        frame(&mut self.write, DATA, LAST, number, body);
        let length = i64::try_from(body.len()).unwrap_or(i64::MAX);
        self.room = self.room.saturating_sub(length);
        self.requests.insert(
            number,
            Request {
                status: None,
                retry_after: None,
                body: Vec::new(),
            },
        );
        number
    }

    /// Gives up the request `number`.
    pub(crate) fn forget(&mut self, number: u32) {
        if self.requests.remove(&number).is_some() {
            // CANCEL.
            frame(&mut self.write, RESET, 0, number, &[0, 0, 0, 8]);
        }
    }

    fn headers_of(&mut self, length: usize) -> Vec<u8> {
        // `:method: POST` and `:scheme: https`, which every table has.
        let mut block = Vec::new();
        if matches!(self.table, Table::Refused) {
            block.push(0x20);
            self.table = Table::Unused;
        }
        block.extend([0x83, 0x87]);
        let shared = [
            (1_u8, self.target.host.as_str()),
            (4, &self.target.path),
            (19, self.target.media),
            (31, self.target.media),
        ];
        match self.table {
            // The last to go in is the first of the table, after the 61 that
            // every table has, and 0x80 asks for it by its place.
            Table::Filled => block.extend([0xc1, 0xc0, 0xbf, 0xbe]),
            Table::Empty => {
                for (name, value) in shared {
                    block.push(0x40 | name);
                    text(&mut block, value);
                }
                self.table = Table::Filled;
            }
            Table::Refused | Table::Unused => {
                for (name, value) in shared {
                    number(&mut block, 0, 4, name.into());
                    text(&mut block, value);
                }
            }
        }
        number(&mut block, 0, 4, 28);
        text(&mut block, &length.to_string());
        block
    }

    /// Goes on as far as it can. It is ready once something has come, and
    /// fails once the connection is of no more use.
    pub(crate) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Vec<Came>>> {
        loop {
            self.send(cx)?;
            let mut came = Vec::new();
            if self.take(&mut came)? {
                if came.is_empty() {
                    // What was taken may have to be answered.
                    continue;
                }
                return Poll::Ready(Ok(came));
            }
            let mut room = [0; FRAME];
            let mut buffer = ReadBuf::new(&mut room);
            match Pin::new(&mut self.stream).poll_read(cx, &mut buffer) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(read) => read?,
            }
            if buffer.filled().is_empty() {
                return Poll::Ready(Err(ErrorKind::UnexpectedEof.into()));
            }
            self.read.extend(buffer.filled());
        }
    }

    fn send(&mut self, cx: &mut Context<'_>) -> Result<()> {
        while !self.write.is_empty() {
            match Pin::new(&mut self.stream).poll_write(cx, &self.write) {
                Poll::Pending if self.write.len() > MOST_WAITING => {
                    return Err(broken("the server takes nothing"));
                }
                Poll::Pending => return Ok(()),
                Poll::Ready(written) => {
                    let written = written?;
                    if written == 0 {
                        return Err(ErrorKind::WriteZero.into());
                    }
                    self.write.drain(..written.min(self.write.len()));
                    self.unflushed = true;
                }
            }
        }
        if self.unflushed && Pin::new(&mut self.stream).poll_flush(cx)?.is_ready() {
            self.unflushed = false;
        }
        Ok(())
    }

    /// Takes the frames that have come whole. Returns whether there was any.
    fn take(&mut self, came: &mut Vec<Came>) -> Result<bool> {
        let read = std::mem::take(&mut self.read);
        let mut rest = read.as_slice();
        while let Some((head, after)) = rest.split_first_chunk::<9>() {
            let [high, middle, low, kind, flags, stream @ ..] = *head;
            let length = usize::try_from(u32::from_be_bytes([0, high, middle, low])).unwrap_or(0);
            if length > FRAME {
                return Err(broken("a frame is too long"));
            }
            let Some((payload, after)) = after.split_at_checked(length) else {
                break;
            };
            let stream = u32::from_be_bytes(stream) & (u32::MAX >> 1);
            self.frame(kind, flags, stream, payload, came)?;
            rest = after;
        }
        let taken = rest.len() < read.len();
        self.read = rest.to_vec();
        Ok(taken)
    }

    fn frame(
        &mut self,
        kind: u8,
        flags: u8,
        stream: u32,
        payload: &[u8],
        came: &mut Vec<Came>,
    ) -> Result<()> {
        if !self.settled && kind != SETTINGS {
            return Err(broken("it does not begin with settings"));
        }
        if self.headers.is_some() && kind != CONTINUED {
            return Err(broken("headers are cut off"));
        }
        match kind {
            DATA => self.data(flags, stream, payload, came)?,
            HEADERS => {
                let mut block = unpadded(flags, payload)?;
                if flags & RANKED != 0 {
                    block = block.get(5..).ok_or_else(|| broken("headers are short"))?;
                }
                self.headers = Some((stream, flags & LAST != 0, Vec::new()));
                self.more_headers(flags, stream, block, came)?;
            }
            CONTINUED => self.more_headers(flags, stream, payload, came)?,
            RESET => {
                if self.requests.remove(&stream).is_some() {
                    came.push(Came::Refused(stream));
                }
            }
            SETTINGS if flags & LAST == 0 => self.settings(payload)?,
            PING if flags & LAST == 0 => frame(&mut self.write, PING, LAST, 0, payload),
            LEAVE => {
                self.leaving = true;
                let last = payload.first_chunk().copied().map_or(0, u32::from_be_bytes);
                for number in self.requests.split_off(&last.saturating_add(1)).into_keys() {
                    came.push(Came::Refused(number));
                }
            }
            MORE_WINDOW => {
                let more = payload.first_chunk().copied().map_or(0, u32::from_be_bytes);
                // A stream's own does not matter: one body is all it carries.
                if stream == 0 {
                    self.room = self.room.saturating_add(more.into());
                }
            }
            PROMISE => return Err(broken("it pushes what was not asked for")),
            // The rest says nothing that matters here, or is not known.
            PRIORITY | SETTINGS | PING => {}
            _ => {}
        }
        Ok(())
    }

    fn settings(&mut self, payload: &[u8]) -> Result<()> {
        let (settings, []) = payload.as_chunks::<6>() else {
            return Err(broken("its settings are cut off"));
        };
        for [name @ .., a, b, c, d] in settings {
            let value = u32::from_be_bytes([*a, *b, *c, *d]);
            match u16::from_be_bytes(*name) {
                1 if value < 4096 && !matches!(self.table, Table::Unused) => {
                    self.table = Table::Refused;
                }
                3 => self.at_once = usize::try_from(value).unwrap_or(usize::MAX),
                4 => self.room_each = value.into(),
                _ => {}
            }
        }
        self.settled = true;
        frame(&mut self.write, SETTINGS, LAST, 0, &[]);
        Ok(())
    }

    fn data(&mut self, flags: u8, stream: u32, payload: &[u8], came: &mut Vec<Came>) -> Result<()> {
        // The padding counts too, and so does what is for no request.
        let length = u32::try_from(payload.len()).unwrap_or(0);
        self.untold = self.untold.saturating_add(length);
        if self.untold >= AHEAD / 4 {
            let more = std::mem::take(&mut self.untold).to_be_bytes();
            frame(&mut self.write, MORE_WINDOW, 0, 0, &more);
        }
        let data = unpadded(flags, payload)?;
        let Some(request) = self.requests.get_mut(&stream) else {
            return Ok(());
        };
        if request.body.len().saturating_add(data.len()) > self.most.min(FRAME.saturating_mul(4)) {
            self.forget(stream);
            came.push(Came::Refused(stream));
            return Ok(());
        }
        request.body.extend(data);
        if flags & LAST != 0 {
            self.finish(stream, came);
        }
        Ok(())
    }

    fn more_headers(
        &mut self,
        flags: u8,
        stream: u32,
        part: &[u8],
        came: &mut Vec<Came>,
    ) -> Result<()> {
        let Some((of, last, mut block)) = self.headers.take() else {
            return Err(broken("headers go on that did not begin"));
        };
        if of != stream || block.len().saturating_add(part.len()) > LONGEST_HEADERS {
            return Err(broken("headers are too long"));
        }
        block.extend(part);
        if flags & COMPLETE == 0 {
            self.headers = Some((of, last, block));
            return Ok(());
        }
        let (status, retry_after) =
            decoded(&block).ok_or_else(|| broken("headers cannot be read"))?;
        if let Some(request) = self.requests.get_mut(&stream) {
            // Those after the body have no status, and an interim answer's is
            // followed by another.
            request.status = status.or(request.status);
            request.retry_after = retry_after.or(request.retry_after);
            if last {
                self.finish(stream, came);
            }
        }
        Ok(())
    }

    fn finish(&mut self, stream: u32, came: &mut Vec<Came>) {
        let Some(request) = self.requests.remove(&stream) else {
            return;
        };
        came.push(match request.status {
            Some(status) => Came::Answer(
                stream,
                Answer {
                    status,
                    body: request.body,
                    stays: !self.leaving,
                    retry_after: request.retry_after,
                    leads_elsewhere: false,
                },
            ),
            None => Came::Refused(stream),
        });
    }
}

/// Writes a frame, whose payload is never longer than one may be.
fn frame(write: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let length = u32::try_from(payload.len()).unwrap_or(0).to_be_bytes();
    write.extend(length.iter().skip(1));
    write.extend([kind, flags]);
    write.extend(stream.to_be_bytes());
    write.extend(payload);
}

/// Returns `payload` without its padding.
fn unpadded(flags: u8, payload: &[u8]) -> Result<&[u8]> {
    if flags & PADDED == 0 {
        return Ok(payload);
    }
    payload
        .split_first()
        .and_then(|(length, rest)| rest.get(..rest.len().checked_sub((*length).into())?))
        .ok_or_else(|| broken("its padding is longer than the frame"))
}

/// Writes `value` in what `bits` leaves of a first byte that begins with
/// `first`, and in further bytes if it does not fit.
fn number(block: &mut Vec<u8>, first: u8, bits: u32, value: usize) {
    let most = (1_usize << bits.min(8)).saturating_sub(1);
    if value < most {
        block.push(first | u8::try_from(value).unwrap_or(0));
        return;
    }
    block.push(first | u8::try_from(most).unwrap_or(0));
    let mut left = value.saturating_sub(most);
    while left >= 128 {
        block.push(0x80 | u8::try_from(left % 128).unwrap_or(0));
        left /= 128;
    }
    block.push(u8::try_from(left).unwrap_or(0));
}

/// Writes `value` as it is, after its length.
fn text(block: &mut Vec<u8>, value: &str) {
    number(block, 0, 7, value.len());
    block.extend(value.as_bytes());
}

/// Reads the headers of an answer: its status, and how long to wait.
fn decoded(mut block: &[u8]) -> Option<(Option<u16>, Option<u64>)> {
    let (mut status, mut retry_after) = (None, None);
    while let Some(first) = block.first() {
        let bits = match first {
            0x80.. => 7,
            0x40.. => 6,
            0x20.. => 5,
            _ => 4,
        };
        let index = read_number(&mut block, bits)?;
        match bits {
            7 => {
                // The table has no more than the 61 that every one has.
                status = match index {
                    8 => Some(200),
                    9 => Some(204),
                    10 => Some(206),
                    11 => Some(304),
                    12 => Some(400),
                    13 => Some(404),
                    14 => Some(500),
                    1..=61 => status,
                    _ => return None,
                };
            }
            5 if index == 0 => {}
            5 => return None,
            _ => {
                let name = match index {
                    0 => read_text(&mut block)?,
                    8..=14 => b":status".to_vec(),
                    53 => b"retry-after".to_vec(),
                    1..=61 => Vec::new(),
                    _ => return None,
                };
                let value = read_text(&mut block)?;
                let value = std::str::from_utf8(&value).unwrap_or_default();
                match name.as_slice() {
                    b":status" => status = Some(value.parse().ok()?),
                    // It can be a date too, which is left out.
                    b"retry-after" => retry_after = value.parse().ok(),
                    _ => {}
                }
            }
        }
    }
    Some((status, retry_after))
}

/// Reads a number that begins in the last `bits` of the first byte.
fn read_number(block: &mut &[u8], bits: u32) -> Option<usize> {
    let (first, mut rest) = block.split_first()?;
    let most = u8::MAX.checked_shr(8_u32.checked_sub(bits)?)?;
    let mut value = usize::from(first & most);
    if value == usize::from(most) {
        // Three more bytes say more than any length here may be.
        for shift in [0_u32, 7, 14] {
            let (next, after) = rest.split_first()?;
            rest = after;
            value = value.checked_add(usize::from(next & 127) << shift)?;
            if next & 128 == 0 {
                *block = rest;
                return Some(value);
            }
        }
        return None;
    }
    *block = rest;
    Some(value)
}

fn read_text(block: &mut &[u8]) -> Option<Vec<u8>> {
    let packed = block.first()? & 0x80 != 0;
    let length = read_number(block, 7)?;
    let (text, rest) = block.split_at_checked(length)?;
    *block = rest;
    if packed {
        unpacked(text)
    } else {
        Some(text.to_vec())
    }
}

/// The lengths in bits of the codes of all bytes. The codes themselves follow
/// from them: they go up with the length, and within one with the byte.
const LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// Undoes the Huffman code of the headers.
fn unpacked(text: &[u8]) -> Option<Vec<u8>> {
    // How many codes there are of each length.
    let mut counts = [0_u32; 31];
    for length in LENGTHS {
        let count = counts.get_mut(usize::from(length))?;
        *count = count.checked_add(1)?;
    }
    let mut out = Vec::new();
    let (mut code, mut length) = (0_u32, 0_u8);
    // Of the codes so far, the first with this length.
    let mut first = 0_u32;
    let bits = text
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |shift| byte >> shift & 1));
    for bit in bits {
        code = code << 1 | u32::from(bit);
        length = length.checked_add(1)?;
        first <<= 1;
        // The longest code has 30 bits, and one that is none by then is that
        // for the end.
        let count = *counts.get(usize::from(length))?;
        let place = code.checked_sub(first)?;
        if place < count {
            let (byte, _) = (0..=u8::MAX)
                .zip(LENGTHS)
                .filter(|(_, each)| *each == length)
                .nth(usize::try_from(place).ok()?)?;
            out.push(byte);
            (code, length, first) = (0, 0, 0);
        } else {
            first = first.checked_add(count)?;
        }
    }
    // What is left is the start of the code for the end, all ones.
    (length < 8 && code == (1_u32 << length).checked_sub(1)?).then_some(out)
}

fn broken(what: &'static str) -> Error {
    Error::new(
        ErrorKind::InvalidData,
        format!("the server breaks the rules of HTTP/2: {what}"),
    )
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests fail on a fault"
)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, duplex};

    use super::*;

    type Frame<'a> = (u8, u8, u32, &'a [u8]);

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u32> = text.chars().filter_map(|each| each.to_digit(16)).collect();
        let pairs = digits.chunks(2);
        pairs
            .map(|pair| u8::try_from(pair[0] * 16 + pair[1]).unwrap())
            .collect()
    }

    /// The examples of RFC 7541, appendices C.1, C.4 and C.6.
    #[test]
    fn numbers_and_packed_text_are_read_as_the_standard_has_them() {
        for (written, bits, value) in [("0a", 5, 10), ("1f9a0a", 5, 1337), ("2a", 8, 42)] {
            let written = hex(written);
            assert_eq!(read_number(&mut written.as_slice(), bits), Some(value));
            let mut again = Vec::new();
            number(&mut again, 0, bits, value);
            assert_eq!(again, written);
        }
        for (packed, text) in [
            ("f1e3 c2e5 f23a 6ba0 ab90 f4ff", "www.example.com"),
            ("a8eb 1064 9cbf", "no-cache"),
            ("25a8 49e9 5ba9 7d7f", "custom-key"),
            ("6402", "302"),
            ("640e ff", "307"),
            (
                "d07a be94 1054 d444 a820 0595 040b 8166 e082 a62d 1bff",
                "Mon, 21 Oct 2013 20:13:21 GMT",
            ),
            (
                "9d29 ad17 1863 c78f 0b97 c8e9 ae82 ae43 d3",
                "https://www.example.com",
            ),
        ] {
            assert_eq!(unpacked(&hex(packed)).unwrap(), text.as_bytes(), "{text}");
        }
        // The code for the end, and what is left over for too long.
        assert_eq!(unpacked(&[0xff; 4]), None);
        assert_eq!(unpacked(&hex("6402 ff")), None);
        assert_eq!(unpacked(&[0]), None);
        assert_eq!(unpacked(&[7]).unwrap(), b"0");
    }

    /// Every code is there once: with that for the end, they leave no gap.
    #[test]
    fn the_codes_of_all_bytes_are_whole() {
        let all: u64 = LENGTHS.iter().map(|length| 1 << (30 - length)).sum();
        assert_eq!(all + 1, 1 << 30);
    }

    #[test]
    fn an_answers_status_and_pause_are_read() {
        let read = |block: &str| decoded(&hex(block));
        assert_eq!(read("88"), Some((Some(200), None)));
        // The status by its name's place, packed; and the pause in plain.
        assert_eq!(read("48 82 6402"), Some((Some(302), None)));
        assert_eq!(
            read("08 03 353033 0f26 02 3330"),
            Some((Some(503), Some(30)))
        );
        // A name written out, and one that does not matter.
        assert_eq!(
            read("00 07 3a737461747573 03 343239 00 01 78 01 79"),
            Some((Some(429), None))
        );
        for bad in [
            "be",
            "80",
            "3f01",
            "08 03 3530",
            "08 03 787878",
            "7fffffffff01",
        ] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }

    fn connection() -> (Connection<DuplexStream>, DuplexStream) {
        let (near, far) = duplex(1 << 20);
        let target = Target {
            host: "dns.example".to_owned(),
            path: "/dns-query".to_owned(),
            media: "application/dns-message",
        };
        (Connection::new(near, target, 1000), far)
    }

    /// Returns what comes of `frames` for a connection with two requests.
    async fn after(frames: &[Frame<'_>]) -> Result<Vec<Came>> {
        let (mut connection, mut far) = connection();
        assert_eq!([connection.ask(b"one"), connection.ask(b"two")], [1, 3]);
        let mut written = Vec::new();
        for (kind, flags, stream, payload) in frames {
            frame(&mut written, *kind, *flags, *stream, payload);
        }
        far.write_all(&written).await.unwrap();
        let mut all = Vec::new();
        loop {
            let polled = std::future::poll_fn(|cx| match connection.poll(cx) {
                Poll::Pending => Poll::Ready(None),
                Poll::Ready(came) => Poll::Ready(Some(came)),
            });
            match polled.await {
                None => return Ok(all),
                Some(came) => all.extend(came?),
            }
        }
    }

    #[tokio::test]
    async fn answers_come_in_any_order_and_pieces() {
        let begins: Frame<'_> = (SETTINGS, 0, 0, &[]);
        let came = after(&[
            begins,
            (
                HEADERS,
                COMPLETE | PADDED | RANKED,
                3,
                &[1, 0, 0, 0, 0, 9, 0x88, 0],
            ),
            (DATA, 0, 3, b"ab"),
            (HEADERS, LAST, 1, &[]),
            (CONTINUED, COMPLETE, 1, &[0x8d]),
            (0x77, 0xff, 9, b"unknown"),
            (DATA, LAST | PADDED, 3, b"\x02c__"),
            (DATA, LAST, 77, b"for no request"),
        ])
        .await
        .unwrap();
        let [Came::Answer(1, first), Came::Answer(3, second)] = came.as_slice() else {
            panic!("other answers");
        };
        assert_eq!((first.status, first.body.as_slice()), (404, &b""[..]));
        assert_eq!((second.status, second.body.as_slice()), (200, &b"abc"[..]));
        assert!(first.stays && second.stays);
        // One that is refused, one the server left out as it leaves, and one
        // with too long a body.
        let long = [0; 1001];
        for (frame, refused) in [
            ((RESET, 0, 1, &[0; 4][..]), &[1][..]),
            ((LEAVE, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]), &[3]),
            ((DATA, 0, 3, &long), &[3]),
            ((HEADERS, COMPLETE | LAST, 3, &[]), &[3]),
        ] {
            let came = after(&[begins, frame]).await.unwrap();
            let numbers: Vec<u32> = came
                .iter()
                .filter_map(|each| match each {
                    Came::Refused(number) => Some(*number),
                    Came::Answer(..) => None,
                })
                .collect();
            assert_eq!(numbers, refused);
        }
    }

    #[tokio::test]
    async fn a_server_that_breaks_the_rules_is_left() {
        let begins: Frame<'_> = (SETTINGS, 0, 0, &[]);
        let long = [0; FRAME];
        let bad: [&[Frame<'_>]; 9] = [
            &[(PING, 0, 0, &[0; 8])],
            &[(SETTINGS, 0, 0, &[0; 5])],
            &[begins, (PROMISE, COMPLETE, 1, &[0; 4])],
            &[begins, (HEADERS, 0, 1, &[]), (DATA, 0, 1, &[])],
            &[begins, (HEADERS, 0, 1, &[]), (CONTINUED, 0, 3, &[])],
            &[begins, (CONTINUED, COMPLETE, 1, &[])],
            &[begins, (DATA, PADDED, 1, &[1])],
            &[begins, (HEADERS, COMPLETE | RANKED, 1, &[0; 4])],
            &[begins, (HEADERS, 0, 1, &long), (CONTINUED, 0, 1, &[0])],
        ];
        for frames in bad {
            let Err(error) = after(frames).await else {
                panic!("{frames:?} was taken");
            };
            assert_eq!(error.kind(), ErrorKind::InvalidData, "{frames:?}");
        }
        let (mut connection, mut far) = connection();
        far.write_all(&[0, 0x40, 1, SETTINGS, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let failed = std::future::poll_fn(|cx| connection.poll(cx)).await;
        assert!(failed.is_err());
    }

    /// The server's limits on requests at once, on what they carry and on its
    /// table are kept.
    #[tokio::test]
    async fn the_limits_of_the_server_are_kept() {
        let (mut connection, mut far) = connection();
        assert_eq!(connection.room(300), 100);
        assert_eq!(connection.room(1000), 65);
        let first = connection.headers_of(300);
        let second = connection.headers_of(300);
        assert!(first.len() > 70 && second.len() < 16, "{}", second.len());
        // No table, two requests at once, and 500 bytes for each.
        let settings = [0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 2, 0, 4, 0, 0, 1, 244];
        let mut written = Vec::new();
        frame(&mut written, SETTINGS, 0, 0, &settings);
        frame(&mut written, PING, 0, 0, b"12345678");
        far.write_all(&written).await.unwrap();
        std::future::poll_fn(|cx| {
            assert!(connection.poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!([connection.room(500), connection.room(501)], [2, 0]);
        let third = connection.headers_of(300);
        assert_eq!(third.first(), Some(&0x20));
        assert!(third.len() > 70 && connection.headers_of(300).len() > 70);
        let number = connection.ask(b"question");
        assert_eq!(connection.room(500), 1);
        connection.forget(number);
        assert_eq!(connection.room(500), 2);
        let mut read = vec![0; 200];
        let length = far.read(&mut read).await.unwrap();
        let answered = [&[0, 0, 8, PING, LAST, 0, 0, 0, 0][..], b"12345678"].concat();
        let has = read[..length].windows(answered.len());
        assert!(has.into_iter().any(|each| each == answered));
    }

    #[tokio::test]
    async fn random_and_changed_input_never_panics() {
        let mut good = Vec::new();
        frame(&mut good, SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 100]);
        frame(&mut good, HEADERS, 0, 1, &[0x48, 0x82, 0x64]);
        frame(&mut good, CONTINUED, COMPLETE, 1, &[0x02]);
        frame(&mut good, DATA, LAST | PADDED, 1, &[1, 2, 3, 0]);
        frame(&mut good, LEAVE, 0, 0, &[0; 8]);
        let mut seed = 7_u64;
        let mut random = || {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            seed >> 33
        };
        for round in 0..4000 {
            let mut input = good.clone();
            for _ in 0..round % 5 {
                let at = usize::try_from(random()).unwrap() % input.len();
                input[at] = u8::try_from(random() % 256).unwrap();
            }
            input.truncate(usize::try_from(random()).unwrap() % (input.len() + 1));
            let (mut connection, mut far) = connection();
            connection.ask(b"one");
            far.write_all(&input).await.unwrap();
            drop(far);
            while std::future::poll_fn(|cx| connection.poll(cx)).await.is_ok() {}
            let _ = (decoded(&input), unpacked(&input));
        }
    }
}
