//! smux, version 2, as much of it as one stream takes.
//!
//! It follows xtaci's smux, which carries several streams over one connection.
//! A frame has a header of 8 bytes, little-endian: the version, the command,
//! the length of the data and the number of the stream. Each side says how
//! much it has read of a stream and how much it has room for, and the other
//! sends no more than that.

use std::io::{Error, ErrorKind, Result};

const VERSION: u8 = 2;
const HEADER: usize = 8;

const OPEN: u8 = 0;
const END: u8 = 1;
const DATA: u8 = 2;
const NOTHING: u8 = 3;
const UPDATE: u8 = 4;

/// The number of the stream: the first a client gives out.
const STREAM: u32 = 3;

/// How much each side has room for before it says so.
pub(crate) const FIRST_ROOM: u32 = 262_144;

/// One stream, from the client's side.
pub(crate) struct Stream {
    /// How much was sent, and how much of it the server says it has read and
    /// has room for. These counts start again at zero after the largest.
    sent: u32,
    read_there: u32,
    their_room: u32,
    /// How much this side has room for.
    own_room: u32,
    /// How much came, how much of it was taken on, and how much of that the
    /// server was told.
    came: u32,
    taken: u32,
    told: u32,
    /// A frame that has not come whole.
    part: Vec<u8>,
    ended: bool,
}

impl Stream {
    /// Opens the stream, with room for `room` bytes that are not taken on.
    /// Returns it with the frames that do.
    pub(crate) fn open(room: u32) -> (Self, Vec<u8>) {
        let stream = Self {
            sent: 0,
            read_there: 0,
            their_room: FIRST_ROOM,
            own_room: room.max(FIRST_ROOM),
            came: 0,
            taken: 0,
            told: 0,
            part: Vec::new(),
            ended: false,
        };
        let mut frames = frame(OPEN, STREAM, &[]);
        if stream.own_room > FIRST_ROOM {
            frames.extend(stream.update());
        }
        (stream, frames)
    }

    /// Returns the frame that says how much was taken on and how much there is
    /// room for.
    fn update(&self) -> Vec<u8> {
        let [taken, room] = [self.taken, self.own_room].map(u32::to_le_bytes);
        frame(UPDATE, STREAM, &[taken, room].concat())
    }

    /// Returns how much may be sent.
    pub(crate) fn room(&self) -> usize {
        let on_the_way = self.sent.wrapping_sub(self.read_there);
        usize::try_from(self.their_room.saturating_sub(on_the_way)).unwrap_or(usize::MAX)
    }

    /// Returns the frame that sends `data`, which has to fit in one and in
    /// the server's room.
    pub(crate) fn data(&mut self, data: &[u8]) -> Vec<u8> {
        let length = u32::try_from(data.len()).unwrap_or(0);
        self.sent = self.sent.wrapping_add(length);
        frame(DATA, STREAM, data)
    }

    /// Returns the frame that ends this side of the stream.
    pub(crate) fn end() -> Vec<u8> {
        frame(END, STREAM, &[])
    }

    /// Returns a frame that only shows that the client is there.
    pub(crate) fn nothing() -> Vec<u8> {
        frame(NOTHING, 0, &[])
    }

    /// Returns whether the server has ended the stream.
    pub(crate) fn has_ended(&self) -> bool {
        self.ended
    }

    /// Notes that `length` bytes were taken on. Returns the frame that tells
    /// the server, once enough were.
    pub(crate) fn taken(&mut self, length: usize) -> Option<Vec<u8>> {
        self.taken = self
            .taken
            .wrapping_add(u32::try_from(length).unwrap_or(u32::MAX));
        if self.taken.wrapping_sub(self.told) < self.own_room / 4 {
            return None;
        }
        self.told = self.taken;
        Some(self.update())
    }

    /// Takes in `bytes`, and adds what they carry of the stream to `data`.
    ///
    /// # Errors
    ///
    /// Fails if they are not frames of the protocol, or carry more than there
    /// is room for.
    pub(crate) fn input(&mut self, bytes: &[u8], data: &mut impl Extend<u8>) -> Result<()> {
        self.part.extend_from_slice(bytes);
        let mut rest = self.part.as_slice();
        while let Some((command, stream, body, after)) = first(rest)? {
            rest = after;
            match command {
                DATA if stream == STREAM && !self.ended => {
                    let length = u32::try_from(body.len()).map_err(|_| malformed())?;
                    self.came = self.came.wrapping_add(length);
                    if self.came.wrapping_sub(self.taken) > self.own_room {
                        return Err(malformed());
                    }
                    data.extend(body.iter().copied());
                }
                UPDATE if stream == STREAM => {
                    let (read, room) = body.split_first_chunk().ok_or_else(malformed)?;
                    let room = room.first_chunk().ok_or_else(malformed)?;
                    let read = u32::from_le_bytes(*read);
                    // More than was sent cannot have been read.
                    if self.sent.wrapping_sub(read) > self.sent.wrapping_sub(self.read_there) {
                        return Err(malformed());
                    }
                    self.read_there = read;
                    self.their_room = u32::from_le_bytes(*room);
                }
                END if stream == STREAM => self.ended = true,
                // The server opens no stream, and one it names is not known.
                _ => {}
            }
        }
        let left = rest.len();
        self.part.drain(..self.part.len().saturating_sub(left));
        Ok(())
    }
}

/// A frame's command, stream and data, with what follows the frame.
type Frame<'a> = (u8, u32, &'a [u8], &'a [u8]);

/// Reads the first frame of `bytes`, if it has come whole.
fn first(bytes: &[u8]) -> Result<Option<Frame<'_>>> {
    let Some((header, rest)) = bytes.split_first_chunk::<HEADER>() else {
        return Ok(None);
    };
    let [version, command, low, high, stream @ ..] = *header;
    let length = u16::from_le_bytes([low, high]);
    let fits = match command {
        OPEN | END | NOTHING => length == 0,
        DATA => true,
        UPDATE => length == 8,
        _ => false,
    };
    if version != VERSION || !fits {
        return Err(malformed());
    }
    Ok(rest
        .split_at_checked(length.into())
        .map(|(body, after)| (command, u32::from_le_bytes(stream), body, after)))
}

fn frame(command: u8, stream: u32, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len()).unwrap_or(0);
    let mut frame = Vec::with_capacity(HEADER.saturating_add(data.len()));
    frame.extend([VERSION, command]);
    frame.extend(length.to_le_bytes());
    frame.extend(stream.to_le_bytes());
    frame.extend(data);
    frame
}

fn malformed() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "what came through the tunnel is not of its protocol",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_have_the_form_of_the_protocol() {
        let (mut stream, open) = Stream::open(FIRST_ROOM);
        assert_eq!(open, [2, 0, 0, 0, 3, 0, 0, 0]);
        assert_eq!(stream.data(b"abc"), b"\x02\x02\x03\x00\x03\0\0\0abc");
        assert_eq!(Stream::end(), [2, 1, 0, 0, 3, 0, 0, 0]);
        assert_eq!(Stream::nothing(), [2, 3, 0, 0, 0, 0, 0, 0]);
        assert_eq!(stream.taken(65_535), None);
        assert_eq!(
            stream.taken(1).unwrap(),
            [2, 4, 8, 0, 3, 0, 0, 0, 0, 0, 1, 0, 0, 0, 4, 0]
        );
    }

    #[test]
    fn more_room_is_announced_at_once() {
        let (mut stream, frames) = Stream::open(0x10_0000);
        let (open, update) = frames.split_at(8);
        assert_eq!(open, [2, 0, 0, 0, 3, 0, 0, 0]);
        assert_eq!(update, [2, 4, 8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0]);
        let mut data = Vec::new();
        for _ in 0..16 {
            let full = frame(DATA, STREAM, &vec![0; 0xffff]);
            stream.input(&full, &mut data).unwrap();
        }
        let full = frame(DATA, STREAM, &[0; 17]);
        assert!(stream.input(&full, &mut data).is_err());
    }

    #[test]
    fn data_is_taken_in_however_it_is_cut() {
        let mut bytes = frame(DATA, STREAM, b"one ");
        bytes.extend(frame(NOTHING, 0, &[]));
        bytes.extend(frame(DATA, 5, b"another stream's"));
        bytes.extend(frame(DATA, STREAM, b"two"));
        bytes.extend(frame(END, STREAM, &[]));
        for size in 1..bytes.len() {
            let (mut stream, _) = Stream::open(FIRST_ROOM);
            let mut data = Vec::new();
            for part in bytes.chunks(size) {
                assert!(!stream.has_ended());
                stream.input(part, &mut data).unwrap();
            }
            assert_eq!(data, b"one two");
            assert!(stream.has_ended() && stream.part.is_empty());
        }
    }

    #[test]
    fn no_more_is_sent_than_there_is_room_for() {
        let (mut stream, _) = Stream::open(FIRST_ROOM);
        // Close to where the counts start again.
        (stream.sent, stream.read_there) = (u32::MAX - 99, u32::MAX - 99);
        assert_eq!(stream.room(), 262_144);
        stream.data(&[0; 1_000]);
        assert_eq!(stream.room(), 261_144);
        let told = |read: u32, room: u32| {
            let body = [read.to_le_bytes(), room.to_le_bytes()].concat();
            frame(UPDATE, STREAM, &body)
        };
        let mut none = Vec::new();
        stream.input(&told(500, 1_000), &mut none).unwrap();
        assert_eq!(stream.room(), 600);
        stream.input(&told(900, 0), &mut none).unwrap();
        assert_eq!(stream.room(), 0);
        // More than was sent, and less than was said before.
        for read in [901, 899, u32::MAX] {
            assert!(stream.input(&told(read, 9), &mut none).is_err());
            stream.part.clear();
        }
    }

    #[test]
    fn what_is_not_of_the_protocol_or_too_much_fails() {
        for bad in [
            [1, 2, 0, 0, 3, 0, 0, 0],
            [2, 5, 0, 0, 3, 0, 0, 0],
            [2, 0, 1, 0, 3, 0, 0, 0],
            [2, 1, 1, 0, 3, 0, 0, 0],
            [2, 3, 0, 1, 3, 0, 0, 0],
            [2, 4, 7, 0, 3, 0, 0, 0],
        ] {
            let (mut stream, _) = Stream::open(FIRST_ROOM);
            let failed = stream.input(&bad, &mut Vec::new()).unwrap_err();
            assert_eq!(failed.kind(), ErrorKind::InvalidData, "{bad:?}");
        }
        let (mut stream, _) = Stream::open(FIRST_ROOM);
        let full = frame(DATA, STREAM, &vec![0; 0xffff]);
        let mut data = Vec::new();
        for _ in 0..4 {
            stream.input(&full, &mut data).unwrap();
        }
        assert!(stream.input(&full, &mut data).is_err());
        assert!(data.len() <= 262_144);
    }
}
