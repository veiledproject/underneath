//! SCTP (RFC 9260), as far as a data channel needs it: one association over
//! DTLS, and one stream of messages that all arrive, in order.
//!
//! Both sides open the association at once, as browsers do, or either alone.
//! What is lost is found as QUIC finds it (RFC 9002), by the order in which
//! things were sent, so that something sent again and lost again is found as
//! well, and the last of what is sent goes again early if nothing answers it,
//! since nothing follows that would show it as lost. Partial reliability, interleaved messages, several addresses and
//! resetting a stream are not offered to the other side.
//!
//! Nothing here reads a clock or sends. Whatever the other side sends, what is
//! kept of it is limited, and a fault in it ends the association.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Error, ErrorKind, Result};
use std::time::{Duration, Instant};

use super::crc32c::crc32c;

/// The port of both sides, as WebRTC has it.
const PORT: u16 = 5000;

const DATA: u8 = 0;
const INIT: u8 = 1;
const INIT_ACK: u8 = 2;
const SACK: u8 = 3;
const HEARTBEAT: u8 = 4;
const HEARTBEAT_ACK: u8 = 5;
const ABORT: u8 = 6;
const SHUTDOWN: u8 = 7;
const SHUTDOWN_ACK: u8 = 8;
const ERROR: u8 = 9;
const COOKIE_ECHO: u8 = 10;
const COOKIE_ACK: u8 = 11;
const SHUTDOWN_COMPLETE: u8 = 14;
const RECONFIG: u8 = 130;

/// The flags of data: the end and the beginning of a message, and that it is
/// to be acknowledged at once.
const ENDS: u8 = 1;
const BEGINS: u8 = 2;
const AT_ONCE: u8 = 8;

/// The parameters of `INIT` and its answer.
const STATE_COOKIE: u16 = 7;
const UNRECOGNIZED: u16 = 8;

/// The header of a packet, and what surrounds the data of one chunk.
const HEADER: usize = 12;
const DATA_HEADER: usize = 16;

/// What a packet has beside one message.
pub(super) const AROUND: usize = HEADER + DATA_HEADER;

/// How much of what came may be kept: until a message is whole or what is
/// missing before it has come, and in how many pieces.
const MOST_RECEIVED: usize = 0x10_0000;
const MOST_EARLY: u32 = 8192;

/// The longest message.
const LONGEST: usize = 0x4_0000;

/// The longest cookie the other side may give, which goes back to it in one
/// packet.
const LONGEST_COOKIE: usize = 1024;

/// How many answers may wait to be sent. More are lost, as on the way.
const MOST_ANSWERS: usize = 8;

/// How long an acknowledgement waits for a second packet.
const GROUPED: Duration = Duration::from_millis(20);

/// The wait for an answer: the first, and the least and the most. The other
/// side may hold its acknowledgement back for a fifth of a second.
const FIRST_WAIT: Duration = Duration::from_millis(500);
const SHORTEST_WAIT: Duration = Duration::from_millis(300);
const LONGEST_WAIT: Duration = Duration::from_secs(5);

/// How many later ones have to arrive for something to be taken as lost.
const PASSED: u64 = 3;

/// One in how many may be lost in a round trip before less is sent, as BBR has
/// it. Few are lost on a way that is not full: a burst does not fit in the other
/// side's socket, or the way loses some of everything. Whoever sends keeps
/// what is on the way near to what arrives, so a full way is noticed there.
const BORNE: usize = 50;

/// By which part of itself the window grows in a round trip, once it was full.
const GROWTH: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Before this side opens the association.
    Closed,
    /// `INIT` was sent.
    Asked,
    /// The other side's cookie was sent back.
    Echoed,
    Open,
    Ended,
}

/// What the other side said of itself in `INIT` or its answer.
struct Theirs {
    tag: u32,
    room: usize,
    /// The number of its first piece of data.
    first: u32,
    /// The parameters it wants to hear of that are not known here.
    unknown: Vec<u8>,
}

/// A message sent, or to be sent, or a piece of one.
struct Sent {
    flags: u8,
    kind: u32,
    order: u16,
    data: Vec<u8>,
    /// When it was last sent, and as which sending of all.
    at: Option<Instant>,
    number: u64,
    again: bool,
    lost: bool,
    arrived: bool,
}

/// A piece of a message that came.
struct Piece {
    flags: u8,
    stream: u16,
    kind: u32,
    data: Vec<u8>,
}

/// A message that came: its kind, which is the payload protocol identifier,
/// and its data.
pub(super) type Message = (u32, Vec<u8>);

#[expect(
    clippy::struct_excessive_bools,
    reason = "each is something to send, not one state among others"
)]
pub(super) struct Sctp {
    state: State,
    /// The one stream that is used, and the longest packet.
    stream: u16,
    longest: usize,
    /// What each side's packets carry, so that they are known to be for it.
    tag: u32,
    their_tag: u32,
    /// The number of the first message.
    first: u32,
    cookie: [u8; 32],
    their_cookie: Vec<u8>,
    /// What the other side's `INIT` said, and whether it is to be answered.
    offered: Option<Theirs>,
    answers_init: bool,
    /// Whether `INIT` or the cookie is to be sent, when again, and how long
    /// that waits.
    starts: bool,
    start_due: Option<Instant>,
    start_wait: Duration,
    /// Whole chunks that answer something.
    answers: VecDeque<Vec<u8>>,

    /// What has not arrived, in order. The first `sent` were sent.
    messages: VecDeque<Sent>,
    sent: usize,
    /// The number of the next message, and its order in the stream.
    next: u32,
    order: u16,
    /// How many were sent so far, sent again included, and the last of those
    /// that is known to have arrived.
    sendings: u64,
    latest: Option<u64>,
    lost: usize,
    /// How many bytes are on the way, and how many have not arrived.
    on_the_way: usize,
    not_arrived: usize,
    their_room: usize,
    /// How much may be on the way, up to where that grows fast, and how much
    /// arrived since it last grew slowly.
    window: usize,
    threshold: usize,
    grown: usize,
    /// A loss among the sendings before this one was answered already.
    answered_loss: u64,
    /// The first sending of this round trip, and how many were lost in it.
    round: u64,
    lost_in_round: usize,
    /// One lost message may go though the way is full.
    goes_at_once: bool,
    /// The time there and back, how much it varies, and the least.
    round_trip: Option<(Duration, Duration)>,
    quickest: Duration,
    /// How often in a row nothing was heard in time.
    silences: u32,
    /// Whether the last message was sent again to find out what is lost.
    probed: bool,
    silence_due: Option<Instant>,
    loss_due: Option<Instant>,

    /// The number of the last piece that came in order, and how many did.
    came: u32,
    count: u64,
    /// Those after one that is missing, by their count.
    early: BTreeMap<u64, Piece>,
    early_bytes: usize,
    message: Option<Piece>,
    received: VecDeque<Message>,
    /// Those that came twice.
    twice: Vec<u32>,
    /// How many packets wait for an acknowledgement, and until when.
    unacknowledged: u32,
    acknowledges: bool,
    acknowledge_due: Option<Instant>,
}

/// Returns how far `later` is after `earlier`, if it is not before it. Numbers
/// start again at zero after the largest.
fn since(later: u32, earlier: u32) -> Option<u32> {
    let far = later.wrapping_sub(earlier);
    (far <= u32::MAX / 2).then_some(far)
}

fn ended() -> Error {
    Error::new(ErrorKind::ConnectionReset, "the volunteer has gone")
}

/// Takes `N` bytes off the front of `data`.
fn take<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
    let (first, rest) = data.split_first_chunk()?;
    *data = rest;
    Some(*first)
}

fn take_u16(data: &mut &[u8]) -> Option<u16> {
    take(data).map(u16::from_be_bytes)
}

fn take_u32(data: &mut &[u8]) -> Option<u32> {
    take(data).map(u32::from_be_bytes)
}

/// Takes one chunk or parameter off the front of `data`, whose first two bytes
/// are what it is and whose next two its length.
fn take_part<'a>(data: &mut &'a [u8]) -> Option<([u8; 2], &'a [u8])> {
    let what = take::<2>(data)?;
    let length = usize::from(take_u16(data)?).checked_sub(4)?;
    let part = data.get(..length)?;
    // The last may go without its padding.
    let padded = length.next_multiple_of(4).min(data.len());
    *data = data.get(padded..)?;
    Some((what, part))
}

/// Adds a chunk or parameter to `packet`.
fn add(packet: &mut Vec<u8>, what: [u8; 2], parts: &[&[u8]]) {
    let length = parts.iter().map(|part| part.len()).sum::<usize>();
    let whole = u16::try_from(length.saturating_add(4)).unwrap_or(u16::MAX);
    packet.extend(what);
    packet.extend(whole.to_be_bytes());
    for part in parts {
        packet.extend_from_slice(part);
    }
    packet.resize(packet.len().next_multiple_of(4), 0);
}

fn begun(tag: u32) -> Vec<u8> {
    let mut packet = Vec::with_capacity(1200);
    packet.extend(PORT.to_be_bytes());
    packet.extend(PORT.to_be_bytes());
    packet.extend(tag.to_be_bytes());
    packet.extend([0; 4]);
    packet
}

fn whole(mut packet: Vec<u8>) -> Vec<u8> {
    let sum = crc32c(&[&packet]).to_le_bytes();
    if let Some(place) = packet.get_mut(8..HEADER) {
        place.copy_from_slice(&sum);
    }
    packet
}

impl Theirs {
    /// Reads the body of `INIT` or its answer, and the cookie of the latter.
    fn read(mut body: &[u8]) -> Option<(Self, &[u8])> {
        let (tag, room) = (take_u32(&mut body)?, take_u32(&mut body)?);
        let (out, into) = (take_u16(&mut body)?, take_u16(&mut body)?);
        let first = take_u32(&mut body)?;
        if tag == 0 || out == 0 || into == 0 {
            return None;
        }
        let (mut cookie, mut unknown) = (&[][..], Vec::new());
        while !body.is_empty() {
            let (what, value) = take_part(&mut body)?;
            match u16::from_be_bytes(what) {
                STATE_COOKIE => cookie = value,
                // The two highest bits say whether to go on past what is not
                // known, and whether to tell.
                kind if kind & 0x4000 != 0 => {
                    if unknown.len().saturating_add(value.len()) < LONGEST_COOKIE / 2 {
                        add(&mut unknown, what, &[value]);
                    }
                    if kind & 0x8000 == 0 {
                        break;
                    }
                }
                // Those of addresses and of what it can do beside this are
                // known, and change nothing.
                _ => {}
            }
        }
        let theirs = Self {
            tag,
            room: usize::try_from(room).unwrap_or(usize::MAX),
            first,
            unknown,
        };
        Some((theirs, cookie))
    }
}

impl Sctp {
    /// Returns an association whose messages go on `stream`, in packets of at
    /// most `longest` bytes.
    pub(super) fn new(stream: u16, longest: usize) -> Result<Self> {
        let mut random = [0; 40];
        aws_lc_rs::rand::fill(&mut random).map_err(Error::other)?;
        let mut rest = &random[..];
        // No tag is zero.
        let tag = take_u32(&mut rest).unwrap_or(1).max(1);
        let first = take_u32(&mut rest).unwrap_or_default();
        Ok(Self {
            state: State::Closed,
            stream,
            longest,
            tag,
            their_tag: 0,
            first,
            cookie: take(&mut rest).unwrap_or_default(),
            their_cookie: Vec::new(),
            offered: None,
            answers_init: false,
            starts: false,
            start_due: None,
            start_wait: FIRST_WAIT,
            answers: VecDeque::new(),
            messages: VecDeque::new(),
            sent: 0,
            next: first,
            order: 0,
            sendings: 0,
            latest: None,
            lost: 0,
            on_the_way: 0,
            not_arrived: 0,
            their_room: 0,
            window: longest.saturating_mul(10),
            threshold: usize::MAX,
            grown: 0,
            answered_loss: 0,
            round: 0,
            lost_in_round: 0,
            goes_at_once: false,
            round_trip: None,
            quickest: Duration::MAX,
            silences: 0,
            probed: false,
            silence_due: None,
            loss_due: None,
            came: 0,
            count: 0,
            early: BTreeMap::new(),
            early_bytes: 0,
            message: None,
            received: VecDeque::new(),
            twice: Vec::new(),
            unacknowledged: 0,
            acknowledges: false,
            acknowledge_due: None,
        })
    }

    /// Asks the other side for the association.
    pub(super) fn open(&mut self) {
        if self.state == State::Closed {
            self.state = State::Asked;
            self.starts = true;
        }
    }

    /// Returns whether messages can be sent. The first go with the cookie.
    pub(super) fn is_open(&self) -> bool {
        matches!(self.state, State::Echoed | State::Open)
    }

    /// Returns how much was sent and has not arrived.
    pub(super) fn not_arrived(&self) -> usize {
        self.not_arrived
    }

    /// Returns the next message that came.
    pub(super) fn received(&mut self) -> Option<Message> {
        self.received.pop_front()
    }

    /// Sends a message, in pieces if it does not fit in one packet.
    ///
    /// # Errors
    ///
    /// Fails if it is empty or too long, or if the association is not open.
    pub(super) fn send(&mut self, kind: u32, message: &[u8]) -> Result<()> {
        if !self.is_open() {
            return Err(ErrorKind::NotConnected.into());
        }
        if message.is_empty() || message.len() > LONGEST {
            return Err(ErrorKind::InvalidInput.into());
        }
        let most = self.longest.saturating_sub(AROUND).max(1);
        let mut flags = BEGINS;
        for piece in message.chunks(most) {
            self.not_arrived = self.not_arrived.saturating_add(piece.len());
            self.messages.push_back(Sent {
                flags,
                kind,
                order: self.order,
                data: piece.to_vec(),
                at: None,
                number: 0,
                again: false,
                lost: false,
                arrived: false,
            });
            self.next = self.next.wrapping_add(1);
            flags = 0;
        }
        if let Some(last) = self.messages.back_mut() {
            last.flags |= ENDS;
        }
        self.order = self.order.wrapping_add(1);
        Ok(())
    }

    /// When [`Sctp::tick`] is to be called at the latest.
    pub(super) fn due(&self) -> Option<Instant> {
        [
            self.start_due,
            self.silence_due,
            self.loss_due,
            self.acknowledge_due,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Does what the time asks for.
    pub(super) fn tick(&mut self, now: Instant) {
        let is_over = |due: Option<Instant>| due.is_some_and(|due| due <= now);
        if is_over(self.start_due) {
            self.start_due = None;
            self.start_wait = self.start_wait.saturating_mul(2).min(LONGEST_WAIT);
            self.starts = true;
            // What went with the cookie goes with it again.
            self.lose_all();
        }
        if is_over(self.acknowledge_due) {
            self.acknowledge_due = None;
            self.acknowledges = true;
        }
        if is_over(self.loss_due) {
            self.find_lost(now);
        }
        if is_over(self.silence_due) && self.probes() {
            self.silence_due = None;
        } else if is_over(self.silence_due) {
            self.silence_due = None;
            if self.silences == 0 {
                self.threshold = self.lowered();
            } else {
                // The other side may have dropped what it said had come.
                self.doubt_all();
            }
            self.silences = self.silences.saturating_add(1);
            self.lose_all();
            self.window = self.longest;
            self.grown = 0;
            self.answered_loss = self.sendings;
        }
    }

    /// Takes in a packet.
    ///
    /// # Errors
    ///
    /// Fails if the association has ended, or if the packet breaks the
    /// protocol. One that is not of this association is ignored.
    pub(super) fn input(&mut self, packet: &[u8], now: Instant) -> Result<()> {
        if self.state == State::Ended {
            return Err(ended());
        }
        let result = self.take_packet(packet, now);
        if result.is_err() {
            self.state = State::Ended;
        }
        result
    }

    fn take_packet(&mut self, packet: &[u8], now: Instant) -> Result<()> {
        let Some((header, mut chunks)) = packet.split_first_chunk::<HEADER>() else {
            return Ok(());
        };
        let [a, b, c, d, t0, t1, t2, t3, s0, s1, s2, s3] = *header;
        let sum = crc32c(&[&[a, b, c, d, t0, t1, t2, t3, 0, 0, 0, 0], chunks]);
        if [s0, s1, s2, s3] != sum.to_le_bytes() {
            return Ok(());
        }
        let tag = u32::from_be_bytes([t0, t1, t2, t3]);
        let mut has_data = false;
        while !chunks.is_empty() {
            let Some(([kind, flags], body)) = take_part(&mut chunks) else {
                break;
            };
            // Whoever opens the association knows no tag yet, and whoever ends
            // it may know its own alone.
            let is_ours = match kind {
                INIT => tag == 0,
                ABORT | SHUTDOWN_COMPLETE if flags & 1 != 0 => {
                    tag == self.their_tag && self.their_tag != 0
                }
                _ => tag == self.tag,
            };
            if !is_ours {
                return Ok(());
            }
            match kind {
                INIT => {
                    self.take_init(body);
                    // It is alone in its packet.
                    return Ok(());
                }
                INIT_ACK => self.take_init_ack(body)?,
                COOKIE_ECHO => self.take_cookie(body, now),
                COOKIE_ACK => {
                    if self.state == State::Echoed {
                        self.is_opened(now);
                    }
                }
                DATA => {
                    if !self.is_heard(now) {
                        return Ok(());
                    }
                    self.take_data(flags, body)?;
                    has_data = true;
                }
                SACK => {
                    if !self.is_heard(now) {
                        return Ok(());
                    }
                    self.take_sack(body, now);
                }
                HEARTBEAT => self.answer([HEARTBEAT_ACK, 0], body),
                ABORT | SHUTDOWN | SHUTDOWN_ACK | SHUTDOWN_COMPLETE => return Err(ended()),
                RECONFIG if self.is_reset(body) => return Err(ended()),
                HEARTBEAT_ACK | ERROR => {}
                // The highest bit says whether to go on past what is not
                // known.
                kind if kind & 0x80 == 0 => break,
                _ => {}
            }
        }
        if has_data {
            self.unacknowledged = self.unacknowledged.saturating_add(1);
            if self.unacknowledged >= 2 {
                self.acknowledges = true;
            } else if self.acknowledge_due.is_none() {
                self.acknowledge_due = now.checked_add(GROUPED);
            }
        }
        Ok(())
    }

    /// Returns whether data and acknowledgements are taken. The other side
    /// sends them once it has the cookie, whose own answer may be lost.
    fn is_heard(&mut self, now: Instant) -> bool {
        if self.state == State::Echoed {
            self.is_opened(now);
        }
        self.state == State::Open
    }

    fn is_opened(&mut self, now: Instant) {
        self.state = State::Open;
        self.starts = false;
        self.start_due = None;
        self.their_cookie = Vec::new();
        if self.on_the_way > 0 && self.silence_due.is_none() {
            self.silence_due = now.checked_add(self.wait());
        }
    }

    fn know(&mut self, theirs: &Theirs) {
        self.their_tag = theirs.tag;
        self.their_room = theirs.room;
        self.came = theirs.first.wrapping_sub(1);
    }

    fn take_init(&mut self, body: &[u8]) {
        let Some((theirs, _)) = Theirs::read(body) else {
            return;
        };
        // It is the same association, whose answer was lost, or it is none.
        let is_known = self.their_tag == 0 || self.their_tag == theirs.tag;
        if is_known {
            self.offered = Some(theirs);
            self.answers_init = true;
        }
    }

    fn take_init_ack(&mut self, body: &[u8]) -> Result<()> {
        if self.state != State::Asked {
            return Ok(());
        }
        let Some((theirs, cookie)) = Theirs::read(body) else {
            return Err(ended());
        };
        if cookie.is_empty() || cookie.len() > LONGEST_COOKIE {
            return Err(ended());
        }
        self.know(&theirs);
        self.their_cookie = cookie.to_vec();
        self.state = State::Echoed;
        self.starts = true;
        self.start_due = None;
        self.start_wait = FIRST_WAIT;
        Ok(())
    }

    fn take_cookie(&mut self, body: &[u8], now: Instant) {
        if body != self.cookie {
            return;
        }
        if self.state != State::Open {
            let Some(theirs) = self.offered.take() else {
                return;
            };
            if self.state != State::Echoed || self.their_tag != theirs.tag {
                self.know(&theirs);
            }
            self.is_opened(now);
        }
        self.answer([COOKIE_ACK, 0], &[]);
    }

    fn answer(&mut self, what: [u8; 2], body: &[u8]) {
        let fits = body.len() <= self.longest.saturating_sub(HEADER.saturating_add(4));
        if self.answers.len() < MOST_ANSWERS && fits {
            let mut chunk = Vec::new();
            add(&mut chunk, what, &[body]);
            self.answers.push_back(chunk);
        }
    }

    /// Returns whether the other side ends the stream (RFC 6525).
    fn is_reset(&self, mut body: &[u8]) -> bool {
        while let Some((what, mut value)) = take_part(&mut body) {
            // A request to reset what it sends on: three numbers, and then the
            // streams, or none for all.
            if u16::from_be_bytes(what) == 13 && take::<12>(&mut value).is_some() {
                let (streams, _) = value.as_chunks();
                let mut streams = streams.iter().copied().map(u16::from_be_bytes);
                if value.is_empty() || streams.any(|stream| stream == self.stream) {
                    return true;
                }
            }
        }
        false
    }

    fn take_data(&mut self, flags: u8, mut body: &[u8]) -> Result<()> {
        let header = (|| {
            let number = take_u32(&mut body)?;
            let (stream, _) = (take_u16(&mut body)?, take_u16(&mut body)?);
            Some((number, stream, take_u32(&mut body)?))
        })();
        let Some((number, stream, kind)) = header else {
            return Err(ended());
        };
        // No message is empty.
        if body.is_empty() {
            return Err(ended());
        }
        if flags & AT_ONCE != 0 || !self.early.is_empty() {
            self.acknowledges = true;
        }
        let far = since(number, self.came).unwrap_or(0);
        let place = self.count.saturating_add(far.into());
        if far == 0 || self.early.contains_key(&place) {
            self.acknowledges = true;
            if self.twice.len() < 16 {
                self.twice.push(number);
            }
            return Ok(());
        }
        let piece = Piece {
            flags,
            stream,
            kind,
            data: body.to_vec(),
        };
        if far > 1 {
            self.acknowledges = true;
            // It comes again if there is no room for it now.
            if far <= MOST_EARLY && body.len() <= self.room() {
                self.early_bytes = self.early_bytes.saturating_add(body.len());
                self.early.insert(place, piece);
            }
            return Ok(());
        }
        self.take_piece(piece)?;
        while let Some(next) = self.early.first_entry()
            && *next.key() == self.count.saturating_add(1)
        {
            let piece = next.remove();
            self.early_bytes = self.early_bytes.saturating_sub(piece.data.len());
            self.take_piece(piece)?;
        }
        Ok(())
    }

    /// Takes the next piece in order.
    fn take_piece(&mut self, piece: Piece) -> Result<()> {
        self.came = self.came.wrapping_add(1);
        self.count = self.count.saturating_add(1);
        let flags = piece.flags;
        let message = if flags & BEGINS != 0 {
            if self.message.is_some() {
                return Err(ended());
            }
            piece
        } else {
            let Some(mut message) = self.message.take() else {
                return Err(ended());
            };
            let length = message.data.len().saturating_add(piece.data.len());
            if message.stream != piece.stream || length > LONGEST {
                return Err(ended());
            }
            message.data.extend(piece.data);
            message
        };
        if flags & ENDS == 0 {
            self.message = Some(message);
        } else if message.stream == self.stream {
            self.received.push_back((message.kind, message.data));
        }
        Ok(())
    }

    /// Returns how much more may come.
    fn room(&self) -> usize {
        let begun = self.message.as_ref().map_or(0, |begun| begun.data.len());
        MOST_RECEIVED
            .saturating_sub(self.early_bytes)
            .saturating_sub(begun)
    }

    fn take_sack(&mut self, mut body: &[u8], now: Instant) {
        let header = (|| {
            let (number, room) = (take_u32(&mut body)?, take_u32(&mut body)?);
            let (blocks, _) = (take_u16(&mut body)?, take_u16(&mut body)?);
            Some((number, room, blocks))
        })();
        let Some((number, room, blocks)) = header else {
            return;
        };
        let count = u32::try_from(self.messages.len()).unwrap_or(u32::MAX);
        let first = self.next.wrapping_sub(count);
        let arrived =
            since(number.wrapping_add(1), first).and_then(|far| usize::try_from(far).ok());
        // One that an older one overtook says nothing new, and one of what was
        // never sent says nothing.
        let Some(arrived) = arrived.filter(|arrived| *arrived <= self.sent) else {
            return;
        };
        let was_full = self.on_the_way.saturating_add(self.longest) >= self.window;
        let (before, mut newest) = (self.not_arrived, None);
        for _ in 0..arrived {
            self.arrives(0, now, &mut newest);
            self.messages.pop_front();
            self.sent = self.sent.saturating_sub(1);
        }
        let mut place = 0;
        for _ in 0..blocks {
            let block = (|| Some((take_u16(&mut body)?, take_u16(&mut body)?)))();
            let Some((from, to)) = block else { break };
            let (from, to) = (usize::from(from), usize::from(to));
            // They count from the one before the first that is missing.
            if from <= place || to < from {
                break;
            }
            for message in from.saturating_sub(1)..to.min(self.sent) {
                self.arrives(message, now, &mut newest);
            }
            place = to;
        }
        let bytes = before.saturating_sub(self.not_arrived);
        if bytes > 0 {
            self.silences = 0;
            self.probed = false;
            if let Some((number, at)) = newest
                && self.latest.is_none_or(|latest| latest < number)
            {
                self.latest = Some(number);
                if number >= self.round {
                    self.round = self.sendings;
                    self.lost_in_round = 0;
                }
                if let Some(at) = at {
                    self.took(now.saturating_duration_since(at));
                }
            }
            if was_full && newest.is_some_and(|(number, _)| number >= self.answered_loss) {
                self.grow(bytes);
            }
            self.find_lost(now);
        }
        self.their_room = usize::try_from(room)
            .unwrap_or(usize::MAX)
            .saturating_sub(self.on_the_way);
        if self.sent == 0 {
            self.silence_due = None;
        } else if arrived > 0 {
            self.silence_due = now.checked_add(self.wait());
        }
    }

    /// Notes that the message at `place` has arrived. `newest` is the last
    /// sending known by it to have, with its time if that is sure.
    fn arrives(&mut self, place: usize, now: Instant, newest: &mut Option<(u64, Option<Instant>)>) {
        let Some(message) = self.messages.get_mut(place) else {
            return;
        };
        if message.arrived {
            return;
        }
        message.arrived = true;
        let length = message.data.len();
        self.not_arrived = self.not_arrived.saturating_sub(length);
        if message.lost {
            message.lost = false;
            self.lost = self.lost.saturating_sub(1);
        } else {
            self.on_the_way = self.on_the_way.saturating_sub(length);
        }
        let took = message
            .at
            .map_or(Duration::ZERO, |at| now.saturating_duration_since(at));
        // Sooner than anything arrives, it is the first sending that did.
        let is_last = !message.again || took >= self.quickest;
        if is_last && newest.is_none_or(|(number, _)| number < message.number) {
            *newest = Some((message.number, message.at.filter(|_| !message.again)));
        }
    }

    fn took(&mut self, took: Duration) {
        self.quickest = self.quickest.min(took);
        self.round_trip = Some(match self.round_trip {
            None => (took, eighths(took, 4)),
            Some((usual, varies)) => {
                let off = usual.abs_diff(took);
                (
                    eighths(usual, 7).saturating_add(eighths(took, 1)),
                    eighths(varies, 6).saturating_add(eighths(off, 2)),
                )
            }
        });
    }

    /// Has the last message that has not arrived sent again, once in each
    /// silence. Its answer shows what is lost before it. Returns whether there
    /// is one.
    fn probes(&mut self) -> bool {
        if self.probed || self.silences > 0 || self.state != State::Open {
            return false;
        }
        self.probed = true;
        let mut sent = self.messages.iter_mut().take(self.sent).rev();
        let Some(message) = sent.find(|message| !message.arrived && !message.lost) else {
            return false;
        };
        message.lost = true;
        self.lost = self.lost.saturating_add(1);
        self.on_the_way = self.on_the_way.saturating_sub(message.data.len());
        self.goes_at_once = true;
        true
    }

    /// Returns how long an answer may take.
    fn wait(&self) -> Duration {
        if !self.probed
            && self.silences == 0
            && let Some((usual, varies)) = self.round_trip
        {
            // The other side answers the last at once.
            let more = varies.saturating_mul(4).max(eighths(usual, 4)).max(GROUPED);
            return usual.saturating_add(more).min(LONGEST_WAIT);
        }
        let wait = self.round_trip.map_or(FIRST_WAIT, |(usual, varies)| {
            usual.saturating_add(varies.saturating_mul(4))
        });
        let times = 1_u32.checked_shl(self.silences.min(8)).unwrap_or(1);
        wait.max(SHORTEST_WAIT)
            .saturating_mul(times)
            .min(LONGEST_WAIT)
    }

    fn grow(&mut self, bytes: usize) {
        if self.window < self.threshold {
            self.window = self.window.saturating_add(bytes);
        } else {
            self.grown = self.grown.saturating_add(bytes);
            if self.grown >= self.window {
                self.grown = self.grown.saturating_sub(self.window);
                let more = self.window.checked_div(GROWTH).unwrap_or(0);
                self.window = self.window.saturating_add(more.max(self.longest));
            }
        }
    }

    /// Returns what the window is once the way was full: seven tenths, as with
    /// CUBIC (RFC 9438).
    fn lowered(&self) -> usize {
        let less = self.window.saturating_mul(7).checked_div(10);
        less.unwrap_or(0).max(self.longest.saturating_mul(4))
    }

    /// Finds what is lost: what later sendings have overtaken by number or by
    /// time.
    fn find_lost(&mut self, now: Instant) {
        self.loss_due = None;
        let (Some(latest), Some((usual, _))) = (self.latest, self.round_trip) else {
            return;
        };
        let late = eighths(usual, 9);
        let of = self.on_the_way.checked_div(self.longest).unwrap_or(0);
        let borne = of.checked_div(BORNE).unwrap_or(0).max(1);
        let mut last_lost = None;
        for message in self.messages.iter_mut().take(self.sent) {
            let is_overtaken = !message.arrived && !message.lost && message.number < latest;
            let Some(at) = message.at.filter(|_| is_overtaken) else {
                continue;
            };
            let due = at.checked_add(late).unwrap_or(now);
            if latest.saturating_sub(message.number) < PASSED && due > now {
                self.loss_due = Some(self.loss_due.map_or(due, |other| other.min(due)));
                continue;
            }
            message.lost = true;
            self.lost = self.lost.saturating_add(1);
            self.lost_in_round = self.lost_in_round.saturating_add(1);
            self.on_the_way = self.on_the_way.saturating_sub(message.data.len());
            last_lost = last_lost.max(Some(message.number));
        }
        self.goes_at_once |= last_lost.is_some();
        // All that is lost in one round trip is one sign that the way is full.
        if self.lost_in_round > borne
            && last_lost.is_some_and(|number| number >= self.answered_loss)
        {
            self.answered_loss = self.sendings;
            self.threshold = self.lowered();
            self.window = self.threshold;
            self.grown = 0;
        }
    }

    /// Takes all that is on the way for lost.
    fn lose_all(&mut self) {
        for message in self.messages.iter_mut().take(self.sent) {
            if !message.arrived && !message.lost {
                message.lost = true;
                self.lost = self.lost.saturating_add(1);
            }
        }
        self.on_the_way = 0;
        self.loss_due = None;
    }

    fn doubt_all(&mut self) {
        for message in self.messages.iter_mut().take(self.sent) {
            if message.arrived {
                message.arrived = false;
                message.lost = true;
                self.lost = self.lost.saturating_add(1);
                self.not_arrived = self.not_arrived.saturating_add(message.data.len());
            }
        }
    }

    /// Returns the next packet to send.
    pub(super) fn packet(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.state == State::Ended {
            return None;
        }
        if std::mem::take(&mut self.answers_init)
            && let Some(offered) = &self.offered
        {
            let mut packet = begun(offered.tag);
            let mut more = Vec::new();
            add(&mut more, STATE_COOKIE.to_be_bytes(), &[&self.cookie]);
            if !offered.unknown.is_empty() {
                add(&mut more, UNRECOGNIZED.to_be_bytes(), &[&offered.unknown]);
            }
            self.add_init(&mut packet, INIT_ACK, &more);
            return Some(whole(packet));
        }
        if self.starts && self.state == State::Asked {
            self.start(now);
            let mut packet = begun(0);
            self.add_init(&mut packet, INIT, &[]);
            return Some(whole(packet));
        }
        let mut packet = begun(self.their_tag);
        let echoes = self.starts && self.state == State::Echoed;
        if echoes {
            self.start(now);
            add(&mut packet, [COOKIE_ECHO, 0], &[&self.their_cookie]);
        }
        while let Some(answer) = self.answers.front()
            && packet.len().saturating_add(answer.len()) <= self.longest
        {
            packet.extend(answer);
            self.answers.pop_front();
        }
        if self.acknowledges {
            self.acknowledge(&mut packet);
        }
        // Before the cookie is answered, data goes with it alone.
        if echoes || self.state == State::Open {
            while let Some(place) = self.next_message(packet.len()) {
                // What waits to be acknowledged goes with it, if both fit.
                if self.unacknowledged > 0
                    && self.next_message(packet.len().saturating_add(64)).is_some()
                {
                    self.acknowledge(&mut packet);
                }
                self.add_message(place, &mut packet, now);
            }
        }
        (packet.len() > HEADER).then(|| whole(packet))
    }

    fn start(&mut self, now: Instant) {
        self.starts = false;
        self.start_due = now.checked_add(self.start_wait);
    }

    fn add_init(&self, packet: &mut Vec<u8>, kind: u8, more: &[u8]) {
        let room = u32::try_from(MOST_RECEIVED).unwrap_or(u32::MAX);
        add(
            packet,
            [kind, 0],
            &[
                &self.tag.to_be_bytes(),
                &room.to_be_bytes(),
                // As many streams as there can be, each way.
                &[0xff; 4],
                &self.first.to_be_bytes(),
                more,
            ],
        );
    }

    /// Says what has come.
    fn acknowledge(&mut self, packet: &mut Vec<u8>) {
        self.acknowledges = false;
        self.unacknowledged = 0;
        self.acknowledge_due = None;
        let left = self.longest.saturating_sub(packet.len());
        let most = left.saturating_sub(16) / 4;
        let mut blocks: Vec<(u16, u16)> = Vec::new();
        for place in self.early.keys() {
            let far = place.saturating_sub(self.count);
            let Ok(far) = u16::try_from(far) else { break };
            if let Some((_, to)) = blocks.last_mut()
                && to.checked_add(1) == Some(far)
            {
                *to = far;
            } else if blocks.len() < most {
                blocks.push((far, far));
            } else {
                break;
            }
        }
        let mut twice = std::mem::take(&mut self.twice);
        twice.truncate(most.saturating_sub(blocks.len()));
        let count = |length: usize| u16::try_from(length).unwrap_or(0).to_be_bytes();
        let room = u32::try_from(self.room()).unwrap_or(u32::MAX);
        let mut body = Vec::with_capacity(12);
        body.extend(self.came.to_be_bytes());
        body.extend(room.to_be_bytes());
        body.extend(count(blocks.len()));
        body.extend(count(twice.len()));
        for (from, to) in blocks {
            body.extend(from.to_be_bytes());
            body.extend(to.to_be_bytes());
        }
        for number in twice {
            body.extend(number.to_be_bytes());
        }
        add(packet, [SACK, 0], &[&body]);
    }

    /// Returns the place of the message to send next, if it fits after
    /// `length` bytes of a packet and may go.
    fn next_message(&self, length: usize) -> Option<usize> {
        let place = if self.lost > 0 {
            self.messages.iter().position(|message| message.lost)?
        } else {
            self.sent
        };
        let message = self.messages.get(place)?;
        let size = message.data.len();
        let end = length.saturating_add(DATA_HEADER).saturating_add(size);
        let is_let = self.on_the_way < self.window || (message.lost && self.goes_at_once);
        // One may always be on the way, to find out when there is room again.
        let has_room = message.lost || size <= self.their_room || self.on_the_way == 0;
        (end <= self.longest && is_let && has_room).then_some(place)
    }

    fn add_message(&mut self, place: usize, packet: &mut Vec<u8>, now: Instant) {
        let count = u32::try_from(self.messages.len()).unwrap_or(u32::MAX);
        let first = self.next.wrapping_sub(count);
        let is_last = self.lost <= 1 && place.saturating_add(1) >= self.messages.len();
        let Some(message) = self.messages.get_mut(place) else {
            return;
        };
        let size = message.data.len();
        if message.lost {
            message.lost = false;
            message.again = true;
            self.lost = self.lost.saturating_sub(1);
            self.goes_at_once = false;
        } else {
            self.sent = self.sent.saturating_add(1);
            self.their_room = self.their_room.saturating_sub(size);
        }
        message.at = Some(now);
        message.number = self.sendings;
        self.sendings = self.sendings.saturating_add(1);
        self.on_the_way = self.on_the_way.saturating_add(size);
        let number = first.wrapping_add(u32::try_from(place).unwrap_or(0));
        // The last says so, or its acknowledgement waits for another packet.
        let flags = message.flags | if is_last { AT_ONCE } else { 0 };
        add(
            packet,
            [DATA, flags],
            &[
                &number.to_be_bytes(),
                &self.stream.to_be_bytes(),
                &message.order.to_be_bytes(),
                &message.kind.to_be_bytes(),
                &message.data,
            ],
        );
        // It is the oldest whose time is counted.
        if self.state == State::Open && (place == 0 || self.silence_due.is_none()) {
            self.silence_due = now.checked_add(self.wait());
        }
    }
}

/// Returns `count` eighths of `time`.
fn eighths(time: Duration, count: u32) -> Duration {
    time.saturating_mul(count).checked_div(8).unwrap_or(time)
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests build their inputs by index, and fail on a fault"
)]
mod tests;
