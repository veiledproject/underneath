//! The data channel to a volunteer: messages over SCTP (RFC 8831) over DTLS,
//! for packets that ICE finds a way for.
//!
//! Nothing here reads a clock or sends. DTLS is `dimpl`'s. Once either layer has
//! failed it is not used again.

use std::collections::VecDeque;
use std::io::{Error, ErrorKind, Result};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::{Config, Dtls, DtlsCertificate, Output};

use super::identity::{Identity, fingerprint};
use super::order::Order;
use super::sctp::{self, Sctp};

/// The longest packet that is sent, which every way carries whole.
const PACKET: usize = 1200;

/// The most that DTLS and SCTP add to a message in one packet: a header, the
/// number of the record and a tag, and what is SCTP's.
const AROUND: usize = 13 + 8 + 16 + 1 + sctp::AROUND;

/// The longest message that goes in one packet.
pub(super) const MESSAGE: usize = (PACKET - AROUND) & !3;

/// The kinds of message: the request for a channel and its answer, and bytes.
const REQUEST: u32 = 50;
const BYTES: u32 = 53;

/// How many packets may wait for the socket. More are lost, as on the way.
const MOST_PACKETS: usize = 1024;

/// How long DTLS waits for an answer the first time.
const FIRST_WAIT: Duration = Duration::from_millis(400);

#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a step of its own, not one state among others"
)]
pub(super) struct Channel {
    dtls: Dtls,
    order: Order,
    /// The hash of the volunteer's certificate, and whether it has shown it.
    expected: [u8; 32],
    shown: bool,
    /// Whether DTLS has shaken hands.
    is_secret: bool,
    /// Whether the client opens the connection.
    opens: bool,
    association: Option<Sctp>,
    label: String,
    is_open: bool,
    failed: bool,
    /// Whether the other side opens the channel, as a volunteer has it.
    #[cfg(test)]
    pub(super) listens: bool,
    packets: VecDeque<Vec<u8>>,
    received: Vec<u8>,
    buffer: Vec<u8>,
    due: Option<Instant>,
}

impl Channel {
    /// Begins a channel called `label` with the volunteer whose certificate
    /// has the hash `expected`. The client opens the connection if `opens`.
    pub(super) fn new(
        identity: Identity,
        expected: [u8; 32],
        opens: bool,
        label: String,
        now: Instant,
    ) -> Result<Self> {
        let config = Config::builder()
            .mtu(PACKET)
            // ICE has shown already that the volunteer is where it says.
            .use_server_cookie(false)
            .flight_start_rto(FIRST_WAIT)
            .flight_retries(8)
            .build()
            .map_err(|_| Error::other("the configuration of DTLS is refused"))?;
        let certificate = DtlsCertificate {
            certificate: identity.certificate,
            private_key: identity.key,
        };
        let mut dtls = Dtls::new_auto(Arc::new(config), certificate, now);
        dtls.set_active(opens);
        Ok(Self {
            dtls,
            order: Order::default(),
            expected,
            shown: false,
            is_secret: false,
            opens,
            association: None,
            label,
            is_open: false,
            failed: false,
            #[cfg(test)]
            listens: false,
            packets: VecDeque::new(),
            received: Vec::new(),
            buffer: vec![0; 2048],
            due: Some(now),
        })
    }

    /// Returns whether messages can be sent.
    pub(super) fn is_open(&self) -> bool {
        self.is_open && !self.failed
    }

    /// Takes in a packet.
    ///
    /// # Errors
    ///
    /// Fails if the channel has ended.
    pub(super) fn input(&mut self, packet: &[u8], now: Instant) -> Result<()> {
        self.alive()?;
        if self.is_secret && !self.order.is_next(packet, now) {
            return Ok(());
        }
        self.take(packet, now)?;
        self.take_ready(now)
    }

    /// Takes in the packets that others before them held up.
    fn take_ready(&mut self, now: Instant) -> Result<()> {
        while let Some(packet) = self.order.ready(now) {
            self.take(&packet, now)?;
        }
        Ok(())
    }

    fn take(&mut self, packet: &[u8], now: Instant) -> Result<()> {
        let taken = self
            .dtls
            .handle_timeout(now)
            .and_then(|()| self.dtls.handle_packet(packet));
        if taken.is_err() {
            return Err(self.ends());
        }
        self.turn(now)
    }

    /// Does what the time asks for.
    ///
    /// # Errors
    ///
    /// Fails if the channel has ended.
    pub(super) fn tick(&mut self, now: Instant) -> Result<()> {
        self.alive()?;
        if self.dtls.handle_timeout(now).is_err() {
            return Err(self.ends());
        }
        if let Some(association) = &mut self.association {
            association.tick(now);
        }
        self.turn(now)?;
        self.take_ready(now)
    }

    /// Sends a message, once the channel is open.
    ///
    /// # Errors
    ///
    /// Fails if the channel has ended.
    pub(super) fn send(&mut self, message: &[u8], now: Instant) -> Result<()> {
        self.alive()?;
        let Some(association) = &mut self.association else {
            return Err(ErrorKind::NotConnected.into());
        };
        association.send(BYTES, message)?;
        self.turn(now)
    }

    /// Returns how much was sent and has not arrived.
    pub(super) fn on_the_way(&self) -> usize {
        self.association.as_ref().map_or(0, Sctp::not_arrived)
    }

    /// Returns what has come since the last call. Where one message ends and
    /// the next begins says nothing.
    pub(super) fn received(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.received)
    }

    /// Returns the next packet to send.
    pub(super) fn packet(&mut self) -> Option<Vec<u8>> {
        self.packets.pop_front()
    }

    /// When [`Channel::tick`] is to be called at the latest.
    pub(super) fn due(&self) -> Option<Instant> {
        let other = self.association.as_ref().and_then(Sctp::due);
        [self.due, other, self.order.due()]
            .into_iter()
            .flatten()
            .min()
    }

    /// Tells the volunteer that the channel ends.
    pub(super) fn close(&mut self) {
        if !self.failed && self.dtls.close().is_ok() {
            while let Output::Packet(packet) = self.dtls.poll_output(&mut self.buffer) {
                self.packets.push_back(packet.to_vec());
            }
        }
        self.failed = true;
    }

    /// The number of the stream: one of those of this side.
    fn stream(&self) -> u16 {
        #[cfg(test)]
        if self.listens {
            return u16::from(self.opens);
        }
        u16::from(!self.opens)
    }

    fn alive(&self) -> Result<()> {
        if self.failed { Err(ended()) } else { Ok(()) }
    }

    fn ends(&mut self) -> Error {
        self.failed = true;
        ended()
    }

    /// Passes on between the layers until there is nothing more to pass.
    fn turn(&mut self, now: Instant) -> Result<()> {
        loop {
            let mut moved = self.decrypted(now)?;
            moved |= self.happened()?;
            moved |= self.encrypt(now)?;
            if !moved {
                return Ok(());
            }
        }
    }

    /// Takes what DTLS has: packets to send, and what came in some.
    fn decrypted(&mut self, now: Instant) -> Result<bool> {
        let mut moved = false;
        loop {
            match self.dtls.poll_output(&mut self.buffer) {
                Output::Packet(packet) => {
                    if self.packets.len() < MOST_PACKETS {
                        self.packets.push_back(packet.to_vec());
                    }
                }
                Output::BufferTooSmall { needed } if needed <= 0x1_0000 => {
                    self.buffer.resize(needed, 0);
                }
                Output::BufferTooSmall { .. } | Output::CloseNotify => return Err(self.ends()),
                Output::Timeout(due) => {
                    self.due = Some(due);
                    return Ok(moved);
                }
                Output::PeerCert(certificate) => {
                    if fingerprint(certificate) != self.expected {
                        self.failed = true;
                        return Err(Error::new(
                            ErrorKind::InvalidData,
                            "the volunteer is not the one the broker named",
                        ));
                    }
                    self.shown = true;
                }
                Output::Connected => {
                    if !self.shown {
                        return Err(self.ends());
                    }
                    self.is_secret = true;
                    // Both sides ask, so that neither waits for the other.
                    let longest = MESSAGE.saturating_add(sctp::AROUND);
                    let mut association = Sctp::new(self.stream(), longest)?;
                    association.open();
                    self.association = Some(association);
                    moved = true;
                }
                Output::ApplicationData(data) => {
                    if !self.shown {
                        return Err(self.ends());
                    }
                    moved = true;
                    if let Some(association) = &mut self.association
                        && association.input(data, now).is_err()
                    {
                        return Err(self.ends());
                    }
                }
                _ => {}
            }
        }
    }

    /// Takes what has happened to the association.
    fn happened(&mut self) -> Result<bool> {
        let Some(association) = &mut self.association else {
            return Ok(false);
        };
        let mut moved = false;
        #[cfg(test)]
        let opens = !self.listens;
        #[cfg(not(test))]
        let opens = true;
        if opens && !self.is_open && association.is_open() {
            association.send(REQUEST, &open(&self.label))?;
            // What is sent now follows the request to open it.
            self.is_open = true;
            moved = true;
        }
        while let Some((kind, message)) = association.received() {
            moved = true;
            if kind != REQUEST {
                self.received.extend(message);
            }
            #[cfg(test)]
            {
                self.is_open |= kind == REQUEST;
            }
        }
        Ok(moved)
    }

    /// Gives DTLS what SCTP has to send.
    fn encrypt(&mut self, now: Instant) -> Result<bool> {
        if !self.is_secret {
            return Ok(false);
        }
        let mut moved = false;
        loop {
            let Some(association) = &mut self.association else {
                return Ok(moved);
            };
            let Some(packet) = association.packet(now) else {
                return Ok(moved);
            };
            moved = true;
            if self.dtls.send_application_data(&packet).is_err() {
                return Err(self.ends());
            }
            // It keeps few.
            self.decrypted(now)?;
        }
    }
}

/// Returns the request to open a channel called `label` (RFC 8832), which is
/// reliable and in order.
fn open(label: &str) -> Vec<u8> {
    let length = u16::try_from(label.len()).unwrap_or(0);
    let mut message = vec![3, 0, 0, 0, 0, 0, 0, 0];
    message.extend(length.to_be_bytes());
    message.extend([0, 0]);
    message.extend(label.as_bytes());
    message
}

fn ended() -> Error {
    Error::new(ErrorKind::ConnectionReset, "the volunteer has gone")
}
