//! The data channel to a volunteer: messages over SCTP (RFC 8831) over DTLS,
//! for packets that ICE finds a way for.
//!
//! Nothing here reads a clock or sends. DTLS is `dimpl`'s and SCTP
//! `sctp-proto`'s. Once either has failed it is not used again.

use std::collections::VecDeque;
use std::io::{Error, ErrorKind, Result};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::{Config, Dtls, DtlsCertificate, Output};
use sctp_proto::{
    Association, AssociationHandle, ClientConfig, DatagramEvent, Endpoint, EndpointConfig, Event,
    Payload, PayloadProtocolIdentifier, ServerConfig, StreamEvent, TransportConfig,
};

use super::identity::{Identity, fingerprint};
use super::order::Order;

/// The longest packet that is sent, which every way carries whole.
const PACKET: usize = 1200;

/// The most that DTLS and SCTP add to a message in one packet: a header, the
/// number of the record and a tag, and a header and one of the chunk.
const AROUND: usize = 13 + 8 + 16 + 1 + 12 + 16;

/// The longest message that goes in one packet.
pub(super) const MESSAGE: usize = (PACKET - AROUND) & !3;

/// How much of what came may wait for a message to be whole, and the longest
/// message.
const MOST_RECEIVED: u32 = 0x10_0000;
const LONGEST: u32 = 0x4_0000;

/// How many packets may wait for the socket. More are lost, as on the way.
const MOST_PACKETS: usize = 1024;

/// How long DTLS waits for an answer the first time.
const FIRST_WAIT: Duration = Duration::from_millis(400);

/// SCTP's addresses are those of ICE, so it is given one that means nothing.
const NOWHERE: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5000);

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
    endpoint: Endpoint,
    association: Option<(AssociationHandle, Association)>,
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
        let mut endpoint = EndpointConfig::default();
        endpoint.max_payload_size(u32::try_from(MESSAGE).unwrap_or(1100));
        let mut server = ServerConfig::default();
        server.transport = Arc::new(transport());
        Ok(Self {
            dtls,
            order: Order::default(),
            expected,
            shown: false,
            is_secret: false,
            opens,
            endpoint: Endpoint::new(Arc::new(endpoint), Some(Arc::new(server))),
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
        if let Some((_, association)) = &mut self.association {
            association.handle_timeout(now);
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
        let stream = self.stream();
        let Some((_, association)) = &mut self.association else {
            return Err(ErrorKind::NotConnected.into());
        };
        let written = association.stream(stream).and_then(|mut stream| {
            stream.write_with_ppi(message, PayloadProtocolIdentifier::Binary)
        });
        if written.is_err() {
            return Err(self.ends());
        }
        self.turn(now)
    }

    /// Returns how much was sent and has not arrived.
    pub(super) fn on_the_way(&mut self) -> usize {
        let stream = self.stream();
        self.association
            .as_mut()
            .and_then(|(_, association)| association.stream(stream).ok()?.buffered_amount().ok())
            .unwrap_or(0)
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
        let association = self.association.as_ref();
        let other = association.and_then(|(_, association)| association.poll_timeout());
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
                    if self.opens {
                        let mut config = ClientConfig::default();
                        config.transport = Arc::new(transport());
                        self.association = self.endpoint.connect(now, config, NOWHERE).ok();
                    }
                    moved = true;
                }
                Output::ApplicationData(data) => {
                    if !self.shown {
                        return Err(self.ends());
                    }
                    let data = bytes::Bytes::copy_from_slice(data);
                    moved = true;
                    match self.endpoint.handle(now, NOWHERE, None, None, data) {
                        Some((handle, DatagramEvent::NewAssociation(new))) => {
                            // There is one, whatever else is asked for.
                            self.association.get_or_insert((handle, new));
                        }
                        Some((handle, DatagramEvent::AssociationEvent(event))) => {
                            if let Some((known, association)) = &mut self.association
                                && *known == handle
                            {
                                association.handle_event(event);
                            }
                        }
                        None => {}
                    }
                }
                _ => {}
            }
        }
    }

    /// Takes what has happened to the association.
    fn happened(&mut self) -> Result<bool> {
        let stream = self.stream();
        let Some((handle, association)) = &mut self.association else {
            return Ok(false);
        };
        while let Some(event) = association.poll_endpoint_event() {
            if let Some(event) = self.endpoint.handle_event(*handle, event) {
                association.handle_event(event);
            }
        }
        let mut moved = false;
        while let Some(event) = association.poll() {
            moved = true;
            match event {
                #[cfg(test)]
                Event::Connected if self.listens => {}
                #[cfg(test)]
                Event::Stream(StreamEvent::Opened { .. }) if self.listens => {
                    self.is_open = association.accept_stream().is_some();
                }
                Event::Connected => {
                    let opened = association
                        .open_stream(stream, PayloadProtocolIdentifier::Binary)
                        .and_then(|mut stream| {
                            stream
                                .write_with_ppi(&open(&self.label), PayloadProtocolIdentifier::Dcep)
                        });
                    if opened.is_err() {
                        return Err(self.ends());
                    }
                    // What is sent now follows the request to open it.
                    self.is_open = true;
                }
                Event::HandshakeFailed { .. } | Event::AssociationLost { .. } => {
                    return Err(self.ends());
                }
                Event::Stream(StreamEvent::Finished { id } | StreamEvent::Stopped { id, .. })
                    if id == stream =>
                {
                    return Err(self.ends());
                }
                _ => {}
            }
        }
        if let Ok(mut stream) = association.stream(stream) {
            loop {
                match stream.read_sctp() {
                    Ok(Some(mut message)) => {
                        moved = true;
                        if message.ppi != PayloadProtocolIdentifier::Dcep
                            && let Some(whole) = message.next(message.len())
                        {
                            self.received.extend(&whole.bytes);
                        }
                    }
                    Ok(None) => break,
                    Err(_) => return Err(self.ends()),
                }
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
            let next = self.endpoint.poll_transmit().or_else(|| {
                let (_, association) = self.association.as_mut()?;
                association.poll_transmit(now)
            });
            let Some(next) = next else {
                return Ok(moved);
            };
            moved = true;
            if let Payload::RawEncode(packets) = next.payload {
                for packet in packets {
                    if self.dtls.send_application_data(&packet).is_err() {
                        return Err(self.ends());
                    }
                    // It keeps few.
                    self.decrypted(now)?;
                }
            }
        }
    }
}

fn transport() -> TransportConfig {
    TransportConfig::default()
        .with_max_init_retransmits(None)
        .with_max_data_retransmits(None)
        .with_max_receive_buffer_size(MOST_RECEIVED)
        .with_max_receive_message_size(LONGEST)
        .with_rto_initial_ms(1_000)
        .with_rto_min_ms(300)
        .with_rto_max_ms(5_000)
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
