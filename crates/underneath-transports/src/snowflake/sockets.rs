//! The sockets for one volunteer, or for STUN servers: one for each family of
//! addresses, by which every datagram goes and comes.

use std::io::{ErrorKind, Result};
use std::net::SocketAddr;
use std::task::{Context, Poll};

use tokio::io::ReadBuf;

use crate::{Connect, Peers};

/// How many times in a row a socket may fail before it is given up. The system
/// reports on one what became of an earlier datagram.
const MOST_FAILURES: u32 = 64;

struct Socket<P> {
    v6: bool,
    own: P,
    failures: u32,
}

pub(super) struct Sockets<P>(Vec<Socket<P>>);

impl<P: Peers> Sockets<P> {
    /// Opens one for each of `families`, of IPv6 where it says so. Those the
    /// machine lacks are left out.
    ///
    /// # Errors
    ///
    /// Fails if none can be opened.
    pub(super) async fn open<C: Connect<Peers = P>>(
        connect: &C,
        families: &[bool],
    ) -> Result<Self> {
        let mut sockets = Vec::new();
        let mut failure = None;
        for v6 in families {
            match connect.peers(*v6).await {
                Ok(socket) => sockets.push(Socket {
                    v6: *v6,
                    own: socket,
                    failures: 0,
                }),
                Err(error) => failure = failure.or(Some(error)),
            }
        }
        match failure {
            Some(error) if sockets.is_empty() => Err(error),
            _ => Ok(Self(sockets)),
        }
    }

    /// Sends `datagram` to `to`. One that cannot be sent is lost.
    pub(super) fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        to: SocketAddr,
        datagram: &[u8],
    ) -> Poll<()> {
        let socket = self.0.iter_mut().find(|each| each.v6 == to.is_ipv6());
        socket.map_or(Poll::Ready(()), |each| {
            each.own.poll_send_to(cx, datagram, to).map(|_| ())
        })
    }

    /// Receives a datagram into `buffer`, and returns where it came from and
    /// its length.
    ///
    /// # Errors
    ///
    /// Fails once no socket is of any use.
    pub(super) fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<Result<(SocketAddr, usize)>> {
        for each in &mut self.0 {
            loop {
                let mut room = ReadBuf::new(buffer);
                match each.own.poll_receive_from(cx, &mut room) {
                    Poll::Ready(Ok(from)) => {
                        each.failures = 0;
                        return Poll::Ready(Ok((from, room.filled().len())));
                    }
                    Poll::Ready(Err(_)) => {
                        each.failures = each.failures.saturating_add(1);
                        if each.failures >= MOST_FAILURES {
                            break;
                        }
                    }
                    Poll::Pending => break,
                }
            }
        }
        self.0.retain(|each| each.failures < MOST_FAILURES);
        if self.0.is_empty() {
            return Poll::Ready(Err(ErrorKind::NotConnected.into()));
        }
        Poll::Pending
    }
}
