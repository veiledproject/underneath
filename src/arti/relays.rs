//! The connections to relays that Arti's runtime asks for, made by the
//! application.
//!
//! Arti never listens, and its runtime gives it no datagram sockets and no
//! Unix sockets. The Tor client uses neither; if a later version asked for
//! one, the request would be refused rather than served from the system.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use crate::direct::ConnectRelay;

/// Connects to the relays that Arti asks for, through the application.
#[derive(Clone)]
pub(crate) struct Relays {
    connect: Arc<dyn ConnectRelay>,
}

impl Relays {
    pub(crate) fn new(connect: Arc<dyn ConnectRelay>) -> Self {
        Self { connect }
    }
}

/// A connection to a relay, in the form Arti reads and writes.
pub(crate) struct RelayStream(tokio::net::TcpStream);

impl futures_io::AsyncRead for RelayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut read = tokio::io::ReadBuf::new(buffer);
        tokio::io::AsyncRead::poll_read(Pin::new(&mut self.0), cx, &mut read)
            .map_ok(|()| read.filled().len())
    }
}

impl futures_io::AsyncWrite for RelayStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.0), cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
    }
}

impl tor_rtcompat::StreamOps for RelayStream {}

/// A listener, which Arti is never given. It is also its own stream of
/// connections, which has none either.
pub(crate) enum NoListener {}

impl tor_rtcompat::NetStreamListener<SocketAddr> for NoListener {
    type Stream = RelayStream;
    type Incoming = Self;

    fn incoming(self) -> Self {
        self
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match *self {}
    }
}

impl futures_core::Stream for NoListener {
    type Item = std::io::Result<(RelayStream, SocketAddr)>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match *self {}
    }
}

impl tor_rtcompat::NetStreamProvider<SocketAddr> for Relays {
    type Stream = RelayStream;
    type Listener = NoListener;
    type ConnectOptions = tor_rtcompat::TcpConnectOptions;
    type ListenOptions = tor_rtcompat::TcpListenOptions;

    fn connect<'s, 'a, 'o, 'f>(
        &'s self,
        address: &'a SocketAddr,
        _options: &'o Self::ConnectOptions,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<RelayStream>> + Send + 'f>>
    where
        's: 'f,
        'a: 'f,
        'o: 'f,
        Self: 'f,
    {
        Box::pin(async move { self.connect.connect(*address).await.map(RelayStream) })
    }

    fn listen<'s, 'a, 'o, 'f>(
        &'s self,
        _address: &'a SocketAddr,
        _options: &'o Self::ListenOptions,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<NoListener>> + Send + 'f>>
    where
        's: 'f,
        'a: 'f,
        'o: 'f,
        Self: 'f,
    {
        Box::pin(unsupported())
    }
}

/// Stands in for Unix sockets and datagram sockets in Arti's runtime, and
/// refuses every request for one.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Nothing;

// On systems without Unix sockets, Arti's type for their addresses has no
// values, so none can be requested. There the system's runtime takes this
// one's place, and it has nothing to give either.
#[cfg(unix)]
impl tor_rtcompat::NetStreamProvider<std::os::unix::net::SocketAddr> for Nothing {
    type Stream = tor_rtcompat::unimpl::FakeStream;
    type Listener = tor_rtcompat::unimpl::FakeListener<std::os::unix::net::SocketAddr>;
    type ConnectOptions = tor_rtcompat::UnixConnectOptions;
    type ListenOptions = tor_rtcompat::UnixListenOptions;

    fn connect<'s, 'a, 'o, 'f>(
        &'s self,
        _address: &'a std::os::unix::net::SocketAddr,
        _options: &'o Self::ConnectOptions,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Self::Stream>> + Send + 'f>>
    where
        's: 'f,
        'a: 'f,
        'o: 'f,
        Self: 'f,
    {
        Box::pin(unsupported())
    }

    fn listen<'s, 'a, 'o, 'f>(
        &'s self,
        _address: &'a std::os::unix::net::SocketAddr,
        _options: &'o Self::ListenOptions,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Self::Listener>> + Send + 'f>>
    where
        's: 'f,
        'a: 'f,
        'o: 'f,
        Self: 'f,
    {
        Box::pin(unsupported())
    }
}

/// A datagram socket, which Arti is never given.
pub(crate) enum NoDatagrams {}

impl tor_rtcompat::UdpSocket for NoDatagrams {
    fn recv<'s, 'b, 'f>(
        &'s self,
        _buffer: &'b mut [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<(usize, SocketAddr)>> + Send + 'f>>
    where
        's: 'f,
        'b: 'f,
        Self: 'f,
    {
        match *self {}
    }

    fn send<'s, 'd, 't, 'f>(
        &'s self,
        _data: &'d [u8],
        _to: &'t SocketAddr,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'f>>
    where
        's: 'f,
        'd: 'f,
        't: 'f,
        Self: 'f,
    {
        match *self {}
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match *self {}
    }
}

impl tor_rtcompat::UdpProvider for Nothing {
    type UdpSocket = NoDatagrams;

    fn bind<'s, 'a, 'f>(
        &'s self,
        _address: &'a SocketAddr,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<NoDatagrams>> + Send + 'f>>
    where
        's: 'f,
        'a: 'f,
        Self: 'f,
    {
        Box::pin(unsupported())
    }
}

/// Refuses a request for something Arti is never given.
fn unsupported<T>() -> std::future::Ready<std::io::Result<T>> {
    std::future::ready(Err(std::io::Error::from(std::io::ErrorKind::Unsupported)))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use tor_rtcompat::NetStreamProvider as _;
    use tor_rtcompat::UdpProvider as _;

    use super::*;

    #[tokio::test]
    async fn arti_is_given_no_datagram_socket_and_no_unix_socket() {
        let unsupported = std::io::ErrorKind::Unsupported;
        let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
        assert_eq!(
            Nothing
                .bind(&loopback)
                .await
                .err()
                .map(|error| error.kind()),
            Some(unsupported)
        );
        #[cfg(unix)]
        {
            let path =
                std::os::unix::net::SocketAddr::from_pathname("/nonexistent/socket").unwrap();
            let options = tor_rtcompat::UnixConnectOptions::default();
            assert_eq!(
                Nothing
                    .connect(&path, &options)
                    .await
                    .err()
                    .map(|error| error.kind()),
                Some(unsupported)
            );
            let options = tor_rtcompat::UnixListenOptions::default();
            assert_eq!(
                Nothing
                    .listen(&path, &options)
                    .await
                    .err()
                    .map(|error| error.kind()),
                Some(unsupported)
            );
        }
    }
}
