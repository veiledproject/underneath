//! Windows named pipes on this machine, outside Tor.
//!
//! A client opens a pipe and a server creates one once the gate admits it.
//! Both have the methods of tokio's named pipe types, and the plain values
//! a pipe returns are re-exported.
//!
//! Only pipes on this machine are reached, named as `\\.\pipe\` followed by
//! a name. A name that would reach another machine, over SMB and outside
//! Tor, is refused, and so is any other spelling, since Windows could
//! rewrite it into one. A server never accepts clients from another
//! machine, and this cannot be turned on. Methods that take raw handles or
//! raw security attributes, which only unsafe code could supply, are left
//! out.
//!
//! Which users on this machine may use a pipe is for Windows to decide; the
//! gate does not check it. By default a pipe is created with Windows'
//! default security, which lets every user of the machine read from it and
//! take one of its instances by connecting. [`ServerOptions::admit`] narrows
//! that to the accounts it names, the system and the pipe's owner, and
//! [`NamedPipeServer::client_account`] says which account connected.
//!
//! By default a server asks to be the pipe's first instance, so it fails if
//! another process created a pipe of that name first, and cannot be tricked
//! into serving alongside it. By default a client lets the server learn who
//! it is and nothing more, so an unexpected server cannot act as the
//! client's user.

use std::ffi::OsStr;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, RawHandle};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf, Ready};
/// tokio's plain values for creating and describing a pipe, re-exported.
pub use tokio::net::windows::named_pipe::{PipeEnd, PipeInfo, PipeMode};

use crate::Net;
use crate::gate::{Endpoint, Exposure};

/// The account of the system itself, which every pipe admits.
const SYSTEM_ACCOUNT: &str = "S-1-5-18";

/// An account on Windows, named by its security identifier (SID), such as
/// `S-1-5-21-3623811015-3361044348-30300820-1013`.
///
/// Accounts are named by their SIDs alone, never by their names: finding a
/// domain account by its name can ask a domain controller over the network,
/// outside Tor. Windows prints a user's SID with `whoami /user`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Account(String);

impl Account {
    /// Returns the account whose SID is `sid`.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` unless `sid` is a SID in its
    /// canonical text form: `S-1-`, an identifier authority, and one to
    /// fifteen subauthorities, each a decimal number within its range and
    /// without leading zeros, at most 187 characters in all.
    pub fn parse(sid: &str) -> std::io::Result<Self> {
        underneath_system::pipe::checked_sid(sid)
            .map(|sid| Self(sid.to_owned()))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "not a security identifier (SID) in its canonical form",
                )
            })
    }

    /// Returns the account this process runs as.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::NotFound` if Windows does not say.
    pub fn of_this_process() -> std::io::Result<Self> {
        underneath_system::pipe::own_account()
            .map(Self)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "the account of this process cannot be read",
                )
            })
    }

    /// Returns the account's SID, as `S-1-…`.
    pub fn sid(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Account {
    /// Writes the account's SID.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::str::FromStr for Account {
    type Err = std::io::Error;

    /// Parses a SID, as [`Account::parse`] does.
    fn from_str(sid: &str) -> std::io::Result<Self> {
        Self::parse(sid)
    }
}

/// The accounts an instance of a pipe admits: those its options named, the
/// pipe's owner, which is this process's account, and the system.
#[derive(Debug)]
struct Admitted {
    accounts: Vec<Account>,
    own: Option<String>,
}

impl Admitted {
    /// Returns whether `account` may stay connected.
    fn admits(&self, account: &str) -> bool {
        account == SYSTEM_ACCOUNT
            || self.own.as_deref() == Some(account)
            || self.accounts.iter().any(|admitted| admitted.0 == account)
    }
}

/// Returns the name in `addr` if it names a pipe on this machine and `net`'s
/// gate admits it.
fn admitted(net: &Net, addr: &OsStr) -> std::io::Result<String> {
    let name = crate::net::pipe_name::local(addr)?;
    net.admit(Exposure::NamedPipe, Endpoint::NamedPipe(name.clone()))?;
    Ok(name)
}

/// The methods both ends of a pipe share, each delegating to tokio's.
macro_rules! pipe_end {
    ($ty:ident) => {
        impl $ty {
            /// Returns information about the pipe.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub fn info(&self) -> std::io::Result<PipeInfo> {
                self.inner.info()
            }

            /// Waits for any of the requested ready states.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub async fn ready(&self, interest: Interest) -> std::io::Result<Ready> {
                self.inner.ready(interest).await
            }

            /// Waits for the pipe to become readable.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub async fn readable(&self) -> std::io::Result<()> {
                self.inner.readable().await
            }

            /// Waits for the pipe to become writable.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub async fn writable(&self) -> std::io::Result<()> {
                self.inner.writable().await
            }

            /// Polls for read readiness.
            pub fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                self.inner.poll_read_ready(cx)
            }

            /// Polls for write readiness.
            pub fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                self.inner.poll_write_ready(cx)
            }

            /// Tries to read data into `buf` without waiting.
            ///
            /// # Errors
            ///
            /// Returns `io::ErrorKind::WouldBlock` if no data is available.
            /// System errors are passed on.
            pub fn try_read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.inner.try_read(buf)
            }

            /// Tries to read data into several buffers without waiting.
            ///
            /// # Errors
            ///
            /// Fails as `try_read` does.
            pub fn try_read_vectored(
                &self,
                bufs: &mut [std::io::IoSliceMut<'_>],
            ) -> std::io::Result<usize> {
                self.inner.try_read_vectored(bufs)
            }

            /// Tries to read data into a `BufMut` without waiting.
            ///
            /// # Errors
            ///
            /// Fails as `try_read` does.
            pub fn try_read_buf<B: BufMut>(&self, buf: &mut B) -> std::io::Result<usize> {
                self.inner.try_read_buf(buf)
            }

            /// Tries to write `buf` without waiting.
            ///
            /// # Errors
            ///
            /// Returns `io::ErrorKind::WouldBlock` if nothing can be written
            /// yet. System errors are passed on.
            pub fn try_write(&self, buf: &[u8]) -> std::io::Result<usize> {
                self.inner.try_write(buf)
            }

            /// Tries to write several buffers without waiting.
            ///
            /// # Errors
            ///
            /// Fails as `try_write` does.
            pub fn try_write_vectored(
                &self,
                buf: &[std::io::IoSlice<'_>],
            ) -> std::io::Result<usize> {
                self.inner.try_write_vectored(buf)
            }

            /// Calls `f` if the pipe is ready for `interest`.
            ///
            /// # Errors
            ///
            /// Returns `io::ErrorKind::WouldBlock` if the pipe is not ready,
            /// and otherwise whatever `f` returns.
            pub fn try_io<R>(
                &self,
                interest: Interest,
                f: impl FnOnce() -> std::io::Result<R>,
            ) -> std::io::Result<R> {
                self.inner.try_io(interest, f)
            }

            /// Waits for the pipe to be ready for `interest` and calls `f`,
            /// repeating until `f` does not return
            /// `io::ErrorKind::WouldBlock`.
            ///
            /// # Errors
            ///
            /// Returns any error from `f` other than
            /// `io::ErrorKind::WouldBlock`.
            pub async fn async_io<R>(
                &self,
                interest: Interest,
                f: impl FnMut() -> std::io::Result<R>,
            ) -> std::io::Result<R> {
                self.inner.async_io(interest, f).await
            }
        }

        impl AsyncRead for $ty {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for $ty {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                bufs: &[std::io::IoSlice<'_>],
            ) -> Poll<std::io::Result<usize>> {
                Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
            }

            fn is_write_vectored(&self) -> bool {
                self.inner.is_write_vectored()
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        impl AsRawHandle for $ty {
            fn as_raw_handle(&self) -> RawHandle {
                self.inner.as_raw_handle()
            }
        }

        impl AsHandle for $ty {
            fn as_handle(&self) -> BorrowedHandle<'_> {
                self.inner.as_handle()
            }
        }
    };
}

/// The server end of a named pipe on this machine, admitted by the gate.
///
/// It has the methods of tokio's `NamedPipeServer` and is created by
/// [`ServerOptions::create`].
#[derive(Debug)]
pub struct NamedPipeServer {
    inner: tokio::net::windows::named_pipe::NamedPipeServer,
    /// The accounts it admits, if [`ServerOptions::admit`] named any.
    admitted: Option<std::sync::Arc<Admitted>>,
}

impl NamedPipeServer {
    /// Waits for a client to connect to this instance of the pipe.
    ///
    /// Returns at once if a client is already connected. If the options it
    /// was created with admit named accounts, a client of any other
    /// account, which can connect only in the moment between the pipe's
    /// creation and its access list being set, is disconnected, and this
    /// fails; so is a client whose account cannot be read.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::PermissionDenied` for a client the pipe does
    /// not admit, which has been disconnected, and any error from the
    /// system.
    pub async fn connect(&self) -> std::io::Result<()> {
        self.inner.connect().await?;
        let Some(admitted) = &self.admitted else {
            return Ok(());
        };
        let account = underneath_system::pipe::client_account(self.inner.as_raw_handle().addr());
        if account
            .as_deref()
            .is_some_and(|account| admitted.admits(account))
        {
            return Ok(());
        }
        self.inner.disconnect()?;
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "a client of an account the pipe does not admit connected, and was disconnected",
        ))
    }

    /// Returns the account of the client connected to this instance.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::NotFound` if no client is connected or its
    /// account cannot be read, as when the client's process runs with more
    /// rights than this one.
    pub fn client_account(&self) -> std::io::Result<Account> {
        underneath_system::pipe::client_account(self.inner.as_raw_handle().addr())
            .map(Account)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "the account of the pipe's client cannot be read",
                )
            })
    }

    /// Disconnects the client of this instance, so another client can
    /// connect.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn disconnect(&self) -> std::io::Result<()> {
        self.inner.disconnect()
    }
}

pipe_end!(NamedPipeServer);

/// The client end of a named pipe on this machine, admitted by the gate.
///
/// It has the methods of tokio's `NamedPipeClient` and is created by
/// [`ClientOptions::open`].
#[derive(Debug)]
pub struct NamedPipeClient {
    inner: tokio::net::windows::named_pipe::NamedPipeClient,
}

pipe_end!(NamedPipeClient);

/// A builder for creating the server end of a named pipe.
///
/// It has the options of tokio's `ServerOptions`, with two differences:
/// clients on other machines are always refused, and the pipe must be the
/// first instance of its name unless
/// [`ServerOptions::first_pipe_instance`] says otherwise.
#[derive(Clone, Debug)]
pub struct ServerOptions {
    inner: tokio::net::windows::named_pipe::ServerOptions,
    /// Whether clients on other machines are refused. Only `true` creates a
    /// pipe: a remote client would reach this machine over the network,
    /// outside Tor.
    reject_remote: bool,
    /// The accounts the pipe admits besides its owner and the system, if
    /// any are named; otherwise Windows' default security.
    admitted: Vec<Account>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        let mut inner = tokio::net::windows::named_pipe::ServerOptions::new();
        // tokio's default joins an existing pipe of the same name, whoever
        // created it.
        inner.first_pipe_instance(true);
        Self {
            inner,
            reject_remote: true,
            admitted: Vec::new(),
        }
    }
}

impl ServerOptions {
    /// Creates options with the defaults: a byte pipe, read and written,
    /// with as many instances as the system allows, accepting clients on
    /// this machine only, and required to be the first instance of its name.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets whether the pipe carries bytes or messages.
    pub fn pipe_mode(&mut self, pipe_mode: PipeMode) -> &mut Self {
        self.inner.pipe_mode(pipe_mode);
        self
    }

    /// Sets whether the server reads from the pipe.
    pub fn access_inbound(&mut self, allowed: bool) -> &mut Self {
        self.inner.access_inbound(allowed);
        self
    }

    /// Sets whether the server writes to the pipe.
    pub fn access_outbound(&mut self, allowed: bool) -> &mut Self {
        self.inner.access_outbound(allowed);
        self
    }

    /// Sets whether this must be the pipe's first instance.
    ///
    /// If it must and a pipe of that name already exists, creating the
    /// server fails with `io::ErrorKind::PermissionDenied`. This is the
    /// default. Pass `false` only for further instances of a pipe whose
    /// first instance this server created itself, because only then is it
    /// known whose pipe the instance joins. With `false` for the first
    /// instance, the server joins any pipe of that name another process
    /// created earlier, if that pipe's security allows it, and clients may
    /// reach either server.
    pub fn first_pipe_instance(&mut self, first: bool) -> &mut Self {
        self.inner.first_pipe_instance(first);
        self
    }

    /// Sets whether clients on other machines are refused.
    ///
    /// They always are: a remote client reaches this machine over the
    /// network, outside Tor. This is the default, and `create` fails with
    /// `io::ErrorKind::Unsupported` after `reject_remote_clients(false)`.
    pub fn reject_remote_clients(&mut self, reject: bool) -> &mut Self {
        self.reject_remote = reject;
        self
    }

    /// Requests permission for the server to change the pipe's access
    /// control list.
    pub fn write_dac(&mut self, requested: bool) -> &mut Self {
        self.inner.write_dac(requested);
        self
    }

    /// Requests permission for the server to change the pipe's owner.
    pub fn write_owner(&mut self, requested: bool) -> &mut Self {
        self.inner.write_owner(requested);
        self
    }

    /// Requests permission for the server to change the pipe's system
    /// access control list.
    pub fn access_system_security(&mut self, requested: bool) -> &mut Self {
        self.inner.access_system_security(requested);
        self
    }

    /// Sets the maximum number of instances of the pipe, from 1 to 254.
    ///
    /// # Panics
    ///
    /// Panics if `instances` is 255 or more, as tokio's does.
    pub fn max_instances(&mut self, instances: usize) -> &mut Self {
        self.inner.max_instances(instances);
        self
    }

    /// Sets the number of bytes the system reserves for the output buffer.
    pub fn out_buffer_size(&mut self, buffer: u32) -> &mut Self {
        self.inner.out_buffer_size(buffer);
        self
    }

    /// Sets the number of bytes the system reserves for the input buffer.
    pub fn in_buffer_size(&mut self, buffer: u32) -> &mut Self {
        self.inner.in_buffer_size(buffer);
        self
    }

    /// Admits `account` to the pipe: once any account is named, only the
    /// accounts named, the pipe's owner (this process's account) and the
    /// system may open it, and no one logged on over the network.
    ///
    /// An admitted account may open the pipe for reading and writing, as any
    /// client does. Windows ties writing to a pipe to the right to create
    /// instances of it, so an admitted account can also create instances,
    /// and a client may then connect to one of them in place of this
    /// server: admit only accounts trusted as the server is. Naming the same account
    /// again changes nothing. At most 64 accounts can be named;
    /// [`ServerOptions::create`] fails with more. See
    /// [`NamedPipeServer::connect`] for a client that connects before the
    /// list is set.
    ///
    /// # Additions
    ///
    /// tokio's options take raw security attributes, which only unsafe code
    /// can supply; this takes the accounts themselves.
    pub fn admit(&mut self, account: Account) -> &mut Self {
        if !self.admitted.contains(&account) {
            self.admitted.push(account);
        }
        self
    }

    /// Creates an instance of the pipe on this machine named by `addr`,
    /// once `net`'s gate admits it.
    ///
    /// The instance never accepts clients on other machines.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` if `addr` names a pipe on
    /// another machine, and `io::ErrorKind::InvalidInput` if it is not
    /// written as `\\.\pipe\` followed by a name. Returns
    /// `io::ErrorKind::PermissionDenied` if the gate refuses the pipe, or
    /// if a pipe of that name already exists and this must be its first
    /// instance. Returns `io::ErrorKind::Unsupported` after
    /// [`ServerOptions::reject_remote_clients`] with `false`. Returns
    /// `io::ErrorKind::InvalidInput` if more accounts are admitted than a
    /// pipe can name, and `io::ErrorKind::PermissionDenied` if the pipe's
    /// access list cannot be set, in which case no instance is left. System
    /// errors are passed on.
    pub fn create(&self, net: &Net, addr: impl AsRef<OsStr>) -> std::io::Result<NamedPipeServer> {
        if !self.reject_remote {
            return Err(crate::net::unsupported(
                "a named pipe that accepts clients on other machines, which reach it outside Tor",
            ));
        }
        if self.admitted.len() > underneath_system::pipe::MOST_ACCOUNTS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "more accounts are admitted than a pipe can name",
            ));
        }
        let name = admitted(net, addr.as_ref())?;
        let mut options = self.inner.clone();
        options.reject_remote_clients(true);
        if self.admitted.is_empty() {
            return crate::direct::pipe_create(&options, &name).map(|inner| NamedPipeServer {
                inner,
                admitted: None,
            });
        }
        // The right to change the access list, which is set at once.
        options.write_dac(true);
        let inner = crate::direct::pipe_create(&options, &name)?;
        let sids: Vec<&str> = self.admitted.iter().map(Account::sid).collect();
        if !underneath_system::pipe::admit_only(inner.as_raw_handle().addr(), &sids) {
            // Dropped, so no instance with the default access list remains.
            drop(inner);
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "the pipe's access list could not be set",
            ));
        }
        Ok(NamedPipeServer {
            inner,
            admitted: Some(std::sync::Arc::new(Admitted {
                accounts: self.admitted.clone(),
                own: underneath_system::pipe::own_account(),
            })),
        })
    }
}

/// A builder for opening the client end of a named pipe, with the options
/// of tokio's `ClientOptions`.
#[derive(Clone, Debug, Default)]
pub struct ClientOptions {
    inner: tokio::net::windows::named_pipe::ClientOptions,
}

impl ClientOptions {
    /// Creates options with the defaults: read and written, in byte mode,
    /// with the server allowed only to identify the client, not to act as
    /// it.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets whether the client reads from the pipe.
    pub fn read(&mut self, allowed: bool) -> &mut Self {
        self.inner.read(allowed);
        self
    }

    /// Sets whether the client writes to the pipe.
    pub fn write(&mut self, allowed: bool) -> &mut Self {
        self.inner.write(allowed);
        self
    }

    /// Sets the security quality of service flags, which control how far
    /// the server may act as the client.
    ///
    /// By default the server may learn who the client is and nothing more
    /// (`SECURITY_IDENTIFICATION`). A higher level lets whatever process
    /// serves the pipe act as the client's user, on this machine or beyond
    /// it. Raise it only for a pipe whose server is known, because any
    /// process may create a pipe under a name that is free.
    pub fn security_qos_flags(&mut self, flags: u32) -> &mut Self {
        self.inner.security_qos_flags(flags);
        self
    }

    /// Sets whether the pipe carries bytes or messages.
    pub fn pipe_mode(&mut self, pipe_mode: PipeMode) -> &mut Self {
        self.inner.pipe_mode(pipe_mode);
        self
    }

    /// Opens the pipe on this machine named by `addr`, once `net`'s gate
    /// admits it.
    ///
    /// # Errors
    ///
    /// Fails as [`ServerOptions::create`] does. If every instance of the
    /// pipe is busy, returns the system's error saying so; the caller should
    /// then wait and try again, as with tokio's.
    pub fn open(&self, net: &Net, addr: impl AsRef<OsStr>) -> std::io::Result<NamedPipeClient> {
        let name = admitted(net, addr.as_ref())?;
        crate::direct::pipe_open(&self.inner, &name).map(|inner| NamedPipeClient { inner })
    }
}
