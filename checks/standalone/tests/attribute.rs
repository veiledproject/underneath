//! A test written with `#[underneath::test]`. It reaches only this machine,
//! over loopback, so it passes without a network.

use underneath::io::{AsyncReadExt, AsyncWriteExt};
use underneath::net::{TcpListener, TcpStream};
use underneath::{Config, Keep, Session, runtime};

#[underneath::test]
async fn a_connection_over_loopback_carries_bytes_both_ways() -> underneath::io::Result<()> {
    let session = Session::new(Config::new("standalone-test").keep(Keep::Nothing))?;
    let net = session.net();
    let listener = TcpListener::bind(&net, "127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = runtime::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut asked = [0; 4];
        stream.read_exact(&mut asked).await?;
        stream.write_all(b"pong").await?;
        underneath::io::Result::Ok(asked)
    });

    let mut stream = TcpStream::connect(&net, address).await?;
    stream.write_all(b"ping").await?;
    let mut answer = [0; 4];
    stream.read_exact(&mut answer).await?;
    assert_eq!(&answer, b"pong");
    assert_eq!(
        &server.await.map_err(underneath::io::Error::other)??,
        b"ping"
    );
    Ok(())
}

/// Underneath under another name, as a crate that renames it in its
/// manifest has it.
mod renamed {
    use underneath as elsewhere;

    #[elsewhere::test(crate = "elsewhere")]
    async fn the_attribute_finds_the_crate_by_the_path_it_is_given() {
        let handle = elsewhere::runtime::spawn(async { 1 + 1 });
        assert_eq!(handle.await.ok(), Some(2));
    }
}
