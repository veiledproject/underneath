//! An async server that listens through Underneath and serves each
//! connection on a task of its own.

use underneath::io::{self, AsyncWriteExt};
use underneath::net::TcpListener;
use underneath::{Config, Session, runtime};

#[underneath::main]
async fn main() -> io::Result<()> {
    let session = Session::new(Config::new("standalone-server"))?;
    let listener = TcpListener::bind(&session.net(), "127.0.0.1:8080").await?;
    loop {
        let (mut stream, peer) = listener.accept().await?;
        runtime::spawn(async move {
            let (mut reader, mut writer) = stream.split();
            if let Err(error) = io::copy(&mut reader, &mut writer).await {
                eprintln!("{peer}: {error}");
            }
            let _ = stream.shutdown().await;
        });
    }
}
