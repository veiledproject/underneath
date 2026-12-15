//! A blocking client, with no async code at all. It is only compiled,
//! never run.

use underneath::io::{self, Read, Write};
use underneath::net::blocking::TcpStream;
use underneath::{Config, Session};

fn main() -> io::Result<()> {
    let session = Session::new(Config::new("standalone-blocking-client"))?;
    let mut stream = TcpStream::connect(&session.net(), "example.com:80")?;
    stream.write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")?;
    let mut page = String::new();
    stream.take(1 << 20).read_to_string(&mut page)?;
    println!("{page}");
    Ok(())
}
