//! Snowflake's broker, which gives a client a volunteer: the client sends it
//! an offer of WebRTC, and it answers with that of a volunteer.
//!
//! It is reached over HTTPS, by its own name or behind another's, through a
//! cache of AMP pages, or through a queue of Amazon's SQS. Whoever watches
//! sees a connection to that service.

use std::io::{Error, ErrorKind, Result};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::BufReader;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::{amp, json, sqs};
use crate::http::{Answer, exchange};
use crate::web::{self, Address};
use crate::{Connect, Server};

/// The longest answer of the broker, as its own client has it.
const LONGEST: usize = 100_000;

/// How long the broker may take: it answers within some seconds, whether it
/// has a volunteer or not.
const PATIENCE: Duration = Duration::from_secs(15);

/// How long one name may take to be connected to while there is another.
const NEXT: Duration = Duration::from_secs(4);

/// The most names a line may give to connect to.
const MOST_DOORS: usize = 16;

/// How the broker is reached.
pub(super) struct Broker {
    /// Where to connect: any of them leads to it.
    doors: Vec<Door>,
    /// Which of them is next.
    next: AtomicUsize,
    way: Way,
}

struct Door {
    host: String,
    port: u16,
    name: ServerName<'static>,
}

enum Way {
    /// Asked itself, by the name in the request and the folder of its paths.
    Itself {
        host: String,
        folder: String,
    },
    /// Asked by the cache at `host`, which `path` tells where the broker is.
    Cache {
        host: String,
        path: String,
    },
    Queue(sqs::Queue),
}

/// A connection to the broker, or to what leads to it.
pub(super) type Open<S> = BufReader<TlsStream<S>>;

impl Broker {
    /// Reads how to reach the broker from the parameters of a line.
    pub(super) fn read(
        url: Option<&str>,
        fronts: &[&str],
        cache: Option<&str>,
        queue: Option<(&str, Option<&str>)>,
    ) -> std::result::Result<Self, &'static str> {
        let at = |address: &Address<'_>| {
            Some(Door {
                host: address.host.to_owned(),
                port: address.port,
                name: web::name(address.host)?,
            })
        };
        let (own, way) = if let Some((url, credentials)) = queue {
            let queue = sqs::Queue::read(url, credentials)?;
            let address = Address::read(url).ok_or(sqs::UNREADABLE)?;
            (at(&address).ok_or(sqs::UNREADABLE)?, Way::Queue(queue))
        } else {
            const URL: &str = "the url of a snowflake bridge line is not an https address";
            let url =
                url.ok_or("a snowflake bridge line names no broker: it has no url or sqsqueue")?;
            let address = Address::read(url).ok_or(URL)?;
            let broker = at(&address).ok_or(URL)?;
            // As a link on the page at the address would lead.
            let folder = address
                .path
                .rsplit_once('/')
                .map_or("", |(folder, _)| folder);
            let folder = web::escaped(&format!("{folder}/")).ok_or(URL)?;
            let host = web::host_header(&broker.name, broker.port);
            if let Some(cache) = cache {
                const CACHE: &str = "the ampcache of a snowflake bridge line is not an https address, or cannot \
                     hold the broker's";
                let cache = Address::read(cache).ok_or(CACHE)?;
                if address.port != 443 {
                    return Err(CACHE);
                }
                let place = format!("{}.{}", amp::label(address.host).ok_or(CACHE)?, cache.host);
                let path = web::escaped(cache.path.trim_end_matches('/')).ok_or(CACHE)?;
                let door = Address {
                    host: &place,
                    port: cache.port,
                    path: "/",
                };
                let door = at(&door).ok_or(CACHE)?;
                let host = web::host_header(&door.name, door.port);
                let path = format!("{path}/c/s/{}{folder}", address.host);
                (door, Way::Cache { host, path })
            } else {
                (broker, Way::Itself { host, folder })
            }
        };
        // Amazon's service is asked by its own name alone.
        let doors = if fronts.is_empty() || matches!(way, Way::Queue(_)) {
            vec![own]
        } else {
            if fronts.len() > MOST_DOORS {
                return Err("a snowflake bridge line has more than sixteen fronts");
            }
            fronts
                .iter()
                .map(|front| {
                    let url = format!("https://{front}/");
                    let address = Address::read(&url).filter(|address| address.path == "/")?;
                    at(&address)
                })
                .collect::<Option<_>>()
                .ok_or("a front of a snowflake bridge line is not a name")?
        };
        let mut first = [0; 1];
        // Any will do if there is no chance.
        let _ = aws_lc_rs::rand::fill(&mut first);
        Ok(Self {
            doors,
            next: AtomicUsize::new(usize::from(first[0])),
            way,
        })
    }

    pub(super) fn servers(&self) -> impl Iterator<Item = Server<'_>> {
        self.doors.iter().map(|door| Server {
            host: &door.host,
            port: door.port,
            datagrams: false,
        })
    }

    /// Connects to the broker, by each of the names in turn until one answers.
    pub(super) async fn reach<C: Connect>(
        &self,
        connect: &C,
        tls: &TlsConnector,
    ) -> Result<Open<C::Stream>> {
        let mut failure = ErrorKind::NotFound.into();
        for tried in 1..=self.doors.len() {
            let next = self.next.fetch_add(1, Ordering::Relaxed);
            let place = next.checked_rem(self.doors.len()).unwrap_or(0);
            let Some(door) = self.doors.get(place) else {
                break;
            };
            let connecting = async {
                let stream = connect.stream(place).await?;
                let stream = tls.connect(door.name.clone(), stream).await;
                stream.map_err(web::failed)
            };
            let patience = if tried < self.doors.len() {
                NEXT
            } else {
                PATIENCE
            };
            match tokio::time::timeout(patience, connecting).await {
                Ok(Ok(stream)) => return Ok(BufReader::new(stream)),
                Ok(Err(error)) => failure = error,
                Err(_) => failure = silent(),
            }
        }
        Err(failure)
    }

    /// Sends an offer over a connection, and returns the answer of a volunteer:
    /// its description.
    pub(super) async fn ask<C: Connect>(
        &self,
        mut open: Open<C::Stream>,
        offer: &str,
        nat: &str,
        bridge: &str,
    ) -> Result<String> {
        let offer = format!("{{\"type\":\"offer\",\"sdp\":{}}}", json::quoted(offer));
        let request = format!(
            "1.0\n{{\"offer\":{},\"nat\":\"{nat}\",\"fingerprint\":\"{bridge}\"}}",
            json::quoted(&offer)
        );
        let answer = match &self.way {
            Way::Itself { host, folder } => {
                let head = format!(
                    "POST {folder}client HTTP/1.1\r\n\
                     Host: {host}\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    request.len()
                );
                let asking = exchange(&mut open, &head, request.as_bytes(), LONGEST);
                in_time(PATIENCE, asking).await.and_then(good)?.body
            }
            Way::Cache { host, path } => {
                let mut fresh = [0; 9];
                aws_lc_rs::rand::fill(&mut fresh).map_err(Error::other)?;
                // One the cache has not kept, so that it asks the broker.
                let head = format!(
                    "GET {path}amp/client/0{}/{} HTTP/1.1\r\n\
                     Host: {host}\r\n\
                     Connection: close\r\n\r\n",
                    amp::for_a_path(&fresh),
                    amp::for_a_path(request.as_bytes()),
                );
                let asking = exchange(&mut open, &head, &[], LONGEST);
                let answer = in_time(PATIENCE, asking).await.and_then(good)?;
                if answer.leads_elsewhere {
                    return Err(malformed());
                }
                amp::page(&answer.body).ok_or_else(malformed)?
            }
            Way::Queue(queue) => queue.exchange(&mut open, &request).await?,
        };
        let answer = String::from_utf8(answer).map_err(|_| malformed())?;
        read(&answer)
    }
}

/// Reads the broker's answer.
fn read(answer: &str) -> Result<String> {
    let text = |key| {
        let value = json::member(answer, key)?;
        json::string(value).filter(|text| !text.is_empty())
    };
    match text("answer") {
        Some(answer) => {
            let sdp = json::member(&answer, "sdp").and_then(json::string);
            sdp.ok_or_else(malformed)
        }
        None if text("error").is_some() => Err(Error::new(
            ErrorKind::ConnectionRefused,
            "snowflake's broker has no volunteer for now, or does not know the bridge",
        )),
        None => Err(malformed()),
    }
}

/// Returns `answer` if it is one of success.
fn good(answer: Answer) -> Result<Answer> {
    if answer.status == 200 {
        Ok(answer)
    } else {
        Err(Error::new(
            ErrorKind::ConnectionRefused,
            "snowflake's broker, or what leads to it, refuses the request",
        ))
    }
}

/// Waits for an answer for `patience`.
pub(super) async fn in_time<T>(
    patience: Duration,
    asking: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(patience, asking)
        .await
        .map_err(|_| silent())?
        .map_err(web::failed)
}

fn silent() -> Error {
    Error::new(
        ErrorKind::TimedOut,
        "snowflake's broker did not answer in time",
    )
}

pub(super) fn malformed() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "what answers in the place of snowflake's broker is not it",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_says_who_the_volunteer_is_or_why_there_is_none() {
        let good = r#"{"answer":"{\"type\":\"answer\",\"sdp\":\"v=0\\r\\n\"}"}"#;
        assert_eq!(read(good).unwrap(), "v=0\r\n");
        let none = read(r#"{"error":"no snowflake proxies currently available"}"#);
        assert_eq!(none.unwrap_err().kind(), ErrorKind::ConnectionRefused);
        for wrong in ["", "{}", r#"{"answer":""}"#, r#"{"answer":"{}"}"#, "<html>"] {
            assert_eq!(read(wrong).unwrap_err().kind(), ErrorKind::InvalidData);
        }
    }

    #[test]
    fn a_line_says_where_to_connect() {
        let places = |broker: &Broker| -> Vec<String> {
            broker
                .servers()
                .map(|server| format!("{}:{}", server.host, server.port))
                .collect()
        };
        let url = Some("https://broker.example/a/page");
        let itself = Broker::read(url, &[], None, None).unwrap();
        assert_eq!(places(&itself), ["broker.example:443"]);
        assert!(matches!(&itself.way, Way::Itself { host, folder }
            if host == "broker.example" && folder == "/a/"));
        let fronts = ["one.example", "two.example:8443"];
        let fronted = Broker::read(url, &fronts, None, None).unwrap();
        assert_eq!(places(&fronted), ["one.example:443", "two.example:8443"]);
        let cache = Some("https://cdn.example/x/");
        let cached = Broker::read(url, &[], cache, None).unwrap();
        assert_eq!(places(&cached), ["broker-example.cdn.example:443"]);
        assert!(matches!(&cached.way, Way::Cache { path, .. }
            if path == "/x/c/s/broker.example/a/"));
        assert!(Broker::read(Some("https://b.example:1/"), &[], cache, None).is_err());
        assert!(Broker::read(Some("http://b.example/"), &[], None, None).is_err());
        assert!(Broker::read(url, &["a/b"], None, None).is_err());
        assert!(Broker::read(None, &[], None, None).is_err());
    }
}
