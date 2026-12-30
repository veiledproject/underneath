//! A client against a server of the tests' own, over streams in memory.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustls::version::TLS13;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, duplex};

use super::*;
use crate::site::Site;

/// What the server does with one connection.
#[derive(Clone, Copy)]
struct Manner {
    /// How many requests it answers before it closes the connection.
    answers: usize,
    /// Whether it says so with its last answer.
    says: bool,
    /// How many requests of all it answers with an error, and how many it
    /// takes before them.
    errors: usize,
    before: usize,
}

const PLAIN: Manner = Manner {
    answers: usize::MAX,
    says: false,
    errors: 0,
    before: 0,
};

/// A server that sends back what each session sends, and what it saw.
#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    requests: Mutex<Vec<(String, usize)>>,
}

impl Seen {
    fn requests(&self) -> Vec<(String, usize)> {
        self.requests.lock().unwrap().clone()
    }
}

/// Answers the requests on `stream` as `manner` says.
async fn answer(site: Arc<Site>, stream: DuplexStream, manner: Manner, seen: Arc<Seen>) {
    seen.connections.fetch_add(1, Ordering::SeqCst);
    let Some(stream) = site.accept(stream, &TLS13).await else {
        return;
    };
    let mut stream = BufReader::new(stream);
    for answered in 1..=manner.answers {
        let (mut head, mut length) = (String::new(), 0);
        loop {
            let before = head.len();
            if stream.read_line(&mut head).await.unwrap_or(0) == 0 {
                return;
            }
            let line = &head[before..];
            if let Some(value) = line.strip_prefix("Content-Length: ") {
                length = value.trim().parse().unwrap();
            }
            if line == "\r\n" {
                break;
            }
        }
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.unwrap();
        let count = {
            let mut requests = seen.requests.lock().unwrap();
            requests.push((head, length));
            requests.len()
        };
        let answer = if (1..=manner.errors).contains(&count.saturating_sub(manner.before)) {
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".to_vec()
        } else {
            let last = manner.says && answered == manner.answers;
            let says = if last { "Connection: close\r\n" } else { "" };
            let head = format!("HTTP/1.1 200 OK\r\n{says}Content-Length: {length}\r\n\r\n");
            [head.as_bytes(), &body].concat()
        };
        stream.write_all(&answer).await.unwrap();
        stream.flush().await.unwrap();
    }
    let _ = stream.shutdown().await;
}

fn bridge(parameters: &[(&str, &str)]) -> Bridge {
    Bridge::read(parameters.iter().copied()).unwrap_or_else(|mistake| panic!("{mistake}"))
}

const LINE: [(&str, &str); 2] = [
    ("url", "https://meek.example/a/path"),
    ("front", "front.example"),
];

/// Connects to a server for the front's name that behaves as `manner` says.
async fn connected(manner: Manner) -> (Result<Carried>, Arc<Seen>) {
    let site = Arc::new(Site::new("front.example", 2020..2120));
    let seen = Arc::new(Seen::default());
    let (roots, saw) = (site.roots.clone(), Arc::clone(&seen));
    let connect: Connect<DuplexStream> = Box::new(move || {
        let (near, far) = duplex(4096);
        tokio::spawn(answer(Arc::clone(&site), far, manner, Arc::clone(&saw)));
        Box::pin(async { Ok(near) })
    });
    (
        shake_hands_trusting(bridge(&LINE), roots, connect).await,
        seen,
    )
}

/// Sends `length` bytes both ways at once, and returns them as they came.
async fn echoed(stream: Carried, length: usize) -> Result<()> {
    let sent: Vec<u8> = (0..251).cycle().take(length).collect();
    let (mut reads, mut writes) = tokio::io::split(stream);
    let mut back = vec![0; length];
    let (written, read) = tokio::join!(
        async {
            writes.write_all(&sent).await?;
            writes.flush().await
        },
        reads.read_exact(&mut back)
    );
    written?;
    read?;
    assert!(back == sent, "other bytes came back");
    Ok(())
}

#[tokio::test]
async fn bytes_are_carried_by_requests_of_one_session_for_the_name_inside() {
    let (stream, seen) = connected(PLAIN).await;
    echoed(stream.unwrap(), 300_000).await.unwrap();
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
    let requests = seen.requests();
    assert_eq!(
        requests.iter().map(|(_, length)| length).sum::<usize>(),
        300_000
    );
    assert!(requests.iter().all(|(_, length)| *length <= MOST));
    let session = |head: &str| {
        assert!(
            head.starts_with("POST /a/path HTTP/1.1\r\nHost: meek.example\r\n"),
            "{head}"
        );
        assert!(!head.contains("front.example"));
        let (_, rest) = head.split_once("X-Session-Id: ").unwrap();
        rest.lines().next().unwrap().to_owned()
    };
    let first = session(&requests.first().unwrap().0);
    assert_eq!(first.len(), 44);
    assert!(requests.iter().all(|(head, _)| session(head) == first));
}

/// Whether it says so or not, and however often.
#[tokio::test]
async fn a_connection_the_server_closes_is_replaced_and_nothing_is_lost() {
    for (answers, says) in [(1, true), (2, false), (3, true)] {
        let manner = Manner {
            answers,
            says,
            ..PLAIN
        };
        let (stream, seen) = connected(manner).await;
        echoed(stream.unwrap(), 400_000).await.unwrap();
        assert!(seen.connections.load(Ordering::SeqCst) > 2);
        let carried: usize = seen.requests().iter().map(|(_, length)| length).sum();
        assert_eq!(carried, 400_000);
    }
}

#[tokio::test(start_paused = true)]
async fn the_server_is_asked_less_and_less_often_while_nothing_comes() {
    let (stream, seen) = connected(PLAIN).await;
    let mut stream = stream.unwrap();
    let mut byte = [0];
    let quiet = tokio::time::timeout(Duration::from_secs(60), stream.read(&mut byte)).await;
    assert!(quiet.is_err());
    // Some twenty waits up to five seconds, which take twenty in all, and then
    // one for each five seconds.
    let asked = seen.requests().len();
    assert!((24..=32).contains(&asked), "{asked} requests in a minute");
    // Something to send goes at once.
    let began = Instant::now();
    stream.write_all(b"x").await.unwrap();
    stream.read_exact(&mut byte).await.unwrap();
    assert_eq!(byte, *b"x");
    assert!(began.elapsed() < Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn a_provider_that_errs_is_asked_again_and_not_forever() {
    let twice = Manner { errors: 2, ..PLAIN };
    let (stream, _) = connected(twice).await;
    echoed(stream.unwrap(), 10).await.unwrap();
    let (stream, seen) = connected(Manner { errors: 9, ..PLAIN }).await;
    assert_eq!(stream.err().unwrap().kind(), ErrorKind::InvalidData);
    assert_eq!(seen.requests().len(), TRIES);
}

/// What comes after a body that did not arrive must not be taken for it.
#[tokio::test(start_paused = true)]
async fn an_error_among_requests_under_way_loses_nothing_unseen() {
    // The one that carries something fails, and is made again.
    let all = Manner {
        errors: 2,
        before: 1,
        ..PLAIN
    };
    let (stream, _) = connected(all).await;
    echoed(stream.unwrap(), 10).await.unwrap();
    // One fails, and those after it arrive.
    let one = Manner {
        errors: 1,
        before: 3,
        ..PLAIN
    };
    let (stream, _) = connected(one).await;
    let error = echoed(stream.unwrap(), 20 * MOST).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
}

/// A server that answers only once several requests have come shows that the
/// client does not wait for each answer.
#[tokio::test(start_paused = true)]
async fn requests_are_made_while_others_wait_for_their_answers() {
    let site = Arc::new(Site::new("front.example", 2020..2120));
    let roots = site.roots.clone();
    let connect: Connect<DuplexStream> = Box::new(move || {
        let (near, far) = duplex(4096);
        let site = Arc::clone(&site);
        tokio::spawn(async move {
            let mut stream = BufReader::new(site.accept(far, &TLS13).await.unwrap());
            let mut asked = 0;
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                if line != "\r\n" {
                    continue;
                }
                asked += 1;
                // The first alone, and then four at a time.
                if asked == 1 {
                    let empty = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                    stream.write_all(empty).await.unwrap();
                } else if asked == 5 {
                    let four = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx".repeat(4);
                    stream.write_all(&four).await.unwrap();
                }
                stream.flush().await.unwrap();
            }
        });
        Box::pin(async { Ok(near) })
    });
    let mut stream = shake_hands_trusting(bridge(&LINE), roots, connect)
        .await
        .unwrap();
    let mut four = [0; 4];
    stream.read_exact(&mut four).await.unwrap();
    assert_eq!(&four, b"xxxx");
}

#[tokio::test]
async fn a_server_that_goes_away_ends_the_stream_with_an_error() {
    let site = Arc::new(Site::new("front.example", 2020..2120));
    let (roots, times) = (site.roots.clone(), AtomicUsize::new(0));
    let connect: Connect<DuplexStream> = Box::new(move || {
        if times.fetch_add(1, Ordering::SeqCst) > 0 {
            return Box::pin(async { Err(ErrorKind::ConnectionRefused.into()) });
        }
        let (near, far) = duplex(4096);
        let once = Manner {
            answers: 1,
            ..PLAIN
        };
        tokio::spawn(answer(Arc::clone(&site), far, once, Arc::default()));
        Box::pin(async { Ok(near) })
    });
    let mut stream = shake_hands_trusting(bridge(&LINE), roots, connect)
        .await
        .unwrap();
    let error = stream.read(&mut [0]).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
    // Told once, it is an end.
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    assert!(stream.write_all(b"x").await.is_err());
}

#[test]
fn a_line_is_read_and_what_is_wrong_with_one_is_named() {
    let read = bridge(&LINE);
    assert_eq!(read.server(), ("front.example", 443));
    assert_eq!(
        (read.host.as_str(), read.path.as_str()),
        ("meek.example", "/a/path")
    );
    let plain = bridge(&[("url", "https://meek.example:8443/"), ("utls", "none")]);
    assert_eq!(plain.server(), ("meek.example", 8443));
    assert_eq!(plain.host, "meek.example:8443");
    for (line, wrong) in [
        (&[][..], "no url"),
        (&[("url", "http://meek.example/")], "not an https address"),
        (&[("url", "https://a b/")], "not an https address"),
        (
            &[("url", "https://meek.example/"), ("front", "a b")],
            "front",
        ),
        (
            &[("url", "https://meek.example/"), ("front", "a\r\nX: y")],
            "front",
        ),
    ] {
        let mistake = Bridge::read(line.iter().copied()).err().unwrap();
        assert!(mistake.contains(wrong), "{mistake}");
    }
}

#[test]
fn a_line_pins_a_certificate_as_one_of_webtunnel_does() {
    let hash = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    let [url, front] = LINE;
    assert!(bridge(&LINE).pinned.is_none());
    let pinned = bridge(&[url, front, ("cert", hash)]).pinned.unwrap();
    assert!(pinned.iter().copied().eq(0..32));
    for wrong in ["", "AAEC", &hash[1..]] {
        assert!(Bridge::read([url, front, ("cert", wrong)]).is_err());
    }
}
