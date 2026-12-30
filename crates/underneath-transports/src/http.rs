//! HTTP/1.1, as much of it as one request at a time to one server takes.

use std::io::{Error, ErrorKind, Result};

use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _};
#[cfg(any(
    test,
    feature = "dnstt",
    feature = "snowflake",
    feature = "fetch-bridges"
))]
use tokio::io::{AsyncWrite, AsyncWriteExt as _, BufReader};

/// The longest answer up to the end of its headers, and the longest line
/// between the pieces of a body.
const LONGEST_HEAD: u64 = 16 * 1024;

/// How many interim answers (1xx) may come before the answer.
const MOST_INTERIM: usize = 4;

/// A server's answer to a request.
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
    /// Whether the connection can carry another request.
    #[cfg_attr(
        not(any(test, feature = "meek", feature = "dnstt")),
        expect(dead_code, reason = "the service is asked once on a connection")
    )]
    pub(crate) stays: bool,
    /// How many seconds the server asks to be left alone for.
    #[cfg_attr(
        not(any(test, feature = "dnstt")),
        expect(dead_code, reason = "only a resolver is asked again and again")
    )]
    pub(crate) retry_after: Option<u64>,
    /// Whether it names another place to ask.
    #[cfg_attr(
        not(feature = "snowflake"),
        expect(dead_code, reason = "only a cache answers with one")
    )]
    pub(crate) leads_elsewhere: bool,
}

/// How the end of a body is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Length {
    Known(u64),
    Chunked,
    ToTheEnd,
}

/// Sends `head`, a request to its last empty line, with `body`, and reads the
/// answer, whose body may have `most` bytes.
#[cfg(any(
    test,
    feature = "dnstt",
    feature = "snowflake",
    feature = "fetch-bridges"
))]
pub(crate) async fn exchange<S>(
    stream: &mut BufReader<S>,
    head: &str,
    body: &[u8],
    most: usize,
) -> Result<Answer>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = [head.as_bytes(), body].concat();
    stream.write_all(&request).await?;
    stream.flush().await?;
    answer(stream, most).await
}

/// Reads the answer to a request that was sent, whose body may have `most`
/// bytes.
pub(crate) async fn answer<S: AsyncBufRead + Unpin>(stream: &mut S, most: usize) -> Result<Answer> {
    for _ in 0..=MOST_INTERIM {
        let read = read_head(stream).await?;
        let Head {
            status,
            stays,
            length,
            retry_after,
            leads_elsewhere,
        } = parsed(&read).ok_or_else(malformed)?;
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        let body = match length {
            _ if matches!(status, 101 | 204 | 304) => Vec::new(),
            Length::Known(length) => {
                let length = usize::try_from(length).map_err(|_| too_long())?;
                if length > most {
                    return Err(too_long());
                }
                let mut body = Vec::new();
                add(stream, length, &mut body).await?;
                body
            }
            Length::Chunked => chunked(stream, most).await?,
            Length::ToTheEnd => {
                let mut body = Vec::new();
                let limit = u64::try_from(most).unwrap_or(u64::MAX).saturating_add(1);
                (&mut *stream).take(limit).read_to_end(&mut body).await?;
                if body.len() > most {
                    return Err(too_long());
                }
                body
            }
        };
        return Ok(Answer {
            status,
            body,
            stays: stays && status != 101 && length != Length::ToTheEnd,
            retry_after,
            leads_elsewhere,
        });
    }
    Err(malformed())
}

/// Returns whether `open` is as the last answer left it: neither ended nor
/// with anything unasked for on it.
#[cfg(feature = "dnstt")]
pub(crate) async fn is_quiet<S: AsyncRead + AsyncWrite + Unpin>(open: &mut BufReader<S>) -> bool {
    tokio::time::timeout(std::time::Duration::ZERO, open.fill_buf())
        .await
        .is_err()
}

/// Reads an answer up to the end of its headers.
async fn read_head<S: AsyncBufRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let mut limited = stream.take(LONGEST_HEAD);
    let mut head = Vec::new();
    loop {
        let before = head.len();
        limited.read_until(b'\n', &mut head).await?;
        let line = head.get(before..).unwrap_or_default();
        if !line.ends_with(b"\n") {
            return Err(if limited.limit() == 0 {
                too_long()
            } else {
                ErrorKind::UnexpectedEof.into()
            });
        }
        if line == b"\r\n" || line == b"\n" {
            return Ok(head);
        }
    }
}

/// What an answer says before its body, as [`Answer`] has it.
struct Head {
    status: u16,
    stays: bool,
    length: Length,
    retry_after: Option<u64>,
    leads_elsewhere: bool,
}

fn parsed(head: &[u8]) -> Option<Head> {
    let head = std::str::from_utf8(head).ok()?;
    let mut lines = head.lines();
    let mut status = lines.next()?.splitn(3, ' ');
    let mut stays = match status.next()? {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return None,
    };
    let code = status.next()?;
    if code.len() != 3 || !code.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    let code = code.parse().ok()?;
    let mut known: Option<u64> = None;
    let mut chunked = false;
    let mut retry_after = None;
    let mut leads_elsewhere = false;
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':')?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|digit| digit.is_ascii_digit()) {
                return None;
            }
            let length = value.parse().ok()?;
            if known.is_some_and(|known| known != length) {
                return None;
            }
            known = Some(length);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // None but this one is asked for.
            if !value.eq_ignore_ascii_case("chunked") {
                return None;
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("retry-after") {
            // It can be a date too, which is left out.
            retry_after = value.parse().ok();
        } else if name.eq_ignore_ascii_case("location") {
            leads_elsewhere = true;
        } else if name.eq_ignore_ascii_case("connection") {
            stays &= !value
                .split(',')
                .any(|each| each.trim().eq_ignore_ascii_case("close"));
        }
    }
    let length = match (chunked, known) {
        // Both at once is how two servers are made to disagree.
        (true, Some(_)) => return None,
        (true, None) => Length::Chunked,
        (false, Some(length)) => Length::Known(length),
        (false, None) => Length::ToTheEnd,
    };
    Some(Head {
        status: code,
        stays,
        length,
        retry_after,
        leads_elsewhere,
    })
}

/// Reads a body sent in pieces, and the headers that may follow it.
async fn chunked<S: AsyncBufRead + Unpin>(stream: &mut S, most: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = read_line(stream).await?;
        let size = line.split(|byte| *byte == b';').next().unwrap_or_default();
        let size = std::str::from_utf8(size).map_err(|_| malformed())?.trim();
        if size.is_empty() || !size.bytes().all(|digit| digit.is_ascii_hexdigit()) {
            return Err(malformed());
        }
        let size = usize::from_str_radix(size, 16).map_err(|_| too_long())?;
        if size == 0 {
            // The headers that may follow, and the empty line that ends them.
            let mut left = LONGEST_HEAD;
            loop {
                let line = read_line(stream).await?;
                if line.is_empty() {
                    return Ok(body);
                }
                let length = u64::try_from(line.len()).unwrap_or(u64::MAX);
                left = left.checked_sub(length).ok_or_else(too_long)?;
            }
        }
        if body.len().saturating_add(size) > most {
            return Err(too_long());
        }
        add(stream, size, &mut body).await?;
        if !read_line(stream).await?.is_empty() {
            return Err(malformed());
        }
    }
}

/// Reads a line, and returns it without its end.
async fn read_line<S: AsyncBufRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut limited = stream.take(LONGEST_HEAD);
    limited.read_until(b'\n', &mut line).await?;
    if line.pop() != Some(b'\n') {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(line)
}

/// Reads `length` bytes into `body`, which grows as they come.
async fn add<S: AsyncRead + Unpin>(
    stream: &mut S,
    length: usize,
    body: &mut Vec<u8>,
) -> Result<()> {
    let limit = u64::try_from(length).unwrap_or(u64::MAX);
    if stream.take(limit).read_to_end(body).await? < length {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

fn malformed() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "the server's answer is not one of HTTP",
    )
}

fn too_long() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "the server's answer is longer than any it should give",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns what is read of `answer`, which the server ends after it.
    async fn read(answer: &[u8]) -> Result<Answer> {
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        far.write_all(answer).await.unwrap();
        far.shutdown().await.unwrap();
        exchange(&mut BufReader::new(near), "GET / HTTP/1.1\r\n\r\n", b"", 16).await
    }

    #[tokio::test]
    async fn a_body_is_read_in_each_form() {
        for (answer, body, stays) in [
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
                "hello",
                true,
            ),
            ("HTTP/1.1 200 OK\r\ncontent-length:0\r\n\r\n", "", true),
            ("HTTP/1.1 200 OK\r\n\r\nhello", "hello", false),
            ("HTTP/1.1 204 No Content\r\n\r\n", "", false),
            (
                "HTTP/1.1 200\r\nConnection: x, Close\r\nContent-Length: 5\r\n\r\nhello",
                "hello",
                false,
            ),
            (
                "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello",
                "hello",
                false,
            ),
            (
                "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx",
                "x",
                true,
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n\
                 3\r\nhel\r\n2;a=b\r\nlo\r\n0\r\nTrailer: x\r\n\r\n",
                "hello",
                true,
            ),
        ] {
            let read = read(answer.as_bytes()).await.unwrap();
            assert_eq!((read.body.as_slice(), read.stays), (body.as_bytes(), stays));
        }
        for (head, status, wait) in [
            ("404 Not Found\r\nRetry-After: Fri, 1 Jan", 404, None),
            ("429 Slow Down\r\nretry-after: 120", 429, Some(120)),
        ] {
            let answer = format!("HTTP/1.1 {head}\r\nContent-Length: 0\r\n\r\n");
            let read = read(answer.as_bytes()).await.unwrap();
            assert_eq!((read.status, read.retry_after), (status, wait));
        }
    }

    #[tokio::test]
    async fn what_is_no_answer_or_too_much_of_one_fails() {
        let long = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "x".repeat(20_000));
        let interim = "HTTP/1.1 100 Continue\r\n\r\n".repeat(9);
        let trailers = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n{}\r\n",
            "a: 0123456789\r\n".repeat(2000)
        );
        for answer in [
            "",
            "HTTP/1.1 200 OK\r\n",
            "SSH-2.0-x\r\n\r\n",
            "HTTP/1.1 2000 OK\r\n\r\n",
            "HTTP/1.1 +20 OK\r\n\r\n",
            "HTTP/1.1 200 OK\r\nnothing\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhell",
            "HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
            "HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n01234567890123456",
            "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n01234567890123456",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nz\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhello\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffffff\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n11\r\n01234567890123456\r\n",
            &long,
            &interim,
            &trailers,
        ] {
            let cut: String = answer.chars().take(80).collect();
            assert!(read(answer.as_bytes()).await.is_err(), "{cut:?}");
        }
    }
}
