//! Amazon's SQS as a way to the broker: the offer goes to a queue the broker
//! reads, and the answer comes in one it makes for this client.

use std::io::{Error, ErrorKind, Result};
use std::time::{Duration, SystemTime};

use aws_lc_rs::{digest, hmac};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};

use super::broker::{in_time, malformed};
use super::identity::Date;
use super::json;
use crate::http::{Answer, exchange};
use crate::web::Address;

pub(super) const UNREADABLE: &str =
    "the sqsqueue of a snowflake bridge line is not the address of a queue";

/// How long one request takes at most, but for one that waits for a message.
const PATIENCE: Duration = Duration::from_secs(10);

/// How often, and how many times, the queue of the answer is looked for, and
/// for how long and how often a message in it is waited for.
const PAUSE: Duration = Duration::from_millis(400);
const TRIES: usize = 20;
const WAITS: u64 = 20;
const MOST_WAITS: usize = 5;

/// The longest answer: a message has at most 256 KiB, here in quotes.
const LONGEST: usize = 0x10_0000;

/// The queue the broker reads, and the key its line gives for it.
pub(super) struct Queue {
    url: String,
    host: String,
    region: String,
    id: String,
    secret: String,
}

impl Queue {
    pub(super) fn read(
        url: &str,
        credentials: Option<&str>,
    ) -> std::result::Result<Self, &'static str> {
        const CREDENTIALS: &str =
            "the sqscreds of a snowflake bridge line are missing or cannot be read";
        let address = Address::read(url).ok_or(UNREADABLE)?;
        let host = address.host.to_ascii_lowercase();
        let region = host
            .strip_prefix("sqs.")
            .and_then(|host| host.strip_suffix(".amazonaws.com"))
            .filter(|region| {
                let is_part =
                    |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
                !region.is_empty() && region.bytes().all(is_part)
            })
            .ok_or(UNREADABLE)?
            .to_owned();
        if address.port != 443 {
            return Err(UNREADABLE);
        }
        let text = credentials
            .and_then(crate::base64::decode_all)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or(CREDENTIALS)?;
        let part = |key| {
            let part = json::string(json::member(&text, key)?)?;
            let is_visible = !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_graphic());
            is_visible.then_some(part)
        };
        Ok(Self {
            url: url.to_owned(),
            region,
            id: part("aws-access-key-id").ok_or(CREDENTIALS)?,
            secret: part("aws-secret-key").ok_or(CREDENTIALS)?,
            host,
        })
    }

    /// Sends `request` to the broker, and returns its answer.
    pub(super) async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        open: &mut BufReader<S>,
        request: &str,
    ) -> Result<Vec<u8>> {
        let mut client = [0; 8];
        aws_lc_rs::rand::fill(&mut client).map_err(Error::other)?;
        let client = format!("{:016x}", u64::from_be_bytes(client));
        let body = format!(
            "{{\"QueueUrl\":{},\"MessageBody\":{},\"MessageAttributes\":{{\"ClientID\":\
             {{\"DataType\":\"String\",\"StringValue\":\"{client}\"}}}}}}",
            json::quoted(&self.url),
            json::quoted(request)
        );
        let sent = self.asks(open, "SendMessage", &body, PATIENCE).await?;
        if sent.status != 200 {
            return Err(refused());
        }
        let name = format!("{{\"QueueName\":\"snowflake-client-{client}\"}}");
        let mut place = None;
        for _ in 0..TRIES {
            tokio::time::sleep(PAUSE).await;
            // Until the broker has made it, it is unknown.
            let found = self.asks(open, "GetQueueUrl", &name, PATIENCE).await?;
            if found.status == 200 {
                place = text(&found.body, "QueueUrl");
                break;
            }
        }
        let place = place.ok_or_else(refused)?;
        let body = format!(
            "{{\"QueueUrl\":{},\"MaxNumberOfMessages\":1,\"WaitTimeSeconds\":{WAITS}}}",
            json::quoted(&place)
        );
        let patience = PATIENCE.saturating_add(Duration::from_secs(WAITS));
        for _ in 0..MOST_WAITS {
            let came = self.asks(open, "ReceiveMessage", &body, patience).await?;
            if came.status != 200 {
                return Err(refused());
            }
            let came = std::str::from_utf8(&came.body).map_err(|_| malformed())?;
            let message = json::member(came, "Messages").and_then(json::first_of);
            if let Some(message) = message {
                let body = json::member(message, "Body").and_then(json::string);
                return body.map(String::into_bytes).ok_or_else(malformed);
            }
        }
        Err(refused())
    }

    /// Asks the service for `action`.
    async fn asks<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        open: &mut BufReader<S>,
        action: &str,
        body: &str,
        patience: Duration,
    ) -> Result<Answer> {
        let head = self.head(action, body, SystemTime::now());
        in_time(patience, exchange(open, &head, body.as_bytes(), LONGEST)).await
    }

    /// Returns the head of a request, signed as Amazon asks (Signature
    /// Version 4).
    fn head(&self, action: &str, body: &str, now: SystemTime) -> String {
        let date = Date::of(now);
        let day = format!("{:04}{:02}{:02}", date.year, date.month, date.day);
        let time = format!("{day}T{}Z", date.clock);
        let signed = "content-type;host;x-amz-date;x-amz-target";
        let target = format!("AmazonSQS.{action}");
        let canonical = format!(
            "POST\n/\n\n\
             content-type:application/x-amz-json-1.0\n\
             host:{}\n\
             x-amz-date:{time}\n\
             x-amz-target:{target}\n\n\
             {signed}\n{}",
            self.host,
            hash(body)
        );
        let scope = format!("{day}/{}/sqs/aws4_request", self.region);
        let to_sign = format!("AWS4-HMAC-SHA256\n{time}\n{scope}\n{}", hash(&canonical));
        let signature = in_hex(&sign(&self.secret, &day, &self.region, "sqs", &to_sign));
        format!(
            "POST / HTTP/1.1\r\n\
             Host: {}\r\n\
             Content-Type: application/x-amz-json-1.0\r\n\
             Content-Length: {}\r\n\
             X-Amz-Date: {time}\r\n\
             X-Amz-Target: {target}\r\n\
             Authorization: AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, \
             Signature={signature}\r\n\r\n",
            self.host,
            body.len(),
            self.id
        )
    }
}

/// Signs `text` with a key made of `secret` for one day, region and service.
fn sign(secret: &str, day: &str, region: &str, service: &str, text: &str) -> Vec<u8> {
    let first = format!("AWS4{secret}").into_bytes();
    [day, region, service, "aws4_request", text]
        .into_iter()
        .fold(first, |key, part| {
            let key = hmac::Key::new(hmac::HMAC_SHA256, &key);
            hmac::sign(&key, part.as_bytes()).as_ref().to_vec()
        })
}

fn hash(text: &str) -> String {
    in_hex(digest::digest(&digest::SHA256, text.as_bytes()).as_ref())
}

fn in_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        // Writing to a string cannot fail.
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// Returns the text of `key` in the object `body`.
fn text(body: &[u8], key: &str) -> Option<String> {
    json::string(json::member(std::str::from_utf8(body).ok()?, key)?)
}

fn refused() -> Error {
    Error::new(
        ErrorKind::ConnectionRefused,
        "the queue that leads to snowflake's broker refuses the request, or brings no answer",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of Amazon's documents for deriving a key and signing.
    #[test]
    fn a_text_is_signed_as_amazon_does() {
        let secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
        let text = "AWS4-HMAC-SHA256\n20150830T123600Z\n\
                    20150830/us-east-1/iam/aws4_request\n\
                    f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59";
        assert_eq!(
            in_hex(&sign(secret, "20150830", "us-east-1", "iam", text)),
            "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    fn queue() -> Queue {
        let credentials =
            crate::base64::encode(br#"{"aws-access-key-id":"AK","aws-secret-key":"S/K"}"#);
        let url = "https://sqs.us-east-1.amazonaws.com/123/broker";
        Queue::read(url, Some(&credentials)).unwrap()
    }

    #[test]
    fn a_queue_is_read_from_a_line() {
        let queue = queue();
        assert_eq!(
            (&*queue.region, &*queue.id, &*queue.secret),
            ("us-east-1", "AK", "S/K")
        );
        let head = queue.head("SendMessage", "{}", SystemTime::UNIX_EPOCH);
        assert!(head.contains("X-Amz-Date: 19700101T000000Z\r\n"));
        assert!(head.contains("Credential=AK/19700101/us-east-1/sqs/aws4_request,"));
        for url in [
            "https://sqs.evil.example/",
            "https://sqs..amazonaws.com/",
            "https://sqs.a.b.amazonaws.com/",
        ] {
            assert_eq!(Queue::read(url, Some("e30=")).err(), Some(UNREADABLE));
        }
        let url = "https://sqs.eu.amazonaws.com/1/2";
        for credentials in [None, Some("e30="), Some("%")] {
            assert!(Queue::read(url, credentials).is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_offer_goes_out_and_the_answer_comes_back() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (near, mut far) = tokio::io::duplex(0x1_0000);
        let service = async {
            let answers = [
                ("SendMessage", 200, r#"{"MessageId":"1"}"#),
                ("GetQueueUrl", 400, r#"{"__type":"QueueDoesNotExist"}"#),
                ("GetQueueUrl", 200, r#"{"QueueUrl":"https://q/1"}"#),
                ("ReceiveMessage", 200, "{}"),
                (
                    "ReceiveMessage",
                    200,
                    r#"{"Messages":[{"Body":"the \"answer\""}]}"#,
                ),
            ];
            for (action, status, answer) in answers {
                let mut buffer = vec![0; 4096];
                let length = far.read(&mut buffer).await.unwrap();
                buffer.truncate(length);
                let request = String::from_utf8(buffer).unwrap();
                assert!(
                    request.contains(&format!("AmazonSQS.{action}\r\n")),
                    "{request}"
                );
                let length = answer.len();
                let answer =
                    format!("HTTP/1.1 {status} X\r\nContent-Length: {length}\r\n\r\n{answer}");
                far.write_all(answer.as_bytes()).await.unwrap();
            }
        };
        let queue = queue();
        let mut open = BufReader::new(near);
        let (answer, ()) = tokio::join!(queue.exchange(&mut open, "an offer"), service);
        assert_eq!(answer.unwrap(), b"the \"answer\"");
    }
}
