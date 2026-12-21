//! Bounded NATS wire framing for the ledger publisher.

use std::io;

use serde::{de::IgnoredAny, Deserialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

const MAX_LINE_BYTES: u64 = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_TOKEN_BYTES: usize = 1024;

/// Server capabilities needed for the ledger connection handshake.
#[derive(Deserialize)]
pub(super) struct Info {
    /// Server challenge for NKey authentication, if advertised.
    pub(super) nonce: Option<String>,
    /// Whether the server requires TLS.
    #[serde(default)]
    pub(super) tls_required: bool,
    /// Whether the server supports header-bearing messages.
    #[serde(default)]
    pub(super) headers: bool,
}

/// A server frame relevant to the ledger connection.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Frame {
    /// Server keepalive request.
    Ping,
    /// Server keepalive response.
    Pong,
    /// A successful command response or an asynchronous INFO update.
    Other,
    /// The broker denied publication to a literal subject.
    PublishDenied {
        /// Subject for the denied publication.
        subject: String,
    },
    /// A message on the acknowledgment subscription.
    Ack {
        /// Reply inbox, used to correlate the acknowledgment.
        subject: String,
        /// Whether JetStream confirmed a stored or duplicate publication.
        accepted: bool,
    },
}

/// Read the server's initial INFO frame, ignoring unneeded fields.
pub(super) async fn read_info<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<Info> {
    let line = read_line(reader).await?;
    match line.split_once([' ', '\t']) {
        Some(("INFO", body)) => parse_info(body),
        _ => Err(invalid_frame()),
    }
}

/// Encode one header-bearing publication with a JetStream deduplication ID.
pub(super) fn hpub(subject: &str, inbox: &str, id: &str, payload: &[u8]) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid ledger publication");
    if !valid_subject(subject)
        || !valid_subject(inbox)
        || !(1..=MAX_TOKEN_BYTES).contains(&id.len())
        || id.trim() != id
        || id.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    let headers = format!("NATS/1.0\r\nNats-Msg-Id: {id}\r\n\r\n");
    let total = payload
        .len()
        .checked_add(headers.len())
        .filter(|size| *size <= MAX_BODY_BYTES)
        .ok_or_else(invalid)?;
    let line = format!("HPUB {subject} {inbox} {} {total}\r\n", headers.len());
    let mut frame = Vec::with_capacity(line.len() + total + 2);
    frame.extend_from_slice(line.as_bytes());
    frame.extend_from_slice(headers.as_bytes());
    frame.extend_from_slice(payload);
    frame.extend_from_slice(b"\r\n");
    Ok(frame)
}

/// Read one complete server frame for the single subscription with SID 1.
/// The connection must not be reused if a read is canceled partway through a frame.
pub(super) async fn read_frame<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<Frame> {
    let line = read_line(reader).await?;
    match line.as_str() {
        "PING" => return Ok(Frame::Ping),
        "PONG" => return Ok(Frame::Pong),
        "+OK" => return Ok(Frame::Other),
        _ => {}
    }
    let (operation, arguments) = line.split_once([' ', '\t']).unwrap_or((&line, ""));
    match operation {
        "INFO" => parse_info(arguments).map(|_| Frame::Other),
        "MSG" | "HMSG" => read_ack(reader, arguments, operation == "HMSG").await,
        "-ERR" => match arguments
            .strip_prefix("'Permissions Violation for Publish to \"")
            .and_then(|value| value.strip_suffix("\"'"))
            .filter(|subject| valid_subject(subject) && !subject.contains(['"', '\\']))
        {
            Some(subject) => Ok(Frame::PublishDenied {
                subject: subject.to_owned(),
            }),
            None => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ledger broker reported a protocol error",
            )),
        },
        _ => Err(invalid_frame()),
    }
}

fn invalid_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid ledger broker frame")
}

async fn read_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<String> {
    let mut bytes = Vec::new();
    let size = reader
        .take(MAX_LINE_BYTES)
        .read_until(b'\n', &mut bytes)
        .await
        .map_err(|error| io::Error::from(error.kind()))?;
    if size == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if !bytes.ends_with(b"\r\n") {
        return Err(invalid_frame());
    }
    bytes.truncate(size - 2);
    let line = String::from_utf8(bytes).map_err(|_| invalid_frame())?;
    if !valid_line(&line) {
        return Err(invalid_frame());
    }
    Ok(line)
}

fn valid_line(line: &str) -> bool {
    !line.chars().any(|ch| ch != '\t' && ch.is_control())
}

fn valid_subject(subject: &str) -> bool {
    subject.len() <= MAX_TOKEN_BYTES
        && subject.split('.').all(|token| !token.is_empty())
        && !subject
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '*' | '>'))
}

fn parse_info(body: &str) -> io::Result<Info> {
    if !body.trim_start().starts_with('{') {
        return Err(invalid_frame());
    }
    serde_json::from_str(body).map_err(|_| invalid_frame())
}

fn parse_size(word: Option<&str>) -> io::Result<usize> {
    word.filter(|word| word.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|word| word.parse().ok())
        .filter(|size| *size <= MAX_BODY_BYTES)
        .ok_or_else(invalid_frame)
}

async fn read_ack<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    arguments: &str,
    has_headers: bool,
) -> io::Result<Frame> {
    let mut words = arguments.split_ascii_whitespace();
    let subject = words
        .next()
        .filter(|word| valid_subject(word))
        .ok_or_else(invalid_frame)?;
    if words.next() != Some("1") {
        return Err(invalid_frame());
    }
    let total = parse_size(words.next_back())?;
    let header_size = if has_headers {
        parse_size(words.next_back())?
    } else {
        0
    };
    if header_size > total
        || words.next().is_some_and(|reply| !valid_subject(reply))
        || words.next().is_some()
    {
        return Err(invalid_frame());
    }

    let mut bytes = vec![0; total + 2];
    reader
        .read_exact(&mut bytes)
        .await
        .map_err(|error| io::Error::from(error.kind()))?;
    let body = bytes.strip_suffix(b"\r\n").ok_or_else(invalid_frame)?;
    let (headers, payload) = body.split_at(header_size);
    let success_status = !has_headers || header_success(headers)?;
    Ok(Frame::Ack {
        subject: subject.to_owned(),
        accepted: success_status && is_puback(payload),
    })
}

fn header_success(headers: &[u8]) -> io::Result<bool> {
    let headers = std::str::from_utf8(headers).map_err(|_| invalid_frame())?;
    let block = headers.strip_suffix("\r\n\r\n").ok_or_else(invalid_frame)?;
    let mut lines = block.split("\r\n");
    let version = lines
        .next()
        .filter(|line| valid_line(line))
        .ok_or_else(invalid_frame)?;
    let success = if version == "NATS/1.0" {
        true
    } else {
        let status = version
            .strip_prefix("NATS/1.0 ")
            .and_then(|suffix| suffix.split_ascii_whitespace().next())
            .filter(|status| status.len() == 3 && status.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|status| status.parse::<u16>().ok())
            .filter(|status| *status >= 100)
            .ok_or_else(invalid_frame)?;
        (200..300).contains(&status)
    };
    let mut has_field = false;
    for line in lines {
        if !valid_line(line) {
            return Err(invalid_frame());
        }
        if has_field && line.starts_with([' ', '\t']) {
            continue;
        }
        if !line.split_once(':').is_some_and(|(name, _)| {
            !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_graphic())
        }) {
            return Err(invalid_frame());
        }
        has_field = true;
    }
    Ok(success)
}

#[derive(Deserialize)]
struct PubAck {
    stream: String,
    seq: u64,
    error: Option<IgnoredAny>,
}

fn is_puback(payload: &[u8]) -> bool {
    payload.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{')
        && serde_json::from_slice::<PubAck>(payload)
            .is_ok_and(|ack| !ack.stream.is_empty() && ack.seq > 0 && ack.error.is_none())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn info_and_control_frames_can_share_a_buffer() {
        let input = b"INFO {\"nonce\":\"challenge\",\"tls_required\":true,\"headers\":true,\"connect_urls\":[\"ignored\"]}\r\nPING\r\n+OK\r\nINFO {}\r\nPONG\r\n";
        let mut reader = BufReader::with_capacity(3, input.as_slice());
        let info = read_info(&mut reader).await.unwrap();
        assert_eq!(info.nonce.as_deref(), Some("challenge"));
        assert!(info.tls_required && info.headers);
        for expected in [Frame::Ping, Frame::Other, Frame::Other, Frame::Pong] {
            assert_eq!(read_frame(&mut reader).await.unwrap(), expected);
        }

        let info = read_info(&mut b"INFO {}\r\n".as_slice()).await.unwrap();
        assert!(info.nonce.is_none() && !info.tls_required && !info.headers);
        assert!(read_info(&mut b"INFO [null,false,false]\r\n".as_slice())
            .await
            .is_err());
    }

    #[test]
    fn hpub_encodes_exact_lengths_and_rejects_injection() {
        assert_eq!(
            hpub("ledger.records", "_INBOX.reply", "id", b"\x00\r\n").unwrap(),
            b"HPUB ledger.records _INBOX.reply 29 32\r\nNATS/1.0\r\nNats-Msg-Id: id\r\n\r\n\x00\r\n\r\n",
        );
        for (subject, inbox, id) in [
            ("ledger.>", "_INBOX.reply", "id"),
            ("ledger.records", "inbox\r\nPING", "id"),
            ("ledger.records", "_INBOX.reply", "id\r\nExtra: value"),
        ] {
            assert_eq!(
                hpub(subject, inbox, id, b"").unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
            );
        }
        let oversized = vec![0; MAX_BODY_BYTES];
        assert!(hpub("ledger.records", "_INBOX.reply", "id", &oversized).is_err());
    }

    #[tokio::test]
    async fn only_valid_pubacks_succeed_without_losing_framing() {
        for (body, accepted) in [
            (r#"{"stream":"LEDGER","seq":1}"#, true),
            (r#"{"stream":"LEDGER","seq":2,"duplicate":true}"#, true),
            (r#"{"stream":"LEDGER","seq":1,"error":{"code":503}}"#, false),
            (r#"{"stream":"LEDGER","seq":0}"#, false),
            (r#"{"stream":"LEDGER","seq":-1}"#, false),
            (r#"{"stream":"","seq":1}"#, false),
            (r#"{"stream":"LEDGER"}"#, false),
            (r#"["LEDGER",1,null]"#, false),
            ("not JSON", false),
        ] {
            let input = format!(
                "MSG _INBOX.reply 1 response {}\r\n{body}\r\nPING\r\n",
                body.len()
            );
            let mut reader = input.as_bytes();
            assert_eq!(
                read_frame(&mut reader).await.unwrap(),
                Frame::Ack {
                    subject: "_INBOX.reply".into(),
                    accepted
                },
            );
            assert_eq!(read_frame(&mut reader).await.unwrap(), Frame::Ping);
        }
    }

    #[tokio::test]
    async fn hmsg_status_and_payload_are_separate() {
        let ack = r#"{"stream":"LEDGER","seq":1}"#;
        for (headers, body, accepted) in [
            ("NATS/1.0\r\nX-Test: value\r\n\r\n", ack, true),
            ("NATS/1.0 503 No Responders\r\n\r\n", "", false),
            ("NATS/1.0 503\r\n\r\n", ack, false),
        ] {
            let input = format!(
                "HMSG _INBOX.reply 1 {} {}\r\n{headers}{body}\r\nPONG\r\n",
                headers.len(),
                headers.len() + body.len(),
            );
            let mut reader = input.as_bytes();
            assert_eq!(
                read_frame(&mut reader).await.unwrap(),
                Frame::Ack {
                    subject: "_INBOX.reply".into(),
                    accepted
                },
            );
            assert_eq!(read_frame(&mut reader).await.unwrap(), Frame::Pong);
        }
    }

    #[tokio::test]
    async fn publish_denial_preserves_following_frames() {
        let input = b"-ERR 'Permissions Violation for Publish to \"ledger.records\"'\r\nPING\r\nMSG _INBOX.reply 1 27\r\n{\"stream\":\"LEDGER\",\"seq\":1}\r\nPONG\r\n";
        let mut reader = BufReader::with_capacity(3, input.as_slice());
        assert_eq!(
            read_frame(&mut reader).await.unwrap(),
            Frame::PublishDenied {
                subject: "ledger.records".into(),
            },
        );
        assert_eq!(read_frame(&mut reader).await.unwrap(), Frame::Ping);
        assert_eq!(
            read_frame(&mut reader).await.unwrap(),
            Frame::Ack {
                subject: "_INBOX.reply".into(),
                accepted: true,
            },
        );
        assert_eq!(read_frame(&mut reader).await.unwrap(), Frame::Pong);
    }

    #[tokio::test]
    async fn malformed_publish_denials_fail_closed() {
        for subject in [
            "",
            ".ledger",
            "ledger.",
            "ledger..records",
            "ledger.*",
            "ledger.>",
            "ledger records",
            "ledger\\\"records",
            "ledger\"records",
        ] {
            let input = format!("-ERR 'Permissions Violation for Publish to \"{subject}\"'\r\n");
            let error = read_frame(&mut input.as_bytes()).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(error.to_string(), "ledger broker reported a protocol error");
        }
        for input in [
            "-ERR 'Permissions Violation for Publish to \"peer-secret\"' extra\r\n",
            "-ERR 'Permissions Violation for Publish to \"peer-secret\"\r\n",
            "-ERR Permissions Violation for Publish to \"peer-secret\"\r\n",
            "-ERR 'Permissions Violation for Subscription to \"peer-secret\"'\r\n",
            "-ERR 'Authorization Violation'\r\n",
            "-ERR 'Parser Error'\r\n",
        ] {
            let error = read_frame(&mut input.as_bytes()).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(!error.to_string().contains("peer-secret"));
        }
        let input = format!(
            "-ERR 'Permissions Violation for Publish to \"{}\"'\r\n",
            "x".repeat(MAX_TOKEN_BYTES + 1)
        );
        assert!(read_frame(&mut input.as_bytes()).await.is_err());
    }

    #[tokio::test]
    async fn malformed_frames_fail_without_echoing_peer_data() {
        for input in [
            "-ERR 'peer-secret'\r\n",
            "INFO peer-secret\r\n",
            "PING\n",
            "PING unexpected\r\n",
            "MSG _INBOX.peer-secret 2 0\r\n\r\n",
            "MSG _INBOX.reply 1 +0\r\n\r\n",
            "MSG _INBOX.reply 1 0\r\nxx",
            "HMSG _INBOX.reply 1 13 12\r\n",
            "HMSG _INBOX.reply 1 0 0\r\n\r\n",
            "HMSG _INBOX.reply 1 12 12\r\nNATS/9.9\r\n\r\n\r\n",
        ] {
            let error = read_frame(&mut input.as_bytes()).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(!error.to_string().contains("peer-secret"));
        }
    }

    #[tokio::test]
    async fn oversized_lengths_fail_without_reading_the_body() {
        let line = format!("MSG _INBOX.reply 1 {}\r\nbody", MAX_BODY_BYTES + 1);
        let mut reader = line.as_bytes();
        assert!(read_frame(&mut reader).await.is_err());
        assert_eq!(reader, b"body");

        let mut reader = b"x".repeat(32 * 1024);
        reader.extend_from_slice(b"\r\n");
        let mut remaining = reader.as_slice();
        assert!(read_frame(&mut remaining).await.is_err());
        assert_eq!(remaining.len() as u64, reader.len() as u64 - MAX_LINE_BYTES);
    }
}
