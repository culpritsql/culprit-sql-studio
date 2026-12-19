//! Framing for one request per connection. Only socket operations can be interrupted
//! by shutdown. Dispatch owns cancellation and settlement of any underlying work.
use culprit_archive_web::{ArchiveWebApp, HttpResponse, MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES, RequestRefusal};
use std::{collections::BTreeMap, io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const BUSY_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

pub(super) async fn reject_busy(mut stream: TcpStream, shutdown: CancellationToken) -> io::Result<()> {
    write_response(&mut stream, "GET", plain(503, "Busy"), &shutdown, BUSY_WRITE_TIMEOUT).await
}

pub(super) async fn handle_connection(
    mut stream: TcpStream,
    app: Arc<ArchiveWebApp>,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let (method, response) = match read_request(&mut stream, &cancellation).await {
        Ok(request) => {
            let response = app
                .dispatch(
                    stream.local_addr()?,
                    &request.method,
                    &request.path,
                    &request.headers,
                    &request.body,
                    &cancellation,
                )
                .await;
            (request.method, response)
        }
        Err(error) => {
            let Some(response) = error.response() else { return Ok(()) };
            (String::from("GET"), response)
        }
    };
    write_response(&mut stream, &method, response, &cancellation, HTTP_WRITE_TIMEOUT).await
}

async fn read_request(
    stream: &mut (impl AsyncRead + Unpin),
    cancellation: &CancellationToken,
) -> Result<ParsedHttpRequest, ReadRequestError> {
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(ReadRequestError::Closed),
        result = timeout(HTTP_READ_TIMEOUT, read_http_request(stream)) => result.unwrap_or(Err(ReadRequestError::Timeout)),
    }
}

fn plain(status: u16, text: &str) -> HttpResponse {
    HttpResponse { status, content_type: "text/plain; charset=utf-8", body: text.as_bytes().to_vec() }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

enum ReadRequestError {
    Closed,
    Timeout,
    BadRequest(&'static str),
    PayloadTooLarge,
    HeadersTooLarge,
    AmbiguousHeader(RequestRefusal),
}

impl ReadRequestError {
    fn response(self) -> Option<HttpResponse> {
        Some(match self {
            Self::Timeout => plain(408, "Request Timeout"),
            Self::BadRequest(message) => plain(400, message),
            Self::PayloadTooLarge => plain(413, "Payload too large"),
            Self::HeadersTooLarge => plain(431, "Headers too large"),
            Self::AmbiguousHeader(refusal) => refusal.response(),
            Self::Closed => return None,
        })
    }
}

const MAX_HTTP_HEADERS: usize = 128;

fn has_bare_line_break(bytes: &[u8]) -> bool {
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\r' => {
                if bytes.get(index + 1) != Some(&b'\n') {
                    return true;
                }
                index += 2;
            }
            b'\n' => return true,
            _ => index += 1,
        }
    }
    false
}

async fn read_http_request(
    stream: &mut (impl AsyncRead + Unpin),
) -> std::result::Result<ParsedHttpRequest, ReadRequestError> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buffer.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(ReadRequestError::HeadersTooLarge);
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return Err(ReadRequestError::Closed),
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    };

    let head_bytes = &buffer[..header_end + 4];
    if has_bare_line_break(&buffer[..header_end]) {
        return Err(ReadRequestError::BadRequest("Malformed header"));
    }

    let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
    let mut parsed = httparse::Request::new(&mut raw_headers);
    let parsed_len = match parsed.parse(head_bytes) {
        Ok(httparse::Status::Complete(len)) if len == head_bytes.len() => len,
        Err(httparse::Error::TooManyHeaders) => return Err(ReadRequestError::HeadersTooLarge),
        _ => return Err(ReadRequestError::BadRequest("Malformed request line")),
    };
    let (Some(method), Some(path), Some(version)) = (parsed.method, parsed.path, parsed.version) else {
        return Err(ReadRequestError::BadRequest("Malformed request line"));
    };
    if !matches!(version, 0 | 1) {
        return Err(ReadRequestError::BadRequest("Unsupported HTTP version"));
    }
    let method = method.to_owned();
    let path = path.to_owned();

    let mut headers = BTreeMap::new();
    let mut content_length = 0usize;
    let mut seen_content_length = false;
    for header in parsed.headers {
        if header.name.is_empty() || header.name.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return Err(ReadRequestError::BadRequest("Malformed header"));
        }
        let value_str = std::str::from_utf8(header.value).map_err(|_| ReadRequestError::BadRequest("Bad UTF-8"))?;
        if value_str.contains(['\r', '\n']) {
            return Err(ReadRequestError::BadRequest("Malformed header"));
        }
        let key = header.name.to_ascii_lowercase();
        let val = value_str.trim_matches([' ', '\t']).to_owned();
        if headers.contains_key(&key) {
            match key.as_str() {
                "host" => return Err(ReadRequestError::AmbiguousHeader(RequestRefusal::Host)),
                "origin" => return Err(ReadRequestError::AmbiguousHeader(RequestRefusal::Origin)),
                "content-type" => return Err(ReadRequestError::AmbiguousHeader(RequestRefusal::ContentType)),
                _ => {}
            }
        }
        if key == "transfer-encoding" {
            return Err(ReadRequestError::BadRequest("Transfer-Encoding is not supported"));
        }
        if key == "content-length" {
            if seen_content_length {
                return Err(ReadRequestError::BadRequest("Duplicate Content-Length"));
            }
            seen_content_length = true;
            let len = val.parse::<usize>().map_err(|_| ReadRequestError::BadRequest("Invalid Content-Length"))?;
            if len > MAX_HTTP_BODY_BYTES {
                return Err(ReadRequestError::PayloadTooLarge);
            }
            content_length = len;
        }
        headers.insert(key, val);
    }

    let mut body = buffer[parsed_len..].to_vec();
    while body.len() < content_length {
        let needed = (content_length - body.len()).min(chunk.len());
        match stream.read(&mut chunk[..needed]).await {
            Ok(0) | Err(_) => return Err(ReadRequestError::Closed),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(content_length);
    Ok(ParsedHttpRequest { method, path, headers, body })
}

async fn write_response(
    stream: &mut (impl AsyncWrite + Unpin),
    method: &str,
    response: HttpResponse,
    cancellation: &CancellationToken,
    deadline: Duration,
) -> io::Result<()> {
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(io::ErrorKind::Interrupted.into()),
        result = timeout(deadline, send_response(stream, method, response)) =>
            result.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
    }
}

async fn send_response(stream: &mut (impl AsyncWrite + Unpin), method: &str, response: HttpResponse) -> io::Result<()> {
    let reason = match response.status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Content",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n",
        response.status,
        response.content_type,
        response.body.len(),
    );
    stream.write_all(head.as_bytes()).await?;
    if method != "HEAD" {
        stream.write_all(&response.body).await?;
    }
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::super::{Requests, drain};
    use super::*;

    #[tokio::test]
    async fn shutdown_reaps_a_pending_reader_and_a_stalled_writer() {
        let shutdown = CancellationToken::new();
        let mut requests = Requests::new();
        let (_sender, mut reader) = tokio::io::duplex(1);
        let read_cancel = shutdown.child_token();
        let (ready, started) = tokio::sync::oneshot::channel();
        requests.spawn(async move {
            ready.send(()).unwrap();
            assert!(matches!(read_request(&mut reader, &read_cancel).await, Err(ReadRequestError::Closed)));
            Ok(())
        });
        started.await.unwrap();

        let (mut client, mut writer) = tokio::io::duplex(1);
        let write_cancel = shutdown.child_token();
        requests.spawn(async move {
            let result = write_response(&mut writer, "GET", plain(200, "ok"), &write_cancel, HTTP_WRITE_TIMEOUT).await;
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
            Ok(())
        });
        assert_eq!(client.read_u8().await.unwrap(), b'H');
        drain(&mut requests, &shutdown, Duration::from_secs(1), || true).await.unwrap();
        assert!(requests.is_empty());
    }

    #[tokio::test]
    async fn a_stalled_response_expires_without_a_shutdown_signal() {
        let (_client, mut stream) = tokio::io::duplex(1);
        let cancellation = CancellationToken::new();
        let result =
            write_response(&mut stream, "GET", plain(503, "Busy"), &cancellation, Duration::from_millis(10)).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(!cancellation.is_cancelled());
    }

    #[tokio::test]
    async fn head_keeps_the_content_length_and_omits_the_body() {
        let mut bytes = Vec::new();
        write_response(&mut bytes, "HEAD", plain(200, "hello"), &CancellationToken::new(), HTTP_WRITE_TIMEOUT)
            .await
            .unwrap();
        let response = String::from_utf8(bytes).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response.contains("Content-Length: 5\r\n"));
        assert!(response.ends_with("\r\n\r\n"));
    }
    #[tokio::test]
    async fn malformed_header_boundaries_are_refused() {
        for request in [
            "GET / HTTP/1.1\nOrigin: null\r\nHost: localhost\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: localhost\r\nX-Test: value\nOrigin: null\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: localhost\r\n Origin: null\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        ] {
            assert!(matches!(read_http_request(&mut request.as_bytes()).await, Err(ReadRequestError::BadRequest(_))));
        }

        let too_many_headers = format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\n{}\r\n",
            (0..=MAX_HTTP_HEADERS).map(|index| format!("X-Header-{index}: value\r\n")).collect::<String>()
        );
        assert!(matches!(
            read_http_request(&mut too_many_headers.as_bytes()).await,
            Err(ReadRequestError::HeadersTooLarge)
        ));
    }

    #[tokio::test]
    async fn repeated_policy_headers_are_rejected_before_map_insertion_can_hide_them() {
        for (fields, status) in [
            ("Host: archive.example\r\nhOsT: localhost", 403),
            ("Origin: null\r\noRigin: http://localhost", 403),
            ("Content-Type: text/plain\r\ncontent-TYPE: application/json", 415),
        ] {
            let request = format!("POST / HTTP/1.1\r\n{fields}\r\n\r\n");
            let Err(ReadRequestError::AmbiguousHeader(refusal)) = read_http_request(&mut request.as_bytes()).await
            else {
                panic!("repeated header accepted");
            };
            let response = refusal.response();
            assert_eq!(response.status, status);
            assert!(response.body.is_empty());
        }
    }
}
