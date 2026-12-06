use clap::Parser;
use culprit_archive_web::{
    ArchiveWebApp, ArchiveWebOptions, EvidenceConfig, EvidenceRuntime, HttpResponse, MAX_CONCURRENT_REQUESTS,
    MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES, RequestRefusal, evidence_runtime,
};
use culprit_core::{Error, Result, t};
use culprit_read::cancellation::CollectionCancellation;
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};

#[derive(Parser)]
#[command(name = "culprit-archive-web", version, about = t!("archive_web.cli.about"))]
struct Cli {
    /// Path to the read-only EvidenceConfig JSON file (warehouse + recovery credentials only).
    #[arg(long, value_name = "FILE")]
    config: PathBuf,
    /// Display name for the archive connection in the web UI.
    #[arg(long, default_value = "archive")]
    name: String,
    /// Socket address to listen on (loopback by default).
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: SocketAddr,
    /// Built frontend bundle directory (`app/dist`).
    #[arg(long, value_name = "DIR")]
    ui_dist: Option<PathBuf>,
    /// Required reverse-proxy identity header (e.g. X-MS-CLIENT-PRINCIPAL-ID or X-Forwarded-User).
    #[arg(long, value_name = "HEADER")]
    require_auth_header: Option<String>,
    #[arg(long, value_name = "ORIGIN", help = t!("archive_web.cli.public_origin"))]
    public_origin: Vec<String>,
    /// Explicitly allow non-loopback binding without a reverse-proxy auth header.
    #[arg(long)]
    allow_unauthenticated_network: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("culprit-archive-web: {}", err.message);
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    let options = ArchiveWebOptions {
        connection_name: cli.name,
        bind: cli.bind,
        ui_dist: cli.ui_dist,
        require_auth_header: cli.require_auth_header,
        public_origins: cli.public_origin.iter().map(|value| value.parse()).collect::<Result<_>>()?,
        allow_unauthenticated_network: cli.allow_unauthenticated_network,
    };
    options.validate()?;
    let config = EvidenceConfig::from_file(&cli.config)?;
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let runtime = configure_runtime(evidence_runtime(roster.clone()));
    let connection = ArchiveWebApp::connection_info_from_config(&options.connection_name, &config, &runtime)?;
    let service = Arc::new(runtime.evidence(&config)?);
    let listener = TcpListener::bind(options.bind).await.map_err(|err| Error::internal(err.to_string()))?;
    let app = Arc::new(ArchiveWebApp::new(connection, service.clone(), service, options, roster));
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
    let shutdown = CollectionCancellation::default();

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                shutdown.cancel();
                break;
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|err| Error::internal(err.to_string()))?;
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    let _ = write_simple_busy(stream).await;
                    continue;
                };
                let app = app.clone();
                let request_cancel = CollectionCancellation::default();
                let shutdown_clone = shutdown.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    tokio::select! {
                        _ = shutdown_clone.cancelled() => {
                            request_cancel.cancel();
                        }
                        _ = handle_connection(stream, app, request_cancel.clone()) => {}
                    }
                });
            }
        }
    }
    Ok(())
}

const HTTP_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

async fn write_simple_busy(mut stream: TcpStream) -> std::io::Result<()> {
    stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nBusy").await
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

enum ReadRequestError {
    Closed,
    BadRequest(&'static str),
    PayloadTooLarge,
    HeadersTooLarge,
    AmbiguousHeader(RequestRefusal),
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
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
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

async fn handle_connection(mut stream: TcpStream, app: Arc<ArchiveWebApp>, cancellation: CollectionCancellation) {
    let parsed = match tokio::time::timeout(HTTP_READ_TIMEOUT, read_http_request(&mut stream)).await {
        Ok(Ok(req)) => req,
        Err(_) => {
            cancellation.cancel();
            let _ = write_response(
                &mut stream,
                "GET",
                HttpResponse {
                    status: 408,
                    content_type: "text/plain; charset=utf-8",
                    body: b"Request Timeout".to_vec(),
                },
            )
            .await;
            return;
        }
        Ok(Err(ReadRequestError::Closed)) => {
            cancellation.cancel();
            return;
        }
        Ok(Err(ReadRequestError::AmbiguousHeader(refusal))) => {
            let _ = write_response(&mut stream, "GET", refusal.response()).await;
            return;
        }
        Ok(Err(ReadRequestError::BadRequest(msg))) => {
            let _ = write_response(
                &mut stream,
                "GET",
                HttpResponse { status: 400, content_type: "text/plain; charset=utf-8", body: msg.as_bytes().to_vec() },
            )
            .await;
            return;
        }
        Ok(Err(ReadRequestError::PayloadTooLarge)) => {
            let _ = write_response(
                &mut stream,
                "POST",
                HttpResponse {
                    status: 413,
                    content_type: "text/plain; charset=utf-8",
                    body: b"Payload too large".to_vec(),
                },
            )
            .await;
            return;
        }
        Ok(Err(ReadRequestError::HeadersTooLarge)) => {
            let _ = write_response(
                &mut stream,
                "GET",
                HttpResponse {
                    status: 431,
                    content_type: "text/plain; charset=utf-8",
                    body: b"Headers too large".to_vec(),
                },
            )
            .await;
            return;
        }
    };

    let Ok(local) = stream.local_addr() else { return };
    let response =
        app.dispatch(local, &parsed.method, &parsed.path, &parsed.headers, &parsed.body, &cancellation).await;
    let _ = write_response(&mut stream, &parsed.method, response).await;
}

async fn write_response(stream: &mut TcpStream, method: &str, response: HttpResponse) -> std::io::Result<()> {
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
    Ok(())
}

fn configure_runtime(runtime: EvidenceRuntime) -> EvidenceRuntime {
    #[cfg(feature = "auth-aws")]
    let aws_runner: Option<Arc<dyn culprit_auth::CommandRunner>> = Some(Arc::new(aws_cli::AwsCommandRunner));
    #[cfg(not(feature = "auth-aws"))]
    let aws_runner: Option<Arc<dyn culprit_auth::CommandRunner>> = None;
    runtime.with_credential_providers(culprit_store_registry::builtin_credential_registry(aws_runner))
}

#[cfg(feature = "auth-aws")]
mod aws_cli {
    use culprit_core::{Error, ErrorCode, Result, t};
    #[cfg(windows)]
    use process_wrap::tokio::JobObject;
    #[cfg(unix)]
    use process_wrap::tokio::ProcessGroup;
    use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
    use std::{
        process::{Output, Stdio},
        time::Duration,
    };
    use tokio::{io::AsyncReadExt, process::Command};

    const MAX_OUTPUT: usize = 2 * 1024 * 1024;
    const MAX_STDERR: usize = 16 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(15);

    pub(super) struct AwsCommandRunner;

    struct OwnedChild {
        child: Box<dyn ChildWrapper>,
        finished: bool,
    }

    impl Drop for OwnedChild {
        fn drop(&mut self) {
            if !self.finished {
                let _ = self.child.start_kill();
            }
        }
    }

    async fn read_bounded(reader: impl tokio::io::AsyncRead + Unpin, limit: usize) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        reader
            .take((limit + 1) as u64)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| Error::new(ErrorCode::ConnectionFailed, t!("engine.cloud_cli.unreadable")))?;
        if bytes.len() > limit {
            return Err(Error::new(ErrorCode::QueryFailed, t!("engine.cloud_cli.too_large"))
                .with_hint(t!("engine.cloud_cli.too_large_hint")));
        }
        Ok(bytes)
    }

    #[async_trait::async_trait]
    impl culprit_auth::CommandRunner for AwsCommandRunner {
        async fn output(&self, arguments: &[&str], environment: &[(&str, &str)]) -> Result<Output> {
            tokio::time::timeout(TIMEOUT, async {
                let mut command = Command::new(if cfg!(windows) { "aws.exe" } else { "aws" });
                command
                    .args(arguments)
                    .envs(environment.iter().copied())
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                #[cfg(windows)]
                command.creation_flags(0x08000000);
                let mut wrapped = CommandWrap::from(command);
                wrapped.wrap(KillOnDrop);
                #[cfg(unix)]
                wrapped.wrap(ProcessGroup::leader());
                #[cfg(windows)]
                wrapped.wrap(JobObject);
                let mut child = OwnedChild {
                    child: wrapped.spawn().map_err(|error| {
                        Error::new(
                            if error.kind() == std::io::ErrorKind::NotFound {
                                ErrorCode::NotFound
                            } else {
                                ErrorCode::ConnectionFailed
                            },
                            t!("engine.cloud_cli.start_failed"),
                        )
                    })?,
                    finished: false,
                };
                let stdout = child.child.stdout().take().expect("piped stdout");
                let stderr = child.child.stderr().take().expect("piped stderr");
                let result =
                    tokio::try_join!(read_bounded(stdout, MAX_OUTPUT), read_bounded(stderr, MAX_STDERR), async {
                        child
                            .child
                            .wait()
                            .await
                            .map_err(|_| Error::new(ErrorCode::ConnectionFailed, t!("engine.cloud_cli.stopped")))
                    });
                match result {
                    Ok((stdout, stderr, status)) => {
                        child.finished = true;
                        Ok(Output { stdout, stderr, status })
                    }
                    Err(error) => {
                        let _ = child.child.start_kill();
                        let _ = child.child.wait().await;
                        child.finished = true;
                        Err(error)
                    }
                }
            })
            .await
            .map_err(|_| {
                Error::new(ErrorCode::Timeout, t!("engine.cloud_cli.timeout"))
                    .with_hint(t!("engine.cloud_cli.timeout_hint"))
            })?
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn public_origins_are_repeatable_and_require_an_exact_http_origin() {
        let cli = Cli::try_parse_from([
            "culprit-archive-web",
            "--config",
            "example.json",
            "--public-origin",
            "https://archive.example",
            "--public-origin",
            "http://[2001:db8::1]:8080",
        ])
        .unwrap();
        assert_eq!(cli.public_origin.len(), 2);
        for value in cli.public_origin {
            assert!(value.parse::<culprit_archive_web::PublicOrigin>().is_ok());
        }
        for value in [
            "archive.example",
            "ftp://archive.example",
            "https://*.example",
            "https://user@archive.example",
            "https://archive.example/path",
            "https://archive.example?q",
            "https://archive.example#x",
            "https://archive.example:65536",
            "https://[::1",
            "https://[]",
        ] {
            let Err(error) = value.parse::<culprit_archive_web::PublicOrigin>() else {
                panic!("invalid public origin accepted");
            };
            assert!(error.message.contains("--public-origin"));
            assert!(error.message.contains("scheme://host[:port]"));
            assert!(!error.message.contains(value));
        }
    }
}
