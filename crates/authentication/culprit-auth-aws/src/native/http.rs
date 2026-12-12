use super::{TemporaryKeys, auth_error, role_name_is_valid};
use crate::access_keys::valid_secret;
use culprit_auth::AccessKeyCredential;
use culprit_model::{
    Error, Result, Secret,
    error::{FailureClass, HttpFailure},
    t,
};
use serde::Deserialize;
use std::{
    fs::OpenOptions,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
use ureq::http::{HeaderValue, Response, StatusCode};
use zeroize::Zeroizing;

const STS_TIMEOUT: Duration = Duration::from_secs(10);
const METADATA_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_REPLY_BYTES: usize = 64 * 1024;
const MAX_ASSERTION_BYTES: usize = 32 * 1024;
const METADATA_ROLE_PATH: &str = "/latest/meta-data/iam/security-credentials/";
const METADATA_TOKEN_HEADER: &str = "x-aws-ec2-metadata-token";

#[derive(Clone)]
pub(super) struct Endpoints {
    sts_https_only: bool,
    sts_override: Option<String>,
    metadata_origin: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self { sts_https_only: true, sts_override: None, metadata_origin: "http://169.254.169.254".into() }
    }
}

impl Endpoints {
    #[cfg(test)]
    pub(super) fn loopback(url: String) -> Self {
        Self { sts_https_only: false, sts_override: Some(url.clone()), metadata_origin: url }
    }

    fn sts(&self, origin: &str) -> (ureq::Agent, String) {
        let target = self.sts_override.as_deref().unwrap_or(origin);
        (agent(self.sts_https_only, STS_TIMEOUT), target.into())
    }

    fn metadata(&self) -> &str {
        &self.metadata_origin
    }
}

pub(super) enum RemoteSource {
    WebIdentity { role: String, token_file: PathBuf, session_name: String, sts_origin: String },
    Metadata,
}

impl RemoteSource {
    pub(super) fn fetch(&self, endpoints: &Endpoints) -> Result<AccessKeyCredential> {
        match self {
            Self::WebIdentity { role, token_file, session_name, sts_origin } => {
                web_identity(endpoints, role, token_file, session_name, sts_origin)
            }
            Self::Metadata => metadata(endpoints.metadata()),
        }
    }

    pub(super) fn unavailable(&self) -> Error {
        match self {
            Self::WebIdentity { .. } => sts_unavailable(),
            Self::Metadata => metadata_unavailable(),
        }
    }

    pub(super) fn invalid_credentials(&self) -> Error {
        match self {
            Self::WebIdentity { .. } => sts_credentials_invalid(),
            Self::Metadata => metadata_credentials_invalid(),
        }
    }
}

fn agent(https: bool, timeout: Duration) -> ureq::Agent {
    culprit_http::direct_agent(https, timeout)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct StsResponse {
    assume_role_with_web_identity_result: StsResult,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct StsResult {
    credentials: TemporaryKeys,
}

fn web_identity(
    endpoints: &Endpoints,
    role: &str,
    token_file: &Path,
    session_name: &str,
    origin: &str,
) -> Result<AccessKeyCredential> {
    let assertion = read_assertion(token_file)?;
    let (agent, url) = endpoints.sts(origin);
    // Borrow the encoded form for the send so the only owned form buffer is wiped on drop.
    let assertion = assertion.expose_secret().trim();
    if assertion.is_empty() || !assertion.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(assertion_unavailable());
    }
    let mut form = Zeroizing::new(String::with_capacity(3 * (assertion.len() + role.len() + session_name.len()) + 128));
    form_urlencoded::Serializer::new(&mut *form)
        .append_pair("Action", "AssumeRoleWithWebIdentity")
        .append_pair("Version", "2011-06-15")
        .append_pair("RoleArn", role)
        .append_pair("RoleSessionName", session_name)
        .append_pair("WebIdentityToken", assertion)
        .finish();
    let response = agent.post(url).header("content-type", "application/x-www-form-urlencoded").send(form.as_str());
    let body = reply(response, MAX_REPLY_BYTES, sts_unavailable)?;
    quick_xml::de::from_reader::<_, StsResponse>(body.as_slice())
        .ok()
        .and_then(|response| response.assume_role_with_web_identity_result.credentials.into_credential())
        .ok_or_else(sts_credentials_invalid)
}

fn read_assertion(path: &Path) -> Result<Secret> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A projected token can be a symlink. Nonblocking open keeps a replacement FIFO from holding the worker.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|_| assertion_unavailable())?;
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Err(assertion_unavailable());
    }
    let body = read_bounded(file, MAX_ASSERTION_BYTES).ok_or_else(assertion_unavailable)?;
    std::str::from_utf8(&body).map(Secret::from).map_err(|_| assertion_unavailable())
}

fn metadata(origin: &str) -> Result<AccessKeyCredential> {
    let agent = agent(false, METADATA_TIMEOUT);
    let response = agent
        .put(format!("{origin}/latest/api/token"))
        .header("x-aws-ec2-metadata-token-ttl-seconds", "60")
        .send_empty();
    let body = reply(response, MAX_REPLY_BYTES, metadata_unavailable)?;
    let token: Secret = std::str::from_utf8(&body).map_err(|_| metadata_unavailable())?.into();
    let role_url = format!("{origin}{METADATA_ROLE_PATH}");
    let roles = metadata_get(&agent, &role_url, &token)?;
    let role = std::str::from_utf8(&roles).map_err(|_| metadata_unavailable())?.trim();
    if role.len() > 64 || matches!(role, "." | "..") || !role_name_is_valid(role) {
        return Err(metadata_unavailable());
    }
    let body = metadata_get(&agent, &format!("{role_url}{role}"), &token)?;
    serde_json::from_slice::<TemporaryKeys>(&body)
        .ok()
        .filter(|keys| keys.code.as_deref() == Some("Success"))
        .and_then(TemporaryKeys::into_credential)
        .ok_or_else(metadata_credentials_invalid)
}

fn metadata_header(token: &Secret) -> Result<HeaderValue> {
    let value = token.expose_secret();
    if !valid_secret(value) {
        return Err(metadata_unavailable());
    }
    let mut header = HeaderValue::from_str(value).map_err(|_| metadata_unavailable())?;
    header.set_sensitive(true);
    Ok(header)
}

fn metadata_get(agent: &ureq::Agent, url: &str, token: &Secret) -> Result<Zeroizing<Vec<u8>>> {
    let response = agent.get(url).header(METADATA_TOKEN_HEADER, metadata_header(token)?).call();
    reply(response, MAX_REPLY_BYTES, metadata_unavailable)
}

fn reply(
    response: std::result::Result<Response<ureq::Body>, ureq::Error>,
    limit: usize,
    unavailable: fn() -> Error,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut response = response.map_err(|_| unavailable())?;
    if response.status() != StatusCode::OK {
        let retry_after = response.headers().get("Retry-After").and_then(|value| value.to_str().ok());
        let failure = HttpFailure::from_headers(response.status().as_u16(), retry_after);
        return Err(unavailable().with_class(FailureClass::Http(failure)));
    }
    read_bounded(response.body_mut().as_reader(), limit).ok_or_else(unavailable)
}

fn read_bounded(reader: impl Read, limit: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader.take((limit + 1) as u64).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= limit).then_some(bytes)
}

fn assertion_unavailable() -> Error {
    auth_error(t!("engine.aws.web_identity_token_unavailable"))
}

fn sts_unavailable() -> Error {
    auth_error(t!("engine.aws.web_identity_unavailable"))
}

fn sts_credentials_invalid() -> Error {
    auth_error(t!("engine.aws.web_identity_credentials_invalid"))
}

fn metadata_unavailable() -> Error {
    auth_error(t!("engine.aws.metadata_unavailable"))
}

fn metadata_credentials_invalid() -> Error {
    auth_error(t!("engine.aws.metadata_credentials_invalid"))
}

#[cfg(test)]
mod tests {
    use super::{MAX_REPLY_BYTES, metadata_header, metadata_unavailable, reply, sts_unavailable};
    #[cfg(unix)]
    use super::{assertion_unavailable, read_assertion};
    use culprit_model::{
        Secret,
        error::{FailureClass, HttpFailure},
    };
    #[cfg(unix)]
    use std::time::Duration;
    use ureq::http::Response;

    #[test]
    fn rejected_token_replies_keep_typed_status_without_the_body() {
        for unavailable in [sts_unavailable, metadata_unavailable] {
            let response = Response::builder()
                .status(429)
                .header("Retry-After", "23")
                .body(ureq::Body::builder().data(b"private-metadata-canary".to_vec()))
                .unwrap();
            let error = reply(Ok(response), MAX_REPLY_BYTES, unavailable).unwrap_err();
            assert_eq!(
                error.diagnostic().unwrap().class,
                Some(FailureClass::Http(HttpFailure::Throttled { retry_after_seconds: Some(23) }))
            );
            assert!(!format!("{error:?}").contains("canary"));
        }
    }

    #[test]
    fn reply_enforces_exact_cap_and_rejects_overcap_without_body_leak() {
        let mut exact = b"CANARY_AWS_EXACT".to_vec();
        exact.resize(MAX_REPLY_BYTES, b' ');
        let ok = Response::builder().status(200).body(ureq::Body::builder().data(exact.clone())).unwrap();
        assert_eq!(reply(Ok(ok), MAX_REPLY_BYTES, metadata_unavailable).unwrap().len(), MAX_REPLY_BYTES);

        exact.push(b' ');
        let over = Response::builder().status(200).body(ureq::Body::builder().data(exact)).unwrap();
        let err = reply(Ok(over), MAX_REPLY_BYTES, metadata_unavailable).unwrap_err();
        assert!(!format!("{err:?}").contains("CANARY_AWS_EXACT"));
        assert!(!serde_json::to_string(&err).unwrap().contains("CANARY_AWS_EXACT"));
    }

    #[test]
    fn metadata_header_redacts_the_session_token_in_debug_output() {
        let token = Secret::from("metadata-private-canary");
        let header = metadata_header(&token).unwrap_or_else(|_| panic!("could not construct the metadata header"));
        assert!(header.is_sensitive());
        assert!(!format!("{header:?}").contains("metadata-private-canary"));
    }

    #[cfg(unix)]
    #[test]
    fn token_file_fifo_is_rejected_without_a_writer() {
        use std::{ffi::CString, os::unix::ffi::OsStrExt, sync::mpsc};

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("token");
        let fifo = CString::new(path.as_os_str().as_bytes()).unwrap();
        // The C string stays alive through mkfifo and names a new path in the owned test directory.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let (finished, result) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _directory = directory;
            let _ = finished.send(read_assertion(&path).err());
        });
        let error = result
            .recv_timeout(Duration::from_secs(5))
            .expect("opening a token FIFO waited for a writer")
            .expect("a token FIFO was accepted");
        assert!(error.message == assertion_unavailable().message, "unexpected token-file diagnostic");
        worker.join().unwrap();
    }
}
