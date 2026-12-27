#[cfg(feature = "write")]
use super::{Condition, Upload, etag};
use super::{Endpoint, RequestSigner, STORAGE_VERSION, agent, response_metadata, storage_date, transport_error};
#[cfg(feature = "write")]
use culprit_evidence::delivery::object_store::transport::{ObjectWrite, WriteCondition};
use culprit_evidence::delivery::sign_in::SignIn;
use culprit_model::{Result, error::FailureClass, locate_error};
use std::sync::Arc;

pub(super) struct BlobRequest {
    endpoint: Arc<Endpoint>,
    path: String,
    authorization: Box<dyn RequestSigner>,
}
impl BlobRequest {
    pub fn new(endpoint: Arc<Endpoint>, path: String, authorization: Box<dyn RequestSigner>) -> Self {
        Self { endpoint, path, authorization }
    }
    #[cfg(feature = "write")]
    pub fn upload(self, body: Upload, condition: Condition) -> Result<ObjectWrite> {
        let date = storage_date();
        let borrowed = match &condition {
            Condition::Absent => WriteCondition::Absent,
            Condition::Matches(etag) => WriteCondition::Matches(etag),
        };
        let auth = self.authorization.header("PUT", &self.path, body.len(), Some(&borrowed), &date);
        let mut request = agent(self.endpoint.origin.starts_with("https://"))
            .put(format!("{}{}", self.endpoint.origin, self.path))
            .header("x-ms-version", STORAGE_VERSION)
            .header("x-ms-blob-type", "BlockBlob")
            .header("Content-Length", body.len().to_string())
            .header("Content-Type", "application/octet-stream")
            .header("x-ms-date", &date)
            .header("Authorization", auth.expose_secret());
        request = match &condition {
            Condition::Absent => request.header("If-None-Match", "*"),
            Condition::Matches(etag) => request.header("If-Match", etag),
        };
        let response = body.send(request)?;
        write_result(&response, &condition)
    }
    pub fn download(self) -> Result<Option<(ureq::http::Response<ureq::Body>, String, u64)>> {
        let date = storage_date();
        let auth = self.authorization.header("GET", &self.path, 0, None, &date);
        let response = agent(self.endpoint.origin.starts_with("https://"))
            .get(format!("{}{}", self.endpoint.origin, self.path))
            .header("x-ms-version", STORAGE_VERSION)
            .header("x-ms-date", &date)
            .header("Authorization", auth.expose_secret())
            .header("Accept-Encoding", "identity")
            .call()
            .map_err(|_| transport_error())?;
        // Without the container nothing can be said about one of its objects.
        let no_container = response.headers().get("x-ms-error-code").is_some_and(|code| code == "ContainerNotFound");
        if response.status().as_u16() == 404 && !no_container {
            return Ok(None);
        }
        if response.status().as_u16() != 200 {
            return Err(locate_error!(SignIn::Archive.refused(rejection_class(&response))));
        }
        let (etag, bytes) = response_metadata(&response)?;
        Ok(Some((response, etag, bytes)))
    }
}
#[cfg(feature = "write")]
impl Upload {
    fn send(
        self,
        request: ureq::RequestBuilder<ureq::typestate::WithBody>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let result = match self {
            Self::Bytes(bytes) => request.send(bytes),
            Self::File { mut file, bytes } => {
                use std::io::Seek;
                let metadata = file.metadata().map_err(|_| transport_error())?;
                if !metadata.is_file() || metadata.len() != bytes {
                    return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
                }
                file.rewind().map_err(|_| transport_error())?;
                request.send(ureq::SendBody::from_owned_reader(std::io::Read::take(file, bytes)))
            }
        };
        result.map_err(|_| transport_error())
    }
}
#[cfg(feature = "write")]
fn write_result(response: &ureq::http::Response<ureq::Body>, condition: &Condition) -> Result<ObjectWrite> {
    let code = response.headers().get("x-ms-error-code");
    match response.status().as_u16() {
        201 => Ok(ObjectWrite::Written(etag(response.headers()))),
        412 if code.is_some_and(|code| code == "ConditionNotMet") => Ok(ObjectWrite::ConditionNotMet),
        409 if matches!(condition, Condition::Absent) && code.is_some_and(|code| code == "BlobAlreadyExists") => {
            Ok(ObjectWrite::ConditionNotMet)
        }
        _ => Err(locate_error!(SignIn::Archive.refused(rejection_class(response)))),
    }
}

fn rejection_class(response: &ureq::http::Response<ureq::Body>) -> FailureClass {
    culprit_http::rejection_class(response, chrono::Utc::now())
}
