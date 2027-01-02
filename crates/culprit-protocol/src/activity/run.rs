//! What recognizes another run of the same work, so that the time of a request can be compared with earlier ones.
use super::RequestWork;
use culprit_model::{Digest, plan::ActivityClient, request_code::CodeIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// What a poll recorded of a request that runs.
#[derive(Clone, Copy, Debug)]
pub struct RunningRequest<'a> {
    pub work: RequestWork<'a>,
    pub query_hash: Option<&'a str>,
    pub client: Option<&'a ActivityClient>,
}

/// What a server names of a request that does more than that.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunningPart<'a> {
    Statement(&'a str),
    Procedure(&'a CodeIdentity),
}

/// What the running time of a request belongs to. Another request with the same key does the same work.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum RunKey {
    /// The request runs only this statement. The server's statistics have it under the same hash.
    Statement { hash: String },
    /// Several statements one after the other: a procedure, or the text of a batch.
    Code { id: CodeIdentity },
    /// A larger request, recognized by its login, its program and one part of it. Another request can have all three and do
    /// something else, so two of them are only alike at the same time of the day.
    Request { id: Digest },
}

impl RunKey {
    /// A server that knows no hash gives none, or one of zeros.
    pub fn of_statement(hash: Option<&str>) -> Option<Self> {
        let hash = hash.filter(|hash| hash.bytes().any(|digit| digit != b'0'))?;
        Some(Self::Statement { hash: hash.to_owned() })
    }

    /// `None` without a login or a program, because then it could be anybody's.
    pub fn of_part(client: Option<&ActivityClient>, part: RunningPart<'_>) -> Option<Self> {
        let (login, program) = client?.program()?;
        Some(Self::Request { id: Digest::json(&("request-1", &**login, &**program, part)).ok()? })
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Statement { hash } => (1..=256).contains(&hash.len()),
            Self::Code { id } => id.is_valid(),
            Self::Request { .. } => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(user: Option<&str>, application: Option<&str>, host: &str) -> ActivityClient {
        ActivityClient { application: application.map(Into::into), user: user.map(Into::into), host: Some(host.into()) }
    }

    /// Otherwise all statements without a hash would be runs of one and the same.
    #[test]
    fn a_hash_of_zeros_recognizes_nothing() {
        assert_eq!(RunKey::of_statement(Some("0A")), Some(RunKey::Statement { hash: "0A".into() }));
        for none in [None, Some(""), Some("0"), Some("0000000000000000")] {
            assert_eq!(RunKey::of_statement(none), None, "{none:?}");
        }
    }

    #[test]
    fn a_part_recognizes_a_request_only_with_its_login_and_its_program() {
        let part = RunningPart::Statement("A1");
        let key = |user, application, host| RunKey::of_part(Some(&client(user, application, host)), part);
        let job = key(Some("loader"), Some("jobs"), "one");
        assert!(job.is_some());
        assert_eq!(job, key(Some("loader"), Some("jobs"), "two"), "a container has another host each time");
        for other in [key(Some("reader"), Some("jobs"), "one"), key(Some("loader"), Some("shop"), "one")] {
            assert!(other.is_some() && other != job);
        }
        for (user, application) in [(None, Some("jobs")), (Some("loader"), None), (Some(""), Some("jobs"))] {
            assert_eq!(key(user, application, "one"), None);
        }
        assert_eq!(RunKey::of_part(None, part), None);
        let client = client(Some("loader"), Some("jobs"), "one");
        assert_ne!(job, RunKey::of_part(Some(&client), RunningPart::Statement("A2")));
    }
}
