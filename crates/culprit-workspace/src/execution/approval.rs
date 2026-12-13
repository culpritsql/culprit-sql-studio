//! Process-local approvals for the editor's ordered statement batch.
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use culprit_model::{
    error::{Error, ErrorCode, Result},
    t,
};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};

use crate::connection::SavedRoute;

const MAX_PENDING: usize = 32;
const TTL: Duration = Duration::from_secs(120);

#[derive(Default)]
pub(crate) struct Approvals(Mutex<Pending>);

#[derive(Default)]
struct Pending {
    key: Option<hmac::Key>,
    entries: VecDeque<Entry>,
}

struct Entry {
    token: hmac::Tag,
    expires: Instant,
    approval: BatchApproval,
}

pub(crate) struct BatchApproval {
    alias: String,
    id: String,
    revision: String,
    statements: VecDeque<hmac::Tag>,
}

pub(crate) fn refused() -> Error {
    Error::new(ErrorCode::PermissionDenied, t!("engine.execution.approval_changed"))
}

pub(crate) fn result_withheld() -> Error {
    Error::new(ErrorCode::PermissionDenied, t!("engine.execution.approval_result_withheld"))
}

pub(super) fn continuation_failed() -> Error {
    Error::new(ErrorCode::PermissionDenied, t!("engine.execution.approval_continuation_failed"))
}

fn random_bytes() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    SystemRandom::new().fill(&mut bytes).map_err(|_| refused())?;
    Ok(bytes)
}

impl Approvals {
    pub(crate) fn issue(&self, route: &SavedRoute, sql: &[String]) -> Result<String> {
        if sql.is_empty() {
            return Err(refused());
        }
        let mut pending = self.0.lock().map_err(|_| refused())?;
        if pending.key.is_none() {
            pending.key = Some(hmac::Key::new(hmac::HMAC_SHA256, &random_bytes()?));
        }
        let key = pending.key.as_ref().ok_or_else(refused)?;
        let approval = BatchApproval {
            alias: route.name.clone(),
            id: route.stored.id.clone(),
            revision: route.revision.clone(),
            statements: sql.iter().map(|statement| hmac::sign(key, statement.as_bytes())).collect(),
        };
        pending.publish(approval)
    }

    pub(crate) fn consume(&self, route: &SavedRoute, token: &str, sql: &str) -> Result<BatchApproval> {
        let mut pending = self.0.lock().map_err(|_| refused())?;
        if token.len() != 43 {
            return Err(refused());
        }
        let key = pending.key.as_ref().ok_or_else(refused)?;
        let index = pending
            .entries
            .iter()
            .position(|entry| hmac::verify(key, token.as_bytes(), entry.token.as_ref()).is_ok())
            .ok_or_else(refused)?;
        let Entry { expires, mut approval, .. } = pending.entries.remove(index).ok_or_else(refused)?;
        let statement = approval.statements.pop_front().ok_or_else(refused)?;
        let key = pending.key.as_ref().ok_or_else(refused)?;
        if Instant::now() >= expires
            || approval.alias != route.name
            || approval.id != route.stored.id
            || approval.revision != route.revision
            || hmac::verify(key, sql.as_bytes(), statement.as_ref()).is_err()
        {
            return Err(refused());
        }
        Ok(approval)
    }

    pub(super) fn next(&self, approval: BatchApproval) -> Result<Option<String>> {
        if approval.statements.is_empty() {
            return Ok(None);
        }
        #[cfg(test)]
        if FAIL_NEXT_APPROVAL.replace(false) {
            return Err(refused());
        }
        self.0.lock().map_err(|_| refused())?.publish(approval).map(Some)
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static FAIL_NEXT_APPROVAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl Pending {
    fn publish(&mut self, approval: BatchApproval) -> Result<String> {
        let token = URL_SAFE_NO_PAD.encode(random_bytes()?);
        let key = self.key.as_ref().ok_or_else(refused)?;
        let tag = hmac::sign(key, token.as_bytes());
        let now = Instant::now();
        self.entries.retain(|entry| entry.expires > now);
        if self.entries.len() >= MAX_PENDING {
            self.entries.pop_front();
        }
        self.entries.push_back(Entry { token: tag, expires: now + TTL, approval });
        Ok(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_replay_changed_text_and_changed_route_have_one_refusal() {
        let home = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        workspace
            .connections()
            .add(crate::NewConnection {
                name: "orders".into(),
                input: "postgres://reader@fixture.invalid/orders".into(),
                ..Default::default()
            })
            .unwrap();
        let connections = workspace.connections();
        let route = connections.saved_route("orders").unwrap();
        let approvals = Approvals::default();
        let sql = "UPDATE orders SET status = 1";
        let statements = [sql.to_string(), "SELECT 1".into()];
        let token = approvals.issue(&route, &statements).unwrap();
        let approved = approvals.consume(&route, &token, sql).unwrap();
        let rotated = approvals.next(approved).unwrap().unwrap();
        let replay = approvals.consume(&route, &token, sql).err().unwrap();
        assert!(approvals.next(approvals.consume(&route, &rotated, "SELECT 1").unwrap()).unwrap().is_none());
        let wrong_text =
            approvals.consume(&route, &approvals.issue(&route, &statements).unwrap(), "SELECT 1").err().unwrap();
        let wrong_route = approvals.issue(&route, &statements).unwrap();
        workspace.connections().set_environment("orders", culprit_model::Environment::Production).unwrap();
        let fresh = connections.saved_route("orders").unwrap();
        let changed = approvals.consume(&fresh, &wrong_route, sql).err().unwrap();
        let token = approvals.issue(&route, &statements).unwrap();
        approvals.0.lock().unwrap().entries.back_mut().unwrap().expires = Instant::now();
        let expired = approvals.consume(&route, &token, sql).err().unwrap();
        for error in [replay, wrong_text, changed, expired] {
            assert_eq!(error.code, refused().code);
            assert_eq!(error.message, refused().message);
            assert_eq!(error.hint, refused().hint);
        }
    }
}
