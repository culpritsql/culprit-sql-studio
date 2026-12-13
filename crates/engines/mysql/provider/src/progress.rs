//! One bounded current-request acquisition feeds interactive progress and retained native evidence.
#[cfg(any(test, feature = "native-test-support"))]
use crate::native as source_native;
use crate::{
    connect::{Connector, Scope},
    read::{OwnedRead, ReadSession, confirmed_result},
};
use culprit_model::Result;
use culprit_mysql_knowledge::{
    frozen_capture::FrozenCapture,
    read_request::progress_session_id,
    reads::capture::progress::{MAX_LIVE_QUERIES, bounded, current_request, interactive},
    request_work::MysqlProgress,
};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionBudget, NativeReadContext, SourceShutdown, request_work::NativeRequestOrigin};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

#[cfg(any(test, feature = "native-test-support"))]
use crate::connect::Flavor;
#[cfg(feature = "native-test-support")]
use culprit_model::StateSourceCoverage;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_mysql_knowledge::reads::capture::progress::bounded_budget;
#[cfg(feature = "native-test-support")]
use culprit_mysql_knowledge::request_work::MysqlCurrentRequestRead;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_protocol::{SourcePartition, request_work::RequestOrigin};

#[cfg(test)]
use culprit_model::identity::{ActivityScopeBasis, FocusedRequestBinding, FocusedRequestMembership};
#[cfg(test)]
use culprit_mysql_knowledge::{
    reads::capture::progress::{Captured, MAX_SOURCE_QUERIES},
    request_work::{MysqlStageObservation, MysqlStageUnavailable},
};
#[cfg(test)]
use culprit_protocol::CollectionStop;
#[cfg(test)]
mod fallback_tests;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

pub(crate) fn native_source(
    connector: Arc<Connector>,
    focus: NativeRequestOrigin,
    budget: &CollectionBudget,
) -> crate::FrozenReader {
    Box::new(Reader {
        io: ReadSession::new(connector.clone(), budget.clone(), Scope::Server),
        connector,
        focus,
        budget: budget.clone(),
        verified: None,
        generation: None,
    })
}

struct Reader<R = ReadSession> {
    io: R,
    connector: Arc<Connector>,
    focus: NativeRequestOrigin,
    budget: CollectionBudget,
    verified: Option<NativeReadContext>,
    generation: Option<u64>,
}

#[async_trait::async_trait]
impl<R: OwnedRead> NativeFrozenCapture for Reader<R> {
    type Frame = FrozenCapture;
    type Work = ClientReadMetrics;

    async fn observe(&mut self) -> Result<FrozenCapture> {
        self.verified = None;
        self.generation = None;
        if let Some(profile) = self.connector.profile() {
            profile.guard.ensure_active()?;
        }
        let origin = self.focus.as_origin();
        let captured = current_request(
            &mut self.io,
            self.connector.as_ref(),
            progress_session_id(&origin.actor.session.id)?,
            Some(origin),
            &self.budget,
        )
        .await?;
        if let Some(profile) = self.connector.profile() {
            profile.verify_compiled_policy()?;
            profile.guard.bind_native(&captured.snapshot.context, self.io.connection_generation())?;
        }
        self.generation = self.io.connection_generation();
        self.verified = Some(captured.snapshot.context.clone());
        Ok(FrozenCapture::CurrentRequest(Box::new(captured.snapshot)))
    }

    async fn verify(&mut self) -> Result<bool> {
        let Some(context) = &self.verified else { return Ok(false) };
        if let Some(profile) = self.connector.profile() {
            profile.guard.verify_final(context, self.io.connection_generation())?;
        }
        Ok(self.connector.profile().is_none()
            || self.generation.is_some() && self.generation == self.io.connection_generation())
    }

    fn query_count(&self) -> u32 {
        self.io.query_count()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.read_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

pub(crate) async fn query_progress(
    connector: &Arc<Connector>,
    session: &str,
    with_plan: bool,
) -> Result<MysqlProgress> {
    let session_id = progress_session_id(session)?;
    let budget = bounded(&culprit_read::application_budget(std::time::Duration::ZERO), MAX_LIVE_QUERIES);
    let mut reader = ReadSession::new(connector.clone(), budget.clone(), Scope::Server);
    acquire_progress(&mut reader, connector, session_id, &budget, with_plan).await
}
async fn acquire_progress<R: OwnedRead>(
    reader: &mut R,
    connector: &Connector,
    session: u64,
    budget: &CollectionBudget,
    with_plan: bool,
) -> Result<MysqlProgress> {
    let result = interactive(reader, connector, session, budget, with_plan).await;
    confirmed_result(reader, result).await
}
