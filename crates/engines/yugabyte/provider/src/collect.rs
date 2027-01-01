//! The driver owns the YSQL session and settles it after every observation outcome.
use crate::{YugabytePlan, YugabyteProvider};
use culprit_model::{Result, StateSourceCoverage, interactive::ExplainMode, snapshot_options::SnapshotOptions};
use culprit_protocol::text_query::NoticeRead;
use culprit_yugabyte_knowledge::{
    paged_capture::PageRead,
    reads::{OwnRow, ScanDriver, Target, observe},
    scan::YugabyteAcquisition,
};
use std::{
    future::Future,
    time::{Duration, Instant},
};

impl ScanDriver for YugabyteProvider {
    type Elapsed = tokio::time::error::Elapsed;

    fn target(&self) -> Target<'_> {
        Target {
            owner: self.connector.owner(),
            host: &self.connector.host,
            port: self.connector.port,
            environment: self.environment,
        }
    }

    fn plan_deadline(&self) -> Instant {
        self.deadline_in(culprit_pgwire_host::COLLECTOR.statement_timeout)
    }

    fn deadline_in(&self, time: Duration) -> Instant {
        (tokio::time::Instant::now() + time).into_std()
    }

    async fn read_list(
        &self,
        session: &mut impl NoticeRead,
        list: PageRead,
    ) -> Result<(Vec<OwnRow>, StateSourceCoverage)> {
        crate::paged::read_list(&self.connector, session, list).await
    }

    async fn observe_substep<T: Send>(&self, work: impl Future<Output = Result<T>> + Send) -> Result<T> {
        crate::read::substep_deadline(culprit_model::limits::OBSERVE_TIMEOUT, work).await
    }

    async fn estimate(&self, sql: &str) -> Result<YugabytePlan> {
        // The largest future of a scan, at its deepest place. Everybody above would keep room for it on the stack.
        Box::pin(self.explain_ysql(sql, ExplainMode::Estimated)).await
    }

    async fn until<T: Send>(
        &self,
        deadline: Instant,
        work: impl Future<Output = T> + Send,
    ) -> std::result::Result<T, Self::Elapsed> {
        tokio::time::timeout_at(deadline.into(), work).await
    }
}

pub(crate) async fn snapshot(
    provider: &YugabyteProvider,
    name: &str,
    options: &SnapshotOptions,
) -> culprit_model::Result<YugabyteAcquisition> {
    let mut session = crate::read::scan(provider.connector.clone());
    let result = observe(provider, name, options, &mut session).await;
    session.finish(result).await
}

#[cfg(test)]
mod tests;
