//! The driver owns the admitted page fixture, its original actor clients and their retirement.
use super::fixture::{self, Fixture, invalid};
use crate::test_support::{
    batch,
    owned_source::limited_login::{LOGIN, LoginChange, signs_in},
};
use culprit_model::Result;
use futures_util::future::LocalBoxFuture;
use std::time::Instant;

pub use super::workload::{CompletedWorker, HOLDER_INSERTS_PER_WORKER, WRITER_APPLICATIONS, WRITERS_PER_PATTERN};
mod current_work;
mod schema_queue;
pub use schema_queue::{GATE_APP, OTHER_APP, VICTIM_APP};

pub struct PageFixture<'a>(pub(super) &'a mut Fixture);

impl PageFixture<'_> {
    pub fn provider(&self) -> Result<crate::MssqlProvider> {
        let pool = self.0.pool.as_ref().ok_or_else(|| invalid("owned fixture pool absent"))?;
        Ok(crate::MssqlProvider {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: self.0.port,
            environment: culprit_model::Environment::Development,
            pool: pool.clone(),
        })
    }

    /// The case has a database of its own, and the restricted login doesn't have a user there yet.
    pub async fn for_the_smaller_login(&self) -> Result<crate::MssqlProvider> {
        let mut admin = self.0.client("page-fixture-smaller-login").await?;
        let lets_in = format!("CREATE USER {LOGIN} FOR LOGIN {LOGIN}; {}", LoginChange::LetReadItsDatabase.sql());
        batch(&mut admin, &lets_in).await;
        crate::test_support::owned_case::retire(admin).await?;
        let pool = crate::conn::Pool::new(signs_in(self.0.connection_config("culprit-smaller-login")), None);
        Ok(crate::MssqlProvider { pool: std::sync::Arc::new(pool), ..self.provider()? })
    }

    pub async fn prepare_writer_pages(&mut self) -> Result<()> {
        self.0.prepare_writer_pages().await
    }

    pub async fn start_other_target_gate(&mut self) -> Result<()> {
        self.0.start_other_target_gate().await
    }

    /// Count what the indexes do for at most as long as `work` may take.
    pub async fn begin_index_measurement(&mut self, work: std::time::Duration) -> Result<()> {
        self.0.begin_index_measurement(work).await
    }

    pub async fn finish_index_measurement(&mut self) -> Result<super::fixture::IndexWindow> {
        self.0.finish_index_measurement().await
    }

    pub async fn start_writer_workload(&mut self) -> Result<Instant> {
        self.0.start_writer_workload().await
    }

    pub fn writer_workload_finished(&self) -> bool {
        self.0.writer_workload_finished()
    }

    pub async fn finish_writer_workload(&mut self) -> Result<(usize, super::writers::workload::CompletionCounts)> {
        let completed = self.0.finish_writer_workload().await?;
        Ok((completed.len(), super::writers::workload::require_completions(&completed)?))
    }

    pub async fn start_holder_gate(&mut self) -> Result<()> {
        self.0.start_holder_gate().await
    }

    pub async fn start_holder_workload(&mut self) -> Result<Instant> {
        self.0.start_holder_workload().await
    }

    pub async fn start_page_writers(&mut self) -> Result<Instant> {
        self.0.start_workload(false, false).await
    }

    pub fn workers_finished(&self) -> bool {
        self.0.workers_finished()
    }

    pub fn setup_elapsed_ms(&self) -> f64 {
        self.0.setup_elapsed_ms
    }

    pub async fn release_holder_gate(&mut self) -> Result<()> {
        self.0.release_holder_gate().await
    }

    pub async fn finish_workload(&mut self) -> Result<Vec<CompletedWorker>> {
        self.0.finish_workload().await
    }
}

pub async fn run_page_case(
    test: impl for<'a, 'f> FnOnce(&'a mut PageFixture<'f>) -> LocalBoxFuture<'a, Result<()>> + 'static,
) {
    Box::pin(fixture::run(|fixture| Box::pin(async move { test(&mut PageFixture(fixture)).await }))).await
}
