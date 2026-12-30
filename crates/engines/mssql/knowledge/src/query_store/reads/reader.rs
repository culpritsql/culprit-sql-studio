//! Bounded native operations. The caller owns this reader through completion and shutdown.
use super::layout::NativeLayout;
use super::runtime;
use super::runtime::PlanSummary;
use crate::row::NativeRow;
use crate::row::{integer, invalid_data};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::workload::RuntimePopulationCatalog;
use culprit_model::{NativeIdentity, Result, coverage::UnreadCount};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
mod authority;
use authority::{Membership, Profile, Window};
mod batch;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
mod summaries;
const MAX_RESULT_ROWS: usize = 10_000;
// Synapse exposes placeholder count/context/memory values. Only these native SQL Server database profiles
// own the query compilation measurements consumed here; an unknown edition never inherits that meaning.
pub const COMPILATION_NATIVE_EDITIONS: &[i64] = crate::platform::CATALOG_EDITIONS;

pub struct Reader<R> {
    io: R,
    layout: Option<RuntimeLayout>,
    window: Window,
    profile: Profile,
    membership: Membership,
    stopped: Option<culprit_model::Error>,
    requested_population: Option<NativeIdentity>,
    summaries: Option<Result<Vec<PlanSummary>>>,
    unread_counts: Vec<UnreadCount>,
    connection_generation: Option<u64>,
    batch: Option<batch::Batch>,
}
#[derive(Clone, Copy)]
struct RuntimeLayout {
    variants: super::variants_sql::Availability,
    population: super::replicas::Population,
    mode: crate::query_store::QueryStoreReadMode,
}
impl<R: SqlServerSession> Reader<R> {
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn observed_native_layout(&self) -> Result<NativeLayout> {
        self.profile.observed().ok_or_else(invalid_data)
    }

    /// Read-only access for transport instrumentation. All dispatch still goes through this reader.
    pub fn session(&self) -> &R {
        &self.io
    }

    pub fn new(io: R) -> Self {
        Self {
            io,
            layout: None,
            window: Window::Unread,
            profile: Profile::Requested(Default::default()),
            membership: Membership::Undiscovered,
            stopped: None,
            requested_population: None,
            summaries: None,
            unread_counts: Vec::new(),
            connection_generation: None,
            batch: None,
        }
    }
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn with_test_layout(io: R, row: &NativeRow) -> Result<Self> {
        let mut reader = Self::new(io);
        reader.profile.observe(row)?;
        Ok(reader)
    }
    /// The scan may retain current configuration from its existing governance metadata read. Ordinary history,
    /// compiler admission and resource-pressure templates keep their identity-only projection.
    pub fn request_configured_log_rates(&mut self) -> Result<()> {
        self.admit()?;
        if self.window.current().is_some() || self.batch.is_some() || self.profile.observed().is_some() {
            return Err(invalid_data());
        }
        self.profile = Profile::Requested(crate::database_identity::GovernanceProjection::ConfiguredLogRates);
        Ok(())
    }

    pub fn configured_log_rates(
        &self,
        shutdown: SourceShutdown,
        host: &str,
        port: u16,
    ) -> Result<Option<crate::resources::log_rates::ConfiguredLogRateRead>> {
        if shutdown != SourceShutdown::Quiescent {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        let Some(window) = self.window.verified() else { return Ok(None) };
        if self.stopped.is_some() || !self.profile.admits_log_rates()? {
            return Ok(None);
        }
        let Some(context) = window.compilation_context(host, port) else { return Ok(None) };
        let Some(point) = window.configured_log_rates.clone()? else { return Ok(None) };
        use crate::resources::log_rates::{CONFIGURED_LOG_RATES_SOURCE, ConfiguredLogRateRead};
        ConfiguredLogRateRead::from_original(
            context,
            culprit_model::StateSourceCoverage::partial(
                CONFIGURED_LOG_RATES_SOURCE.into(),
                1,
                culprit_model::coverage::WhyPartial::UnknownServer,
            ),
            Some(point),
            true,
        )
        .map(Some)
    }

    /// Inspect only this reader's already acquired source profile; never perform replacement discovery.
    pub fn require_compilation_profile(&self) -> Result<()> {
        self.admit()?;
        if self.profile.observed().is_some_and(|layout| COMPILATION_NATIVE_EDITIONS.contains(&layout.edition)) {
            return Ok(());
        }
        Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ))
    }
    pub fn select_population(&mut self, requested: Option<&NativeIdentity>) -> Result<()> {
        self.admit()?;
        if (self.layout.is_some() || self.membership.catalog().is_some())
            && self.requested_population.as_ref() != requested
        {
            return Err(invalid_data());
        }
        if let Some(requested) = requested {
            super::replicas::requested_group(requested)?;
        }
        self.requested_population = requested.cloned();
        Ok(())
    }
    pub fn population_catalog(&self) -> Option<&RuntimePopulationCatalog> {
        self.membership.catalog()
    }
    pub fn selected_population(&self) -> Result<Option<NativeIdentity>> {
        self.layout.map(|layout| layout.population.identity()).transpose().map(Option::flatten)
    }
    pub fn accepts_local_capture(&self) -> Option<bool> {
        self.layout.map(|layout| layout.mode.accepts_local_capture())
    }
    pub fn is_population_batch(&self) -> bool {
        self.batch.is_some()
    }
    /// Original native window metadata remains query-global; a selected runtime group supplies no compiler owner.
    pub fn compilation_context(&self, host: &str, port: u16) -> Option<culprit_protocol::NativeReadContext> {
        self.window.current()?.compilation_context(host, port)
    }
    /// An owned whole-read stop is distinct from a source-local result cap such as one oversized dataset.
    pub fn retirement_reason(&self) -> Option<&culprit_model::Error> {
        self.stopped.as_ref()
    }
    pub async fn population(&mut self) -> Result<super::replicas::Population> {
        Ok(self.runtime_layout().await?.population)
    }
    fn admit(&self) -> Result<()> {
        if let Some(error) = &self.stopped {
            return Err(error.clone());
        }
        if self.window.current().is_some_and(|window| !window.retained) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
    fn retire(&mut self, error: &culprit_model::Error) {
        self.stopped.get_or_insert_with(|| error.clone());
        // Claims and cached rows have one original owner. Neither survives its failed proof.
        self.batch = None;
        self.summaries = None;
        self.window.invalidate();
    }

    fn observe_failure(&mut self, error: &culprit_model::Error) {
        if crate::session::stops_remaining_reads(error) {
            self.retire(error);
        }
    }
    pub fn source_changed(&mut self) -> culprit_model::Error {
        let error = CollectionStop::SourceChanged.error();
        self.observe_failure(&error);
        error
    }
    pub async fn read_rows(&mut self, sql: &str) -> Result<Vec<NativeRow>> {
        self.read(sql, vec![], MAX_RESULT_ROWS).await
    }
    async fn window_parameterized_rows(
        &mut self,
        minutes: u32,
        build: impl FnOnce(&super::window_sql::IntervalFilter) -> Result<(String, Vec<SqlParameter>)>,
    ) -> Result<Vec<NativeRow>> {
        let window = self.window(minutes).await?.interval_filter();
        let (sql, extra) = build(&window)?;
        let mut parameters = window.parameters;
        parameters.extend(extra);
        self.read(&sql, parameters, MAX_RESULT_ROWS).await
    }
    pub async fn read(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) -> Result<Vec<NativeRow>> {
        crate::session::bounded_rows(self, sql, parameters, limit).await
    }
    pub async fn window(&mut self, window_minutes: u32) -> Result<super::window_sql::FrozenWindow> {
        self.runtime_layout().await?;
        self.native_window(window_minutes).await
    }
    /// Freeze native database/interval authority independently of runtime population discovery.
    async fn native_window(&mut self, window_minutes: u32) -> Result<super::window_sql::FrozenWindow> {
        self.admit()?;
        if let Some(window) = self.window.current() {
            return if window.matches_request(window_minutes) { Ok(window.clone()) } else { Err(invalid_data()) };
        }
        let layout = self.native_layout().await?;
        let detail = self.profile.projection();
        let rows = self
            .read(
                &super::window_sql::metadata_sql_detail(layout.waits, false, layout.edition, detail),
                vec![SqlParameter::Integer(i64::from(window_minutes))],
                1,
            )
            .await?;
        let [row] = rows.as_slice() else { return Err(invalid_data()) };
        let window = match super::window_sql::FrozenWindow::decode_detail(row, window_minutes, layout.waits, detail) {
            Ok(window) => window,
            Err(error) => {
                self.observe_failure(&error);
                return Err(error);
            }
        };
        if !window.retained
            || window.database.edition != layout.edition
            || window.page_server_reads != layout.page_server_reads
        {
            return Err(self.source_changed());
        }
        self.window = Window::Provisional(window.clone());
        Ok(window)
    }
    async fn runtime_layout(&mut self) -> Result<RuntimeLayout> {
        self.admit()?;
        if let Some(layout) = self.layout {
            return Ok(layout);
        }
        let native = self.native_layout().await?;
        self.prepare_population_catalog(native).await?;
        if matches!(self.membership, Membership::AwaitingSummaries) {
            // A population-only call has no authenticated runtime window or rows to establish bounded membership.
            return Err(self.source_changed());
        }
        let population = match self.membership.original() {
            Some(listed) => match listed.select(self.requested_population.as_ref().or(self.membership.only_group())) {
                Ok(population) => population,
                Err(error) => {
                    self.retire(&error);
                    return Err(error);
                }
            },
            None if self.requested_population.is_some() => {
                if self.membership.relies_on_summaries() {
                    self.select_observed_population()?
                } else {
                    let error = culprit_model::Error::new(
                        culprit_model::ErrorCode::Unsupported,
                        culprit_model::t!("provider.mssql.query_store.population_missing"),
                    );
                    self.retire(&error);
                    return Err(error);
                }
            }
            None if self.membership.relies_on_summaries() => self.select_observed_population()?,
            None => super::replicas::Population::Unpartitioned,
        };
        let layout = RuntimeLayout { variants: native.variants, mode: native.mode, population };
        self.layout = Some(layout);
        Ok(layout)
    }

    pub async fn native_layout(&mut self) -> Result<NativeLayout> {
        self.admit()?;
        if let Some(layout) = self.profile.observed() {
            return Ok(layout);
        }
        let rows = self.read(&runtime::layout_query(self.profile.projection()), vec![], 1).await?;
        let [row] = rows.as_slice() else { return Err(invalid_data()) };
        self.profile.observe(row)
    }

    /// Runtime membership has its own authority. Query-global compiler facts need only the native layout.
    async fn prepare_population_catalog(&mut self, layout: NativeLayout) -> Result<()> {
        self.admit()?;
        if !matches!(self.membership, Membership::Undiscovered) {
            return Ok(());
        }
        match layout.partitioned {
            false => {
                if layout.mode == crate::query_store::QueryStoreReadMode::ReadCaptureSecondary {
                    let error = culprit_model::Error::new(
                        culprit_model::ErrorCode::Unsupported,
                        culprit_model::t!("provider.mssql.query_store.population_unavailable"),
                    );
                    self.retire(&error);
                    return Err(error);
                }
                self.membership = Membership::Unpartitioned(super::replicas::unpartitioned_catalog());
            }
            true => {
                let rows =
                    self.read(super::catalog_sql::REPLICAS, vec![], super::replicas::MAX_REPLICA_GROUP_ROWS).await?;
                if rows.is_empty() {
                    self.membership = Membership::AwaitingSummaries;
                    return Ok(());
                }
                let catalog = super::replicas::decode_catalog(&rows).map_err(|_| self.source_changed())?;
                self.membership = Membership::from_replicas(catalog)?;
            }
        }
        Ok(())
    }

    async fn query_native(
        &mut self,
        sql: &str,
        parameters: Vec<SqlParameter>,
        row_limit: usize,
    ) -> crate::session::ReadResult<Vec<NativeRow>> {
        self.admit().map_err(ReadError::Source)?;
        let result = self.io.query(sql, parameters, row_limit).await;
        match &result {
            Err(ReadError::Source(error)) => self.observe_failure(error),
            Err(ReadError::Stopped(stop)) => self.observe_failure(&stop.error()),
            Ok(_) => (),
        }
        let rows = result?;
        let generation = self.io.connection_generation();
        if self.connection_generation.is_some() && generation != self.connection_generation {
            return Err(ReadError::Source(self.source_changed()));
        }
        self.connection_generation = generation;
        let charged = self.batch.as_mut().map(|batch| batch.charge(&rows)).transpose();
        if let Err(error) = charged {
            self.retire(&error);
            return Err(ReadError::Source(error));
        }
        Ok(rows)
    }
    pub async fn verify_window(&mut self) -> Result<super::window_sql::WindowVerification> {
        let mut window = self.window.withdraw().ok_or_else(invalid_data)?.clone();
        let (sql, parameters) = super::window_sql::verify_query(&window);
        let result = self.read(&sql, parameters, 1).await.and_then(|rows| {
            let [row] = rows.as_slice() else { return Err(invalid_data()) };
            window.verify(row)
        });
        if result.is_err() {
            window.invalidate_endpoint();
        }
        self.window = Window::Provisional(window);
        result.as_ref().map_err(Clone::clone)?;
        if self.window.current().is_some_and(|window| !window.retained) {
            return result;
        }
        self.verify_population().await?;
        self.refresh_observed_window()?;
        let Window::Provisional(window) = std::mem::take(&mut self.window) else { return Err(invalid_data()) };
        self.window = Window::Verified(window);
        result
    }
    pub async fn verify_population(&mut self) -> Result<()> {
        self.admit()?;
        if self.is_population_batch() || self.membership.relies_on_summaries() {
            return self.verify_batch_catalog().await;
        }
        let layout = self.layout.ok_or_else(invalid_data)?;
        if let super::replicas::Population::ReplicaGroup(_) = layout.population {
            let rows = self.read(super::catalog_sql::REPLICAS, vec![], super::replicas::MAX_REPLICA_GROUP_ROWS).await?;
            let current = super::replicas::decode_catalog(&rows).map_err(|_| self.source_changed())?;
            if current.select(layout.population.identity()?.as_ref()).ok() != Some(layout.population) {
                return Err(self.source_changed());
            }
        }
        Ok(())
    }
    /// Whether only the rows of the window can say whose workload this is.
    fn chooses_by_rows(&self) -> bool {
        self.membership.relies_on_summaries()
            || self.requested_population.is_none() && self.membership.needs_rows_to_choose()
    }
    async fn verify_batch_catalog(&mut self) -> Result<()> {
        let rows = self.read(runtime::LAYOUT, vec![], 1).await?;
        let [row] = rows.as_slice() else { return Err(self.source_changed()) };
        if NativeLayout::decode(row).ok() != self.profile.observed() {
            return Err(self.source_changed());
        }
        if self.membership.relies_on_summaries() {
            let rows = self.read(super::catalog_sql::REPLICAS, vec![], super::replicas::MAX_REPLICA_GROUP_ROWS).await?;
            if !rows.is_empty() {
                return Err(self.source_changed());
            }
        } else if let Some(original) = self.membership.original().cloned() {
            let rows = self.read(super::catalog_sql::REPLICAS, vec![], super::replicas::MAX_REPLICA_GROUP_ROWS).await?;
            let current = super::replicas::decode_catalog(&rows).map_err(|_| self.source_changed())?;
            if current != original {
                return Err(self.source_changed());
            }
        }
        Ok(())
    }
    async fn verify_batch(
        &mut self,
    ) -> Result<(super::window_sql::FrozenWindow, super::window_sql::WindowVerification)> {
        self.admit()?;
        if !self.is_population_batch() {
            return Err(invalid_data());
        }
        let verification = self.verify_window().await?;
        if verification == super::window_sql::WindowVerification::RuntimePopulationChanged {
            return Err(self.source_changed());
        }
        Ok((self.window.current().ok_or_else(invalid_data)?.clone(), verification))
    }
    /// What the summaries lack. A plan that was left out counts for every replica group, because its row wasn't read.
    pub fn unread_counts(&self) -> &[UnreadCount] {
        &self.unread_counts
    }
    pub async fn summary(&mut self, window_minutes: u32) -> Result<Vec<PlanSummary>> {
        let native = self.native_layout().await?;
        self.prepare_population_catalog(native).await?;
        if !self.chooses_by_rows() {
            self.runtime_layout().await?;
            if self.batch.is_none() {
                self.summaries = None;
            }
        }
        self.load_summaries(window_minutes).await?;
        let population = self.population().await?;
        Ok(self.summaries()?.iter().filter(|row| row.population == population).cloned().collect())
    }
    pub async fn waits(
        &mut self,
        window_minutes: u32,
        plan_ids: Option<&[String]>,
    ) -> Result<Vec<super::waits::Summary>> {
        if plan_ids.is_some_and(|ids| ids.is_empty()) {
            return Ok(Vec::new());
        }
        if self.batch.is_some() {
            return self.batch_waits(window_minutes, plan_ids).await;
        }
        let window = self.window(window_minutes).await?;
        if window.capture == culprit_protocol::wait_semantics::WaitCaptureState::Unavailable {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("provider.mssql.query_waits.not_captured"),
            ));
        }
        let selected_plans = plan_ids.map(ids_parameter).transpose()?;
        let window = window.interval_filter();
        let population = self.population().await?;
        let sql = super::waits::summary_sql(selected_plans.is_some(), population, &window);
        let mut parameters = window.parameters;
        parameters.extend(selected_plans);
        self.read(&sql, parameters, MAX_RESULT_ROWS)
            .await?
            .iter()
            .map(|row| {
                let summary = super::waits::Summary::decode(row, plan_ids.is_some())?;
                if summary.population != population {
                    return Err(self.source_changed());
                }
                Ok(summary)
            })
            .collect()
    }
    pub async fn definitions(
        &mut self,
        ids: &[String],
        kind: super::definitions::Kind,
        limit: usize,
    ) -> Result<Vec<super::definitions::Definition>> {
        let result = super::definitions::read(self, ids, kind, limit).await;
        if let Err(error) = &result {
            self.observe_failure(error);
        }
        result
    }
    pub async fn compilations(&mut self, ids: &[String]) -> Result<Vec<crate::query_store::compilation::Compilation>> {
        self.require_compilation_profile()?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = self.read(&super::costs::compilation_sql(), vec![ids_parameter(ids)?], MAX_RESULT_ROWS).await?;
        let mut observed = std::collections::BTreeSet::new();
        let mut compilations = Vec::with_capacity(rows.len());
        for row in &rows {
            let compilation = crate::query_store::compilation::Compilation::decode(row)?;
            if !ids.contains(&compilation.identity.query_id) || !observed.insert(compilation.identity.query_id.clone())
            {
                return Err(self.source_changed());
            }
            compilations.push(compilation);
        }
        Ok(compilations)
    }
    pub(super) fn definition_layout(&self) -> Option<NativeLayout> {
        self.layout.and(self.profile.observed())
    }
    pub fn variant_families_supported(&self) -> bool {
        self.variant_family_availability() == super::variants_sql::Availability::Readable
    }
    pub fn variant_family_availability(&self) -> super::variants_sql::Availability {
        self.layout.map(|layout| layout.variants).unwrap_or(super::variants_sql::Availability::Unavailable)
    }
    pub async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

#[async_trait::async_trait]
impl<R: SqlServerSession> SqlServerSession for Reader<R> {
    fn engine(&self) -> culprit_model::Engine {
        self.io.engine()
    }

    async fn query(
        &mut self,
        sql: &str,
        parameters: Vec<SqlParameter>,
        row_limit: usize,
    ) -> crate::session::ReadResult<Vec<NativeRow>> {
        self.query_native(sql, parameters, row_limit).await
    }
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        self.io.declared_use()
    }
    fn when_busy(&self) -> culprit_protocol::recipes::WhenBusy {
        self.io.when_busy()
    }
    fn measured_loads(&mut self, loads: culprit_protocol::read_metrics::ReadLoads) {
        self.io.measured_loads(loads);
    }
    fn queries(&self) -> u32 {
        self.io.queries()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

pub fn ids_parameter(ids: &[String]) -> Result<SqlParameter> {
    let mut xml = String::from("<ids>");
    for id in ids {
        let id = id.parse::<i64>().ok().filter(|id| *id >= 0).ok_or_else(invalid_data)?;
        xml.push_str(&format!("<id id=\"{id}\"/>"));
    }
    xml.push_str("</ids>");
    Ok(SqlParameter::Text(xml))
}

#[cfg(any(test, feature = "native-test-support"))]
impl<R: SqlServerSession> Reader<R> {
    pub fn fixture_session_mut(&mut self) -> &mut R {
        &mut self.io
    }

    pub fn fixture_window(&self) -> Option<&super::window_sql::FrozenWindow> {
        self.window.current()
    }

    pub fn has_replica_catalog(&self) -> bool {
        self.membership.original().is_some()
    }

    pub fn has_empty_replica_catalog(&self) -> bool {
        self.membership.relies_on_summaries()
    }

    pub fn has_cached_summaries(&self) -> bool {
        self.summaries.is_some()
    }
}

#[cfg(test)]
mod datasets_tests;

#[cfg(test)]
mod batch_tests;

#[cfg(test)]
mod compilation_profile_tests;

#[cfg(test)]
mod configured_log_rate_tests;

#[cfg(test)]
mod interval_filter_tests;

#[cfg(test)]
mod observed_tests;

#[cfg(test)]
mod replica_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod read_tests;

#[cfg(test)]
mod profile_failure_tests;

#[cfg(test)]
mod native_population_profile_tests;
