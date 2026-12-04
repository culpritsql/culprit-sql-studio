//! The saved observation keeps its Core envelope and delegates native interpretation.
use super::*;
use culprit_clickhouse_knowledge::evidence::{CurrentRequestWork, RequestCounters, RequestWorkScope};
use culprit_model::Counter;

pub use culprit_clickhouse_knowledge::evidence::{
    ClickHouseProcessInterval, clickhouse_running_actor, clickhouse_running_statement,
};

pub(super) const ENGINE: EngineId = crate::engine_ids::CLICKHOUSE;

fn read_counter(value: &str) -> Result<Counter> {
    Counter::parse(value).map_err(|_| CollectionStop::InvalidPage.error())
}

pub fn clickhouse_request_resource_counters(work: RequestCounters) -> RequestResourceCounters {
    RequestResourceCounters {
        elapsed_us: work.elapsed_us.into(),
        read_rows: work.read_rows.into(),
        read_bytes: work.read_bytes.into(),
        written_rows: work.written_rows.into(),
        written_bytes: work.written_bytes.into(),
        memory_bytes: work.memory_bytes.map(Into::into),
        cpu_us: work.cpu_us.map(Into::into),
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ClickHouseCurrentRequestWorkObservation {
    pub observed_at: String,
    pub actor: ActivityKey,
    pub database: String,
    /// Request schema and session default schema are different source facts.
    pub scope: ActivityScopeBasis,
    pub statement_identity: NativeIdentity,
    pub statement: DefinitionPayload,
    pub work: Box<RequestResourceCounters>,
    pub interval: ClickHouseProcessInterval,
}

impl ClickHouseCurrentRequestWorkObservation {
    pub fn from_declared(row: CurrentRequestWork) -> Self {
        Self {
            observed_at: row.observed_at,
            actor: row.actor,
            database: row.database,
            scope: ActivityScopeBasis::SessionDatabase,
            statement_identity: row.statement_identity,
            statement: row.statement,
            work: Box::new(clickhouse_request_resource_counters(row.work)),
            interval: row.interval,
        }
    }

    pub fn declared(&self) -> Result<CurrentRequestWork> {
        if self.scope != ActivityScopeBasis::SessionDatabase
            || !valid_request_work_envelope(
                &self.observed_at,
                &self.actor,
                &self.database,
                self.scope,
                &self.statement_identity,
                &self.statement,
                CurrentRequestWorkProfile::ClickHouseProcess,
            )
        {
            return Err(CollectionStop::InvalidPage.error());
        }
        let work = &self.work;
        let row = CurrentRequestWork {
            observed_at: self.observed_at.clone(),
            actor: self.actor.clone(),
            database: self.database.clone(),
            scope: RequestWorkScope::SessionDatabase,
            statement_identity: self.statement_identity.clone(),
            statement: self.statement.clone(),
            work: RequestCounters {
                elapsed_us: read_counter(&work.elapsed_us)?,
                read_rows: read_counter(&work.read_rows)?,
                read_bytes: read_counter(&work.read_bytes)?,
                written_rows: read_counter(&work.written_rows)?,
                written_bytes: read_counter(&work.written_bytes)?,
                memory_bytes: work.memory_bytes.as_deref().map(read_counter).transpose()?,
                cpu_us: work.cpu_us.as_deref().map(read_counter).transpose()?,
            },
            interval: self.interval,
        };
        if !row.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(row)
    }

    pub fn is_valid(&self) -> bool {
        self.declared().is_ok()
    }

    pub fn key(&self) -> Result<String> {
        self.declared()?.key()
    }

    pub fn fits_source_scope(&self, source: &CollectionDescription) -> bool {
        request_work_fits_source(CurrentRequestWorkProfile::ClickHouseProcess, source, |context, result| {
            self.matches_result(context, result)
        })
    }

    pub(crate) fn matches_result(&self, context: &NativeReadContext, result: &FocusedRequestResult) -> bool {
        request_work_matches_result(
            self.is_valid(),
            ENGINE,
            &self.database,
            &self.actor,
            &self.statement_identity,
            &self.observed_at,
            context,
            result,
        )
    }

    pub fn redact(&mut self) {
        redact_request_statement(&mut self.statement, crate::engines::native_policy::clickhouse().grammar());
    }

    pub fn into_observation(self, source: impl Into<crate::SourceId>) -> Result<crate::Observation> {
        let key = self.key()?;
        let obs = crate::Observation::engine_sample(
            source,
            key,
            crate::facts::EngineFact::Clickhouse(crate::facts::ClickhouseFact::CurrentRequestWork(Box::new(self))),
        );
        if !obs.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(obs)
    }
}
