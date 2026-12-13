//! Held Query Store history reader. The connection, native rows, interval cursor and recheck have one owner.
use super::{
    cursor::{self, Cursor, PlanRange},
    definitions, description,
};
use crate::{
    conn::Pool,
    query_store::{catalog_sql as sql, decode, replicas::Population},
    read::{NativeRead, Parameter, ReadError, ReadSession},
    value::Rec,
};
use chrono::{DateTime, Utc};
use culprit_model::Result;
use culprit_mssql_knowledge::database_identity::acquisition::DatabaseAcquisition;
use culprit_mssql_knowledge::query_store::{
    fragment::QueryStoreFragment,
    history::{HistoryMetadata, HistoryPage, HistoryRecheck, HistoryRow, ObservedGroups},
};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown, TelemetryStream};
use culprit_read::NativeHistoryCapture;
use std::{collections::BTreeSet, sync::Arc};

/// An exact requested interval and the budget admitted for all its streams.
pub struct HistorySelection {
    bounds: (DateTime<Utc>, DateTime<Utc>),
    budget: CollectionBudget,
}

impl HistorySelection {
    pub fn new(from: &str, until: &str, budget: CollectionBudget) -> Result<Self> {
        budget.validate()?;
        let bounds = culprit_protocol::collector_fleet::bounded_history_bounds(
            from,
            until,
            culprit_protocol::MAX_HISTORY_WINDOW_SECONDS,
            || culprit_model::Error::invalid(culprit_model::t!("collection.invalid_interval")),
        )?;
        Ok(Self { bounds, budget })
    }
}

pub(crate) fn open(
    pool: Arc<Pool>,
    request: HistorySelection,
    host: String,
    port: u16,
) -> Result<HistoryReader<ReadSession>> {
    let session = ReadSession::collection(pool, request.budget.clone())?;
    Ok(HistoryReader::with_io(session, request, host, port))
}
pub(crate) struct HistoryReader<R> {
    request: HistorySelection,
    host: String,
    port: u16,
    pub(super) session: R,
    pub(super) description: Option<description::Description>,
    definitions: definitions::Definitions,
    pub(super) observed_runtime_groups: BTreeSet<i64>,
    observed_wait_groups: BTreeSet<i64>,
}

struct PageQuery {
    sql: String,
    parameters: Vec<Parameter>,
    range: Option<(Cursor, Population, PlanRange)>,
}

impl<R: NativeRead> HistoryReader<R> {
    pub(super) fn with_io(session: R, request: HistorySelection, host: String, port: u16) -> Self {
        Self {
            request,
            host,
            port,
            session,
            description: None,
            definitions: definitions::Definitions::default(),
            observed_runtime_groups: BTreeSet::new(),
            observed_wait_groups: BTreeSet::new(),
        }
    }
    async fn admitted(&mut self) -> std::result::Result<(), ReadError> {
        self.description
            .as_ref()
            .ok_or_else(decode::malformed)?
            .acquisition
            .admit(&mut self.session)
            .await
            .map_err(ReadError::Source)
    }
    async fn page(
        &mut self,
        stream: TelemetryStream,
        token: Option<&str>,
    ) -> std::result::Result<HistoryPage, ReadError> {
        if matches!(stream, TelemetryStream::QueryDefinitions | TelemetryStream::PlanDefinitions) {
            self.admitted().await?;
            let description = self.description.as_ref().ok_or_else(decode::malformed)?;
            let interval = &description.history.interval.native_id;
            return self
                .definitions
                .page(
                    &mut self.session,
                    interval,
                    &self.request.budget,
                    stream,
                    token,
                    description.history.settings.layout,
                )
                .await;
        }
        if self.definitions.is_frozen() {
            return Err(decode::malformed().into());
        }
        let description = self.description.as_ref().ok_or_else(decode::malformed)?;
        if stream == TelemetryStream::QueryWaits
            && description.history.settings.wait_capture
                == culprit_protocol::wait_semantics::WaitCaptureState::Unavailable
        {
            return Ok(HistoryPage::Stopped(CollectionStop::SourceUnavailable));
        }
        let Some(query) = self.prepare_page(stream, token)? else {
            return Ok(HistoryPage::Page { records: vec![], next_cursor: None });
        };
        self.admitted().await?;
        let rows = self.session.query(&query.sql, query.parameters, self.request.budget.page_rows as usize + 1).await?;
        self.finish_page(stream, rows, query.range).map_err(ReadError::Source)
    }

    fn prepare_page(&self, stream: TelemetryStream, token: Option<&str>) -> Result<Option<PageQuery>> {
        let description = self.description.as_ref().ok_or_else(decode::malformed)?;
        let interval = description.history.interval.native_id.parse().map_err(|_| decode::malformed())?;
        let mut parameters =
            vec![Parameter::Integer(i64::from(self.request.budget.page_rows) + 1), Parameter::Integer(interval)];
        let range = if let Some(token) = token {
            let mut cursor = Cursor::parse(token, stream, &description.history.interval.native_id)?;
            match cursor.next_range(
                &description.history.replica_group_ids,
                description.plan_upper_bound,
                description.range_population(),
            )? {
                Some((population, range)) => {
                    if let Population::ReplicaGroup(group) = population {
                        parameters.push(Parameter::Integer(group))
                    }
                    parameters.extend([Parameter::Integer(range.lower), Parameter::Integer(range.upper)]);
                    Some((cursor, population, range))
                }
                None => return Ok(None),
            }
        } else {
            None
        };
        let selected = range.as_ref().map(|(_, population, _)| *population);
        let sql = match stream {
            TelemetryStream::QueryRuntime => sql::runtime(selected, &description.history.settings.layout),
            TelemetryStream::QueryWaits => sql::waits(selected, &description.history.settings.layout),
            _ => return Err(decode::malformed()),
        };
        Ok(Some(PageQuery { sql, parameters, range }))
    }
    fn finish_page(
        &mut self,
        stream: TelemetryStream,
        rows: Vec<Rec>,
        range: Option<(Cursor, Population, PlanRange)>,
    ) -> Result<HistoryPage> {
        let description = self.description.as_ref().ok_or_else(decode::malformed)?;
        let overflow = rows.len() > self.request.budget.page_rows as usize;
        let selected = range.as_ref().map(|(_, population, range)| (*population, range.clone()));
        let mut cursor = match range {
            Some((mut cursor, _population, range)) => {
                if overflow && let Err(reason) = cursor.split(range) {
                    return Ok(HistoryPage::Stopped(reason));
                }
                Some(cursor)
            }
            None if overflow => Some(Cursor::new(
                stream,
                description.history.interval.native_id.clone(),
                description.range_population(),
            )),
            None => None,
        };
        if overflow {
            return Ok(HistoryPage::Page {
                records: vec![],
                next_cursor: cursor.map(|cursor| cursor.encode()).transpose()?,
            });
        }
        let mut records = Vec::with_capacity(rows.len());
        for row in &rows {
            let population = Population::from_row(row)?;
            if description.history.settings.layout.partitioned != matches!(population, Population::ReplicaGroup(_)) {
                return Ok(HistoryPage::Stopped(CollectionStop::SourceChanged));
            }
            if let Some((selected, range)) = &selected {
                let plan = decode::integer(row, "plan_id")?;
                if plan < range.lower
                    || plan >= range.upper
                    || matches!(selected, Population::ReplicaGroup(_)) && population != *selected
                {
                    return Ok(HistoryPage::Stopped(CollectionStop::SourceChanged));
                }
            }
            let referent = self.definitions.reference(row)?;
            let measurement = culprit_mssql_knowledge::query_store::fragment::decode(row, stream, Default::default())?;
            if matches!(&measurement, QueryStoreFragment::QueryRuntime(runtime)
                if runtime.page_server_reads.as_ref().is_none_or(|statistics| statistics.availability != description.history.settings.layout.page_server_reads))
            {
                return Ok(HistoryPage::Stopped(CollectionStop::SourceChanged));
            }
            if !measurement.is_valid() || !referent.is_valid() {
                return Err(decode::malformed());
            }
            records.push(HistoryRow::Fragment { measurement, referent });
        }
        for row in &rows {
            if decode::integer(row, "plan_id")? >= description.plan_upper_bound {
                return Ok(HistoryPage::Stopped(CollectionStop::SourceChanged));
            }
        }
        if description.range_population() == cursor::PopulationRange::AllGroups {
            for row in &rows {
                let Population::ReplicaGroup(group) = Population::from_row(row)? else {
                    return Err(decode::malformed());
                };
                let groups = if stream == TelemetryStream::QueryRuntime {
                    &mut self.observed_runtime_groups
                } else {
                    &mut self.observed_wait_groups
                };
                groups.insert(group);
                if groups.len()
                    > culprit_model::workload::MAX_RUNTIME_POPULATIONS
                        .min(culprit_protocol::runtime_population::MAX_QUERY_HISTORY_DIMENSION_VALUES)
                {
                    return Ok(HistoryPage::Stopped(CollectionStop::RowLimit));
                }
            }
        }
        let next_cursor = if let Some(cursor) = cursor.take() {
            let mut remaining = cursor.clone();
            remaining
                .next_range(
                    &description.history.replica_group_ids,
                    description.plan_upper_bound,
                    description.range_population(),
                )?
                .map(|_| cursor.encode())
                .transpose()?
        } else {
            None
        };
        Ok(HistoryPage::Page { records, next_cursor })
    }
}

#[async_trait::async_trait]
impl<R: NativeRead> NativeHistoryCapture for HistoryReader<R> {
    type Header = HistoryMetadata;
    type Row = HistoryRow;
    type Completion = HistoryRecheck;
    type Work = crate::SourceReadMetrics;

    async fn observe(&mut self) -> Result<HistoryMetadata> {
        let acquisition = DatabaseAcquisition::read(&mut self.session, &self.host, self.port).await?;
        acquisition.admit(&mut self.session).await?;
        let description = description::read(&mut self.session, self.request.bounds, acquisition).await?;
        let header = description.history.clone();
        self.description = Some(description);
        Ok(header)
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<HistoryPage> {
        self.page(stream, cursor).await.map_err(ReadError::into_error)
    }
    async fn recheck(&mut self) -> Result<HistoryRecheck> {
        self.admitted().await.map_err(ReadError::into_error)?;
        let before = self.description.as_ref().ok_or_else(decode::malformed)?;
        let mut current = description::read(&mut self.session, self.request.bounds, before.acquisition.clone()).await?;
        let after = before.acquisition.recheck(&mut self.session, &self.host, self.port).await?;
        current.history.owner = before.acquisition.completed(&after)?;
        let observed_groups =
            (before.range_population() == cursor::PopulationRange::AllGroups).then(|| ObservedGroups {
                runtime: std::mem::take(&mut self.observed_runtime_groups),
                waits: std::mem::take(&mut self.observed_wait_groups),
            });
        Ok(HistoryRecheck { metadata: current.history, observed_groups })
    }
    fn query_count(&self) -> u32 {
        self.session.queries()
    }
    fn read_metrics(&self) -> Option<crate::SourceReadMetrics> {
        self.session.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.session.close().await
    }
}
