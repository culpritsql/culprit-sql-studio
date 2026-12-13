//! Attach YSQL row identities, settings and QPM counters to the selected host dataset.

use crate::telemetry::SnapshotInput;
use culprit_protocol::query_definitions::{NativeDefinitionIdentity, PlanDefinition};
use culprit_yugabyte_knowledge::{
    evidence::ysql_operational_source, maintenance_progress::YsqlMaintenanceProgressObservation,
};

use super::{PageBinding, SnapshotRecord};
use crate::{Observation, ObservationBody, telemetry::*};
use culprit_model::{error::Result, error_detail::CollectionStop, plan::DefinitionPayload, time::SourceContinuity};
use culprit_protocol::SourcePartition;
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_read::NativePagedCapture;
use culprit_yugabyte_knowledge::paged_capture::{
    CatalogEvidence, PLAN_CACHE, PageHeader, PageRead, PageRow, PlanBody, RetainedPlanRow, SchemaRead,
};
use std::convert::Infallible;

pub struct YugabytePageBinding;

pub fn yugabyte_page_dataset(read: PageRead) -> SnapshotDataset {
    match read {
        PageRead::Statements => SnapshotDataset::StatementCounters,
        PageRead::Definitions => SnapshotDataset::StatementDefinitions,
        PageRead::Plans => SnapshotDataset::RetainedPlans,
        PageRead::Schema(kind) => match kind {
            SchemaRead::Tables => SnapshotDataset::Tables,
            SchemaRead::Indexes => SnapshotDataset::Indexes,
            SchemaRead::Settings => SnapshotDataset::Settings,
            SchemaRead::Catalog(kind) => kind.into(),
        },
    }
}

impl<R> PageBinding<R> for YugabytePageBinding
where
    R: NativePagedCapture<Header = PageHeader, Row = PageRow, Settings = Infallible, Work = ClientReadMetrics>,
{
    fn description(&self, header: &PageHeader) -> Result<CollectionDescription> {
        let read = header.read;
        let source = header.source();
        Ok(CollectionDescription {
            partition: header.partition.clone(),
            target: header.target.clone().into(),
            source,
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::paged(PagedSnapshotDescription {
                dataset: yugabyte_page_dataset(read),
                observed_from: header.observed_from.clone(),
                sources: vec![read.source().into()],
            }),
        })
    }

    fn record(
        &self,
        row: &PageRow,
        header: &PageHeader,
        description: &CollectionDescription,
    ) -> Result<SnapshotRecord> {
        let source = header.read.source();
        let record = match (header.read, row) {
            (PageRead::Statements, PageRow::StatementCounters(sample)) => {
                TelemetryRecord::Operational(Observation::sample(
                    source,
                    sample.key()?,
                    ObservationBody::StatementCounters(Box::new(sample.clone())),
                ))
            }
            (PageRead::Definitions, PageRow::StatementDefinition(id, row)) => object(
                source,
                ObjectDefinitionFact::Statement(Box::new(row.clone().bind(
                    id.clone(),
                    description,
                    header.max_sql_bytes,
                    header.owner.grammar(),
                )?)),
            )?,
            (PageRead::Plans, PageRow::RetainedPlan(row)) => retained(row, header, description)?,
            (PageRead::Schema(SchemaRead::Settings), PageRow::Setting(row)) => {
                TelemetryRecord::Setting(row.clone().into_observation(Some(&header.node))?)
            }
            (PageRead::Schema(_), PageRow::Catalog(..) | PageRow::Relation(_)) => match header.catalog(row)? {
                CatalogEvidence::Definition(catalog) => object(source, ObjectDefinitionFact::NativeCatalog(catalog))?,
                CatalogEvidence::Counters(evidence) => TelemetryRecord::Operational(Observation::sample(
                    source,
                    evidence.catalog.key()?,
                    ObservationBody::CatalogCounters(evidence),
                )),
            },
            _ => return Err(CollectionStop::InvalidPage.error()),
        };
        Ok(SnapshotRecord { source: source.into(), record, complete_scope: true })
    }

    fn work(&self, work: ClientReadMetrics) -> ReadWorkMetrics {
        work.into()
    }
    fn settings(&self, settings: Infallible) -> Result<NativeSettingsContext> {
        match settings {}
    }
}

fn object(source: &str, fact: ObjectDefinitionFact) -> Result<TelemetryRecord> {
    ObjectDefinitionRecord::new(source.into(), fact).map(TelemetryRecord::ObjectDefinition)
}

fn retained(row: &RetainedPlanRow, header: &PageHeader, source: &CollectionDescription) -> Result<TelemetryRecord> {
    let id = row.identity.definition_id(source)?;
    let plan = match &row.body {
        PlanBody::Observed(text) => plan_in(text, header.owner.plan_policy()),
        PlanBody::Unavailable(reason) => DefinitionPayload::Unavailable { reason: *reason },
    };
    let definition = NativeRetainedPlan {
        definition: PlanDefinition {
            id: id.clone(),
            identity: row.identity.clone(),
            query_definition_id: None,
            engine_version: Some(header.version.clone()),
            native_properties: RetainedPlanRow::native_properties(),
            source_text_bytes: row.bytes.map(|bytes| bytes.to_string()),
            plan,
        },
        counters: row.lifetime_counters(&id, &header.node),
        first_used: row.first_used.clone(),
        last_used: row.last_used.clone(),
    };
    object(PLAN_CACHE, ObjectDefinitionFact::RetainedPlan(Box::new(definition)))
}

fn progress_focus(request: &CollectionRequest) -> Result<&ActivityRequestFocus> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::MaintenanceProgress,
        input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), partition: None }),
    } = &request.selection
    else {
        return Err(CollectionStop::InvalidPage.error());
    };
    if !focus.is_valid() {
        return Err(CollectionStop::InvalidPage.error());
    }
    culprit_yugabyte_knowledge::reads::progress::validate_origin(focus.request_origin())?;
    Ok(focus)
}
pub fn yugabyte_progress_origin(
    request: &CollectionRequest,
) -> Result<culprit_protocol::request_work::RequestOrigin<'_>> {
    Ok(progress_focus(request)?.request_origin())
}
pub fn bind_yugabyte_progress_snapshot(
    read: culprit_protocol::request_work::FocusedRequestRead<YsqlMaintenanceProgressObservation>,
    focus: &ActivityRequestFocus,
) -> Result<MaintenanceProgressSnapshot> {
    let source = read.coverage.source.clone();
    let result = FocusedRequestResult {
        focus: Some(Box::new(focus.clone())),
        database_writable: read.context.database_writable,
        binding: read.outcome.binding,
        membership: read.outcome.membership,
    };
    let observations = read
        .observations
        .into_iter()
        .map(|point| bind_yugabyte_maintenance(point, source.as_str()))
        .collect::<Result<_>>()?;
    let snapshot =
        MaintenanceProgressSnapshot { source, coverage: read.coverage, context: read.context, result, observations };
    if !snapshot.is_valid() {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(snapshot)
}
pub fn bind_yugabyte_progress(
    read: culprit_protocol::request_work::FocusedRequestRead<YsqlMaintenanceProgressObservation>,
    request: &CollectionRequest,
) -> Result<super::FrozenObservation> {
    let captured = bind_yugabyte_progress_snapshot(read, progress_focus(request)?)?;
    let records = captured.observations.into_iter().map(TelemetryRecord::Operational).collect::<Vec<_>>();
    let description = CollectionDescription {
        target: captured.context.target,
        partition: captured.context.partition,
        source: culprit_yugabyte_knowledge::reads::progress::SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::maintenance_progress(
            StateSnapshotDescription {
                dataset: SnapshotDataset::MaintenanceProgress,
                observed_from: captured.context.observed_from,
                observed_until: captured.context.observed_until,
                records: records.len() as u32,
                sources: vec![captured.coverage],
            },
            Box::new(captured.result),
        ),
    };
    if let Err(mismatch) = description.matches_request(request) {
        return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
    }
    Ok(super::FrozenObservation { description, records })
}

use culprit_yugabyte_knowledge::operational::{OperationalHeader, OperationalRead, OperationalRow};
pub struct YugabyteOperationalBinding;
impl<R> PageBinding<R> for YugabyteOperationalBinding
where
    R: NativePagedCapture<
            Header = OperationalHeader,
            Row = culprit_protocol::SnapshotRecord<OperationalRow>,
            Settings = Infallible,
            Work = ClientReadMetrics,
        >,
{
    fn description(&self, header: &OperationalHeader) -> Result<CollectionDescription> {
        Ok(CollectionDescription {
            target: header.target.clone().into(),
            partition: SourcePartition::Target,
            source: ysql_operational_source(&header.node),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::paged(PagedSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: header.observed_from.clone(),
                sources: OperationalRead::ALL.iter().map(|kind| kind.source().into()).collect(),
            }),
        })
    }
    fn record(
        &self,
        row: &culprit_protocol::SnapshotRecord<OperationalRow>,
        _: &OperationalHeader,
        _: &CollectionDescription,
    ) -> Result<SnapshotRecord> {
        let source = row.source.as_str();
        let point = match &row.record {
            OperationalRow::Counters(set) => {
                Observation::sample(source, set.key()?, ObservationBody::CounterSet(Box::new(set.clone())))
            }
            OperationalRow::Termination(event) => Observation::sample(
                source,
                event.key()?,
                ObservationBody::Engine(crate::facts::EngineFact::Yugabyte(
                    culprit_yugabyte_knowledge::evidence::YugabyteFact::Termination(Box::new(event.clone())),
                )),
            ),
        };
        Ok(SnapshotRecord {
            source: row.source.clone(),
            complete_scope: row.complete_scope,
            record: TelemetryRecord::Operational(point),
        })
    }
    fn settings(&self, settings: Infallible) -> Result<NativeSettingsContext> {
        match settings {}
    }
    fn work(&self, work: ClientReadMetrics) -> ReadWorkMetrics {
        work.into()
    }
}
