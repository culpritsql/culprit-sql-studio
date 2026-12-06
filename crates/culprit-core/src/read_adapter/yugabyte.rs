//! Attach YSQL row identities, settings and QPM counters to the selected host dataset.
use super::{PageBinding, SnapshotRecord};
use crate::{Observation, ObservationBody, Result, telemetry::*};
use culprit_model::MeasurementScope;
use culprit_read::{ClientReadMetrics, NativePagedCapture};
use culprit_yugabyte_knowledge::paged_capture::{
    PLAN_CACHE, PageHeader, PageRead, PageRow, PlanBody, RetainedPlanRow, SchemaRead,
};
use std::{collections::BTreeMap, convert::Infallible};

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
        let source = if matches!(read, PageRead::Statements | PageRead::Definitions) {
            read.source().into()
        } else {
            format!("ysql-{}-{}", read.source(), header.node)
        };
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
                ObjectDefinitionFact::Statement(Box::new(QueryDefinition::from_family_statement(
                    id.clone(),
                    row.clone(),
                    description,
                    header.max_sql_bytes,
                    header.owner.grammar(),
                )?)),
            )?,
            (PageRead::Plans, PageRow::RetainedPlan(row)) => retained(row, header, description)?,
            (PageRead::Schema(SchemaRead::Settings), PageRow::Setting(row)) => {
                TelemetryRecord::Setting(SettingObservation::from_family_setting(row.clone(), Some(&header.node))?)
            }
            (PageRead::Schema(SchemaRead::Catalog(kind)), PageRow::Catalog(observed, row)) if kind == *observed => {
                let definition =
                    NativeCatalogDefinition::from_family_catalog(kind, row.clone(), &header.database_oid.to_string())?;
                catalog(definition, None, header, kind == culprit_protocol::CatalogDefinitionKind::Statistics)?
            }
            (PageRead::Schema(SchemaRead::Tables | SchemaRead::Indexes), PageRow::Relation(row)) => {
                let definition = NativeCatalogDefinition {
                    identity: row.identity.clone(),
                    object_type: row.object_type.into(),
                    properties: row.properties.clone(),
                    definition: None,
                    predicate: None,
                };
                catalog(definition, row.estimate, header, true)?
            }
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

fn catalog(
    mut catalog: NativeCatalogDefinition,
    estimate: Option<f64>,
    header: &PageHeader,
    with_counters: bool,
) -> Result<TelemetryRecord> {
    catalog.identity.qualifiers.insert("node".into(), header.node.clone());
    let source = header.read.source();
    if !with_counters {
        return object(source, ObjectDefinitionFact::NativeCatalog(Box::new(catalog)));
    }
    let counters = estimate
        .into_iter()
        .map(|value| NativeCounterSample {
            value: MeasurementValue::Real(value),
            ..NativeCounterSample::gauge(
                "estimated-rows",
                0,
                CounterUnit::Count,
                MeasurementScope::Node,
                "pg_class",
                "reltuples",
            )
        })
        .collect();
    let counters = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: catalog.identity.clone(),
        scope: MeasurementScope::Node,
        counters,
        properties: BTreeMap::from([("object_type".into(), catalog.object_type.clone())]),
    };
    Ok(TelemetryRecord::Operational(Observation::sample(
        source,
        catalog.key()?,
        ObservationBody::CatalogCounters(Box::new(NativeCatalogCounters { catalog, counters })),
    )))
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
            native_properties: BTreeMap::from([("cache".into(), PLAN_CACHE.into())]),
            source_text_bytes: row.bytes.map(|bytes| bytes.to_string()),
            plan,
        },
        counters: NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity: NativeIdentity::new(&id).qualified("node", &header.node),
            scope: MeasurementScope::Node,
            counters: row.counters.clone(),
            properties: BTreeMap::from([("cache-lifetime".into(), "independent".into())]),
        },
        first_used: row.first_used.clone(),
        last_used: row.last_used.clone(),
    };
    object(PLAN_CACHE, ObjectDefinitionFact::RetainedPlan(Box::new(definition)))
}

pub fn bind_yugabyte_activity(
    frame: culprit_protocol::activity::ActivityFrame<culprit_yugabyte_knowledge::family::activity_point::BackendPoint>,
    _: &CollectionRequest,
) -> Result<super::FrozenObservation> {
    let description = CollectionDescription {
        target: frame.context.target,
        partition: frame.context.partition,
        source: frame.snapshot.coverage.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(frame.snapshot),
    };
    let records = frame
        .rows
        .into_iter()
        .map(|point| family_activity::bind_point(point, ActivityBlockingStatus::Unknown))
        .map(TelemetryRecord::from)
        .collect();
    Ok(super::FrozenObservation { description, records })
}

fn progress_focus(request: &CollectionRequest) -> Result<&ActivityRequestFocus> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::MaintenanceProgress,
        source: None,
        focus: Some(SnapshotSelectionFocus::Request(focus)),
        target: None,
        partition: None,
    } = &request.selection
    else {
        return Err(CollectionStop::InvalidPage.error());
    };
    if !focus.is_valid() || focus.target.engine() != crate::engine_ids::YUGABYTE {
        return Err(CollectionStop::InvalidPage.error());
    }
    if focus.original.key.session.id.split_once('/').is_none() {
        return Err(CollectionStop::InvalidPage.error());
    }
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
        source: "yugabyte-maintenance-progress".into(),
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
            Row = culprit_read::SnapshotRecord<OperationalRow>,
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
        row: &culprit_read::SnapshotRecord<OperationalRow>,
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
                ObservationBody::Engine(crate::facts::EngineFact::Yugabyte(crate::facts::YugabyteFact::Termination(
                    Box::new(event.clone()),
                ))),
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
