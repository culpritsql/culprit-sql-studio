//! Attach YSQL row identities, settings and QPM counters to the selected host dataset.

use culprit_yugabyte_knowledge::{
    evidence::{YugabyteFact, ysql_operational_source},
    family::activity_point::{BackendPoint, bind_backend},
    maintenance_progress::YsqlMaintenanceProgressObservation,
    node_work::{NODE_WORK_SOURCE, NodeWorkRequest},
    reads::native::node_work::NodeWorkRead,
    source_question::YugabyteQuestion,
};

use culprit_core::{
    Observation, ObservationBody,
    read_adapter::{FrozenObservation, PageBinding, SnapshotRecord},
    telemetry::*,
};
use culprit_model::{error::Result, error_detail::CollectionStop};
use culprit_protocol::{
    ObservedSourceId, ShownStatements, SourcePartition, StatementPopulation, activity::ActivityFrame,
};
use culprit_yugabyte_knowledge::paged_capture::{PageHeader, PageRow};

pub struct YugabytePageBinding;

impl PageBinding<BuiltinCaptureFiles, PageHeader, PageRow> for YugabytePageBinding {
    fn description(&self, header: &PageHeader) -> Result<CollectionDescription> {
        let snapshot = header.snapshot(NativeDataset::Yugabyte);
        let observation = match header.execution() {
            Some(execution) => SourceObservation::paged_acquisition(snapshot, execution.clone(), None),
            None => SourceObservation::paged(snapshot),
        };
        Ok(CollectionDescription::of_read(
            header.target().clone().into(),
            header.partition().clone(),
            header.source(),
            observation,
        ))
    }

    fn record(&self, row: PageRow, header: &PageHeader, description: &CollectionDescription) -> Result<SnapshotRecord> {
        let source = header.native_source();
        let record = match row {
            PageRow::StatementCounters(block) => {
                let block = header.counters(block)?;
                let key = block.key()?;
                TelemetryRecord::Operational(Observation::sample(
                    source,
                    key,
                    ObservationBody::StatementCounterBlock(block),
                ))
            }
            PageRow::StatementPopulation(all) => {
                let body = ObservationBody::StatementPopulation(header.population(all)?);
                TelemetryRecord::Operational(Observation::sample(source, StatementPopulation::KEY, body))
            }
            PageRow::ShownStatements(known) => {
                let body = ObservationBody::ShownStatements(Box::new(header.shown(known, description)?));
                TelemetryRecord::Operational(Observation::sample(source, ShownStatements::KEY, body))
            }
            PageRow::StatementDefinition(row) => {
                object(source, ObjectDefinitionFact::Statement(Box::new(header.statement(row, description)?)))?
            }
            PageRow::RetainedPlan(row) => {
                object(source, ObjectDefinitionFact::RetainedPlan(Box::new(header.retained(row, description)?)))?
            }
            PageRow::Own(row) => {
                let row = header.own(row)?;
                let key = row.key()?;
                TelemetryRecord::Operational(Observation::engine_sample(source, key, row.into_fact().into()))
            }
            PageRow::Setting(row) => TelemetryRecord::Setting(header.setting(row)?),
            catalog @ (PageRow::Catalog(..) | PageRow::Relation(_)) => {
                TelemetryRecord::from_catalog(source, header.catalog(catalog)?)?
            }
        };
        Ok(SnapshotRecord { source: source.into(), record, complete_scope: true })
    }
}

fn object(source: &str, fact: ObjectDefinitionFact) -> Result<TelemetryRecord> {
    ObjectDefinitionRecord::new(source.into(), fact).map(TelemetryRecord::ObjectDefinition)
}

fn progress_focus(request: &CollectionRequest) -> Result<&ActivityRequestFocus> {
    request.validate()?;
    request.subject.require_database()?;
    let focus = request
        .selection
        .database_request_focus(SnapshotDataset::MaintenanceProgress)
        .ok_or_else(|| CollectionStop::InvalidPage.error())?;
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
    MaintenanceProgressSnapshot::from_read(read.bind(Some(Box::new(focus.clone())), bind_maintenance)?)
}
fn bind_maintenance(point: YsqlMaintenanceProgressObservation, source: ObservedSourceId) -> Result<Observation> {
    let key = point.key()?;
    Ok(Observation::engine_sample(source, key, YugabyteFact::MaintenanceProgress(Box::new(point)).into()))
}
pub fn bind_yugabyte_progress(
    read: culprit_protocol::request_work::FocusedRequestRead<YsqlMaintenanceProgressObservation>,
    request: &CollectionRequest,
) -> Result<FrozenObservation> {
    let captured = bind_yugabyte_progress_snapshot(read, progress_focus(request)?)?;
    culprit_core::adapter_capture::request_frame(
        culprit_yugabyte_knowledge::reads::progress::SOURCE,
        captured.into_read(),
    )
    .for_request(request)
}

pub const NODE_WORK: SourceReadQuestion = SourceReadQuestion::Yugabyte(YugabyteQuestion::NodeWork);

/// Which node the incident asks about.
pub fn node_work_request(request: &CollectionRequest) -> Result<NodeWorkRequest> {
    request.validate()?;
    request.subject.require_database()?;
    let invalid = || CollectionStop::InvalidPage.error();
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else { return Err(invalid()) };
    let SourceReadPrerequisite::Yugabyte(proof) = &focus.prerequisite else { return Err(invalid()) };
    let is_asked = focus.question == NODE_WORK
        && execution.accepts_question(focus.question)
        && execution.matches_target(&focus.target);
    if is_asked { Ok(proof.node_work().clone()) } else { Err(invalid()) }
}

pub fn bind_yugabyte_node_work(read: NodeWorkRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let NodeWorkRead { context, work, coverage } = read;
    let focus = request.selection.captured_read(&context, None)?;
    let description = culprit_core::adapter_capture::read_description(focus, NODE_WORK, context, coverage)?;
    let key = work.key()?;
    let fact = YugabyteFact::NodeWork(Box::new(work));
    let row = culprit_core::adapter_capture::engine_sample(NODE_WORK_SOURCE, key, fact)?;
    Ok(FrozenObservation { description, records: vec![TelemetryRecord::Operational(row)] })
}

use culprit_yugabyte_knowledge::operational::{OperationalHeader, OperationalRead, OperationalRow};
pub struct YugabyteOperationalBinding;
impl PageBinding<BuiltinCaptureFiles, OperationalHeader, culprit_protocol::SnapshotRecord<OperationalRow>>
    for YugabyteOperationalBinding
{
    fn description(&self, header: &OperationalHeader) -> Result<CollectionDescription> {
        let snapshot = PagedSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: header.observed_from.clone(),
            sources: OperationalRead::ALL.iter().map(|kind| kind.source().into()).collect(),
        };
        let observation = match &header.execution {
            Some(execution) => SourceObservation::paged_acquisition(snapshot, execution.clone(), None),
            None => SourceObservation::paged(snapshot),
        };
        Ok(CollectionDescription::of_read(
            header.target.clone().into(),
            SourcePartition::Target,
            ysql_operational_source(&header.node),
            observation,
        ))
    }
    fn record(
        &self,
        row: culprit_protocol::SnapshotRecord<OperationalRow>,
        _: &OperationalHeader,
        _: &CollectionDescription,
    ) -> Result<SnapshotRecord> {
        row.bind(|source, record| {
            let point = match record {
                OperationalRow::Counters(set) => {
                    Observation::sample(source, set.key()?, ObservationBody::CounterSet(Box::new(set)))
                }
                OperationalRow::Termination(event) => Observation::sample(
                    source,
                    event.key()?,
                    ObservationBody::Engine(culprit_core::facts::EngineFact::Yugabyte(YugabyteFact::Termination(
                        Box::new(event),
                    ))),
                ),
            };
            Ok(TelemetryRecord::Operational(point))
        })
    }
}

pub fn bind_yugabyte_activity(
    frame: ActivityFrame<BackendPoint>,
    request: &CollectionRequest,
) -> Result<FrozenObservation> {
    let source = frame.snapshot.coverage.source.clone();
    culprit_core::adapter_capture::activity_frame(frame, culprit_yugabyte_knowledge::ID, source, bind_point)?
        .for_request(request)
}
pub fn bind_point(point: BackendPoint) -> ActivityObservation {
    bind_backend(point, SessionNativeContext::from, |never| match never {})
}
