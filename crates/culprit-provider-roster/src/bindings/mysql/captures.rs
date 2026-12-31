//! Host wire bindings for settled MySQL captures.

use crate::mysql::scheduled_events::bind_event_acquisition;
use culprit_core::read_adapter::FrozenObservation;
use culprit_core::{
    Observation,
    facts::EngineFact,
    telemetry::{
        ActivityRequestFocus, BuiltinCaptureFiles, CollectionDescription, CollectionRequest, NativeDataset,
        NativeSettingsContext, ObjectDefinitionFact, ObjectDefinitionRecord, ReplicationFact, ReplicationObservation,
        SnapshotDataset, SourceObservation, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion,
        StateSnapshotDescription, TelemetryRecord,
    },
};
use culprit_model::{
    error::Result, error_detail::CollectionStop, native_counters::NativeCounterSet,
    replication::NativeReplicationSample,
};
use culprit_mysql_knowledge::{
    blocking_capture::BlockingCapture,
    facts::{MysqlFact, rows::FactIn},
    frozen_capture::{FrozenCapture, instance::InstanceHeader},
    metadata_locks::MetadataLockContextDescription,
    paged_capture::{MysqlPagedHeader, MysqlSettingsFrame, MysqlSnapshotRow},
    read_request::{CaptureSelection, ReadDeclaration, ReadKind},
    reads::capture::recipes::DECLARED,
    request_work::{MysqlCurrentRequestRead, MysqlProgress, valid_current_request_read},
    resource_discovery::DiscoveredInstance,
    settings::MysqlSettingsFormat,
    source_question::{MysqlPrerequisite, MysqlQuestion},
    thread_pool::{MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup},
};
use culprit_mysql_knowledge::{
    capture_dataset::MysqlCaptureDataset as MysqlDataset, jobs::SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE,
};
use culprit_protocol::{
    PageBinding, SettingsBinding, ShownStatements, SnapshotRecord, SourcePartition, StatementPopulation,
};

const MEMBER_LOG: SourceReadQuestion = SourceReadQuestion::Mysql(MysqlQuestion::GroupMemberLog);
const CONFLICT_LOSERS: SourceReadQuestion = SourceReadQuestion::Mysql(MysqlQuestion::ConflictLosers);
const REPLICA_WRITERS: SourceReadQuestion = SourceReadQuestion::Mysql(MysqlQuestion::ReplicaWriters);

pub fn prepare_mysql_capture(request: &CollectionRequest) -> Result<(CaptureSelection, CollectionRequest)> {
    request.validate()?;
    let declaration = DECLARED
        .iter()
        .find(|declaration| {
            mysql_read_selector(declaration.kind).matches(request) && declaration.kind.accepts_subject(&request.subject)
        })
        .ok_or_else(|| {
            culprit_model::error::Error::new(
                culprit_model::error::ErrorCode::Unsupported,
                culprit_model::t!("collection.unsupported"),
            )
        })?;
    let mut request = request.clone();
    request.budget = declaration.capture_budget(&request.budget)?;
    let selection = declaration.kind.capture_selection(&request, own_proof)?;
    Ok((selection, request))
}

/// Why MySQL's own question is asked.
pub(crate) fn own_proof(focus: &SourceReadFocus) -> Option<&MysqlPrerequisite<ActivityRequestFocus>> {
    if let SourceReadPrerequisite::Mysql(proof) = &focus.prerequisite { Some(proof) } else { None }
}

fn mysql_read_selector(kind: ReadKind) -> culprit_core::telemetry::RecipeSelector {
    use culprit_core::telemetry::{FocusedRecipeKind, RecipeSelector};
    match kind {
        ReadKind::Blocking => RecipeSelector::Focused(FocusedRecipeKind::Blocking),
        ReadKind::MetadataLocks => SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext).selector(),
        ReadKind::GroupMemberLog => MEMBER_LOG.selector(),
        ReadKind::ReplicaWriters => REPLICA_WRITERS.selector(),
        ReadKind::ConflictLosers => CONFLICT_LOSERS.selector(),
        ReadKind::CurrentRequestWork => RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
        ReadKind::Activity
        | ReadKind::DeadlockHistory
        | ReadKind::RuntimeDistributions
        | ReadKind::Instance(_)
        | ReadKind::Jobs
        | ReadKind::Snapshot(_) => RecipeSelector::Collection(kind.collection()),
    }
}

/// Only grant built-in admission when this declaration's native statements can be fingerprinted.
pub fn mysql_read_catalog(
    component: culprit_model::ComponentVersion,
    signature: impl Fn(&ReadDeclaration) -> Result<String>,
) -> Vec<culprit_core::telemetry::RecipeDescriptor> {
    DECLARED.iter().map(|declaration| declaration.descriptor(mysql_read_selector, &component, &signature)).collect()
}

pub fn admit_mysql_profile_declaration<G>(
    request: &CollectionRequest,
    policy: &culprit_core::telemetry::BuiltinRecipeSafety,
    selector: &culprit_core::telemetry::RecipeSelector,
    open_guard: impl FnOnce() -> Result<G>,
) -> Result<(CaptureSelection, G)> {
    let declaration = DECLARED
        .iter()
        .find(|declaration| {
            declaration.id == policy.recipe_id
                && declaration.is_guarded()
                && &mysql_read_selector(declaration.kind) == selector
        })
        .ok_or_else(|| CollectionStop::InvalidPage.error())?;
    if declaration.bounded(&request.budget) != request.budget {
        return Err(CollectionStop::InvalidPage.error());
    }
    // The guard checks the complete request, including the registered selector, before native work.
    let guard = open_guard()?;
    let selection = declaration.kind.capture_selection(request, own_proof)?;
    Ok((selection, guard))
}

pub fn mysql_instance_discovery_budget(
    request: &culprit_protocol::ResourceDiscoveryRequest,
) -> Result<&culprit_protocol::CollectionBudget> {
    request.budget.validate()?;
    if request.kind != culprit_model::identity::SharedResourceKind::Instance {
        return Err(culprit_model::error::Error::new(
            culprit_model::error::ErrorCode::Unsupported,
            culprit_model::message!("collection.unsupported"),
        ));
    }
    Ok(&request.budget)
}

pub fn bind_mysql_instance(
    request: &culprit_protocol::ResourceDiscoveryRequest,
    instance: DiscoveredInstance,
) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
    use culprit_core::telemetry::{CollectionResource, TelemetryCollection};

    let collections = instance.reads.into_iter().map(|read| TelemetryCollection::Snapshot(read.dataset())).collect();
    let resources =
        vec![CollectionResource { identity: instance.identity, collections, observed_at: instance.observed_at }];
    request.validate_result(&resources)?;
    Ok(resources)
}

pub struct MysqlPageBinding;

impl PageBinding<BuiltinCaptureFiles, MysqlPagedHeader, SnapshotRecord<MysqlSnapshotRow>> for MysqlPageBinding {
    fn description(&self, header: &MysqlPagedHeader) -> Result<CollectionDescription> {
        let snapshot = culprit_core::telemetry::PagedSnapshotDescription {
            dataset: header.kind().dataset(),
            observed_from: header.observed_from().to_owned(),
            sources: header.sources().map(String::from).collect(),
        };
        let observation = match header.execution() {
            Some(execution) => SourceObservation::paged_acquisition(
                snapshot,
                Box::new(execution.clone()),
                header.settings().map(|settings| self.settings(settings.clone())),
            ),
            None => SourceObservation::paged(snapshot),
        };
        Ok(CollectionDescription::of_read(
            header.database().clone().into(),
            header.partition(),
            header.capture_source()?,
            observation,
        ))
    }

    fn record(
        &self,
        row: SnapshotRecord<MysqlSnapshotRow>,
        header: &MysqlPagedHeader,
        description: &CollectionDescription,
    ) -> Result<culprit_core::read_adapter::SnapshotRecord> {
        if !header.accepts(&row.source, &row.record) {
            return Err(culprit_protocol::invalid_source());
        }
        row.bind(|source, record| bind_mysql_snapshot_row(record, source, description))
    }
}

impl SettingsBinding<MysqlSettingsFrame, NativeSettingsContext> for MysqlPageBinding {
    fn settings(&self, settings: MysqlSettingsFrame) -> NativeSettingsContext {
        NativeSettingsContext { format: MysqlSettingsFormat::from(settings.flavor).into(), version: settings.version }
    }
}

/// A channel's measured counters as the record that all engines keep of their replication.
pub(crate) fn channel_observation(measurements: NativeCounterSet) -> Result<ReplicationObservation> {
    let source = culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE.into();
    let fact = ReplicationFact::Native(Box::new(NativeReplicationSample::new(measurements)?));
    Ok(ReplicationObservation { source, fact })
}

fn bind_mysql_snapshot_row(
    row: MysqlSnapshotRow,
    source: &str,
    description: &CollectionDescription,
) -> Result<TelemetryRecord> {
    use culprit_core::ObservationBody;

    match row {
        MysqlSnapshotRow::Catalog(kind, row) => TelemetryRecord::from_catalog(kind.source(), row),
        MysqlSnapshotRow::Replication(row) => channel_observation(row).map(TelemetryRecord::Replication),
        MysqlSnapshotRow::Operational(row) => Ok(TelemetryRecord::Operational(Observation::sample(
            source,
            row.key()?,
            ObservationBody::CounterSet(Box::new(row)),
        ))),
        MysqlSnapshotRow::StatementCounters(block) => Ok(TelemetryRecord::Operational(Observation::sample(
            source,
            block.key()?,
            ObservationBody::StatementCounterBlock(block),
        ))),
        MysqlSnapshotRow::StatementPopulation(all) => Ok(TelemetryRecord::Operational(Observation::sample(
            source,
            StatementPopulation::KEY,
            ObservationBody::StatementPopulation(all),
        ))),
        MysqlSnapshotRow::ShownStatements(digests) => Ok(TelemetryRecord::Operational(Observation::sample(
            source,
            ShownStatements::KEY,
            ObservationBody::ShownStatements(Box::new(culprit_mysql_knowledge::digest_history::shown(
                digests,
                description,
            )?)),
        ))),
        MysqlSnapshotRow::StatementDefinition(row) => {
            Ok(TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
                source.into(),
                ObjectDefinitionFact::Statement(Box::new(row.bind(description)?)),
            )?))
        }
        MysqlSnapshotRow::Setting(row) => {
            row.into_observation().map(TelemetryRecord::Setting).ok_or_else(|| CollectionStop::InvalidPage.error())
        }
    }
}

pub fn bind_mysql_progress(read: MysqlProgress) -> Result<culprit_core::QueryProgress> {
    let mut progress =
        culprit_core::QueryProgress::unobserved(&read.session, culprit_mysql_knowledge::ID, read.taken_at);
    progress.running = read.running;
    progress.state = read.state;
    progress.wait = read.wait;
    progress.elapsed_ms = read.elapsed_ms;
    progress.rows_examined = read.rows_examined;
    progress.statement = read.statement;
    progress.plan = read.plan.map(|plan| culprit_portable_roster::BuiltinPlan::new(plan.into_parts().0)).transpose()?;
    progress.nodes = read.nodes;
    progress.phase = read.phase;
    progress.phase_fraction = read.phase_fraction;
    progress.note = read.note;
    progress.current_work =
        read.current_work.map(|work| bind_mysql_current_request(*work, None).map(Box::new)).transpose()?;
    progress.session_context = read.session_context;
    Ok(progress)
}

pub fn bind_mysql_activity_point(
    point: culprit_mysql_knowledge::activity::MysqlActivityPoint,
) -> culprit_core::telemetry::ActivityObservation {
    use culprit_core::telemetry::{ActivitySessionContext, SessionNativeContext};
    let (lifecycle, last_request_end_age_ms) =
        culprit_mysql_knowledge::session_context::MysqlSessionContext::phase(&point);
    point.map_native(
        |native| {
            Some(Box::new(ActivitySessionContext {
                lifecycle,
                login_age_ms: None,
                last_request_end_age_ms,
                client_library: None,
                client_process_id: None,
                native: Some(Box::new(SessionNativeContext::Mysql(native))),
            }))
        },
        culprit_core::blocking::NativeLockEvidence::Mysql,
    )
}

pub fn bind_mysql_current_request(
    read: MysqlCurrentRequestRead,
    focus: Option<Box<ActivityRequestFocus>>,
) -> Result<culprit_core::telemetry::CurrentRequestWorkSnapshot> {
    let origin = focus.as_deref().map(ActivityRequestFocus::request_origin);
    if !valid_current_request_read(&read, origin) {
        return Err(CollectionStop::InvalidPage.error());
    }
    culprit_core::adapter_capture::current_work_snapshot(read, focus, |point, source| {
        Ok(Observation::engine_sample(source, point.key()?, MysqlFact::CurrentRequestWork(Box::new(point)).into()))
    })
}

fn bind_thread_group(point: MariadbThreadGroup) -> Result<TelemetryRecord> {
    Observation::from_counters(MARIADB_THREAD_POOL_GROUPS, point.counters()?).map(TelemetryRecord::Operational)
}

fn bind_mysql_blocking(read: BlockingCapture, request: &CollectionRequest) -> Result<FrozenObservation> {
    let selected = read.detail.selection(&request.selection).ok_or_else(|| CollectionStop::SourceChanged.error())?;
    let focus = selected.focus;
    let result = read.receipt(focus.clone(), selected.chain);
    let culprit_protocol::activity::ActivityFrame { context, snapshot, rows } = read.frame;
    if request.budget.max_snapshot_rows != read.closure.max_participants
        || focus.epoch.is_none()
        || snapshot.epoch != focus.epoch
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let observation = match selected.metadata {
        None => SourceObservation::focused_blocking(snapshot, Box::new(result), None),
        Some((focus, _)) => SourceObservation::activity_source_read(
            snapshot,
            focus.key()?,
            Box::new(context.clone()),
            MysqlFact::MetadataLockContextScope(Box::new(MetadataLockContextDescription {
                request: result,
                cohort: rows.iter().map(|row| row.key.clone()).collect(),
            })),
        ),
    };
    culprit_core::adapter_capture::blocking_frame(
        request,
        context,
        culprit_mysql_knowledge::ID,
        read.detail.source(),
        observation,
        rows.into_iter().map(bind_mysql_activity_point),
    )
}

pub fn bind_mysql_frozen(capture: FrozenCapture, request: &CollectionRequest) -> Result<FrozenObservation> {
    match capture {
        FrozenCapture::Blocking(frame) => bind_mysql_blocking(*frame, request),
        FrozenCapture::ErrorLog { snapshot, process_epoch, complete_scope } => {
            let header = InstanceHeader::error_log(&request.subject, &snapshot, process_epoch, complete_scope)?;
            let rows = snapshot.observations.into_iter().map(|row| MysqlFact::MysqlErrorLog(Box::new(row)));
            bind_instance_rows(header, None, rows)
        }
        FrozenCapture::SessionMemory { snapshot, coverage } => {
            let header = InstanceHeader::session_memory(&request.subject, &snapshot, coverage)?;
            let rows = snapshot.observations.into_iter().map(|row| MysqlFact::SessionMemory(Box::new(row)));
            bind_instance_rows(header, None, rows)
        }
        FrozenCapture::Galera { owner, metadata, point, coverage } => {
            let header = InstanceHeader::galera(&request.subject, owner, &metadata, point.as_deref(), coverage)?;
            let scope = MysqlFact::GaleraScope { metadata: Box::new(metadata) };
            bind_instance_rows(header, Some(scope), point.into_iter().map(MysqlFact::MariadbGalera))
        }
        FrozenCapture::GroupReplication { owner, metadata, points, coverage } => {
            let header = InstanceHeader::group_replication(&request.subject, owner, &metadata, &points, coverage)?;
            let scope = MysqlFact::GroupReplicationScope { metadata: Box::new(metadata) };
            let rows = points.into_iter().map(|point| MysqlFact::MysqlGroupReplication(Box::new(point)));
            bind_instance_rows(header, Some(scope), rows)
        }
        FrozenCapture::ThreadPool { owner, groups, coverage, running } => {
            let header = InstanceHeader::thread_pool(&request.subject, owner, &groups, coverage, running.as_deref())?;
            let description = instance_description(header, None);
            let sessions = running.map(|read| read.sessions).unwrap_or_default().into_iter();
            let sessions = sessions.map(|row| instance_record(MysqlFact::ThreadGroupSession(Box::new(row))));
            let records = groups.into_iter().map(bind_thread_group).chain(sessions).collect::<Result<_>>()?;
            Ok(FrozenObservation { description, records })
        }
        FrozenCapture::MemberLog { owner, log, coverage } => {
            let context = owner.context();
            let focus = request.selection.captured_read(&context, None)?;
            let description = culprit_core::adapter_capture::read_description(focus, MEMBER_LOG, context, coverage)?;
            Ok(FrozenObservation { description, records: vec![instance_record(MysqlFact::GroupMemberLog(log))?] })
        }
        FrozenCapture::ConflictLosers { owner, found, coverage } => {
            let context = owner.context();
            let focus = request.selection.captured_read(&context, None)?;
            let asked = culprit_core::adapter_capture::read_description;
            let description = asked(focus, CONFLICT_LOSERS, context, coverage)?;
            Ok(FrozenObservation { description, records: vec![instance_record(MysqlFact::ConflictLosers(found))?] })
        }
        FrozenCapture::ReplicaWriters { execution, found, coverage } => {
            let focus = request.selection.captured_read(&execution, None)?;
            let asked = culprit_core::adapter_capture::read_description;
            let description = asked(focus, REPLICA_WRITERS, execution, coverage)?;
            Ok(FrozenObservation { description, records: vec![instance_record(MysqlFact::ReplicaWriters(found))?] })
        }
        FrozenCapture::ScheduledEvents(acquisition) => {
            let bound = bind_event_acquisition(*acquisition)?;
            bound.check_complete_wire(&request.budget)?;
            let records = bound.observations.into_iter().map(TelemetryRecord::Operational).collect::<Vec<_>>();
            let description = CollectionDescription::of_read(
                bound.context.target,
                bound.context.partition,
                MYSQL_SCHEDULED_EVENTS_SOURCE,
                SourceObservation::engine_snapshot(
                    StateSnapshotDescription::of_rows(
                        SnapshotDataset::Jobs,
                        [bound.context.observed_from, bound.context.observed_until],
                        records.len(),
                        bound.sources,
                    )?,
                    MysqlFact::MysqlEventsScope { metadata: Box::new(bound.metadata) },
                ),
            );
            Ok(FrozenObservation { description, records })
        }
        FrozenCapture::RuntimeDistributions { database, observed_from, observed_until, points, coverage } => {
            let records = points
                .into_iter()
                .map(|point| {
                    Ok(TelemetryRecord::Operational(Observation::sample(
                        point.distribution.source.clone(),
                        point.key()?,
                        culprit_core::ObservationBody::RuntimeDistribution(Box::new(point)),
                    )))
                })
                .collect::<Result<Vec<_>>>()?;
            let description = CollectionDescription::of_read(
                database.into(),
                SourcePartition::Target,
                "mysql-runtime-distributions",
                SourceObservation::plain_snapshot(StateSnapshotDescription::of_rows(
                    SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::RuntimeDistributions)),
                    [observed_from, observed_until],
                    records.len(),
                    coverage,
                )?),
            );
            Ok(FrozenObservation { description, records })
        }
        FrozenCapture::Activity(frame) => culprit_core::adapter_capture::activity_frame(
            *frame,
            culprit_mysql_knowledge::ID,
            culprit_mysql_knowledge::activity::SOURCE,
            bind_mysql_activity_point,
        )?
        .for_request(request),
        FrozenCapture::CurrentRequest(read) => {
            let original = request
                .selection
                .database_request_focus(SnapshotDataset::CurrentRequestWork)
                .ok_or_else(|| CollectionStop::InvalidPage.error())?;
            let snapshot = bind_mysql_current_request(*read, Some(Box::new(original.clone())))?;
            Ok(culprit_core::adapter_capture::current_work_frame(snapshot))
        }
        FrozenCapture::Deadlocks { database, history, events } => {
            let description = CollectionDescription::of_read(
                database.into(),
                SourcePartition::Target,
                "innodb-latest-deadlock",
                SourceObservation::event_history(history),
            );
            let records = events.into_iter().map(TelemetryRecord::Deadlock).collect();
            Ok(FrozenObservation { description, records })
        }
    }
}

fn instance_description(
    header: InstanceHeader<NativeDataset>,
    scope: Option<FactIn<Observation>>,
) -> CollectionDescription {
    CollectionDescription::of_read(
        header.target,
        header.partition,
        header.source,
        match scope {
            Some(scope) => SourceObservation::engine_snapshot(header.snapshot, scope),
            None => SourceObservation::plain_snapshot(header.snapshot),
        },
    )
}

fn bind_instance_rows(
    header: InstanceHeader<NativeDataset>,
    scope: Option<FactIn<Observation>>,
    rows: impl IntoIterator<Item = FactIn<Observation>>,
) -> Result<FrozenObservation> {
    let description = instance_description(header, scope);
    let records = rows.into_iter().map(instance_record).collect::<Result<_>>()?;
    Ok(FrozenObservation { description, records })
}

fn instance_record(fact: FactIn<Observation>) -> Result<TelemetryRecord> {
    let (source, key) = fact.instance_record()?;
    Ok(TelemetryRecord::Operational(Observation::engine_sample(source, key, EngineFact::Mysql(fact))))
}

#[cfg(test)]
pub(crate) mod conflict_losers_tests;
#[cfg(test)]
pub(crate) mod member_log_tests;
#[cfg(test)]
pub(crate) mod replica_writers_tests;
#[cfg(test)]
pub(crate) mod replication_tests;
#[cfg(test)]
mod scheduled_event_tests;
#[cfg(test)]
mod session_memory_tests;
#[cfg(test)]
mod tests;
