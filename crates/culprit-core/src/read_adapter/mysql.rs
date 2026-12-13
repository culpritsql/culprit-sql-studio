//! Host wire bindings for settled MySQL captures.

use super::FrozenObservation;
use crate::{
    Observation,
    facts::{EngineFact, MysqlFact},
    telemetry::{
        ActivityRequestFocus, CollectionDescription, CollectionRequest, CollectionSelection, ObjectDefinitionFact,
        ObjectDefinitionRecord, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord,
        bind_event_acquisition, bind_mariadb_thread_group, check_mysql_event_wire_size, galera_context,
        galera_point_fits_source, group_replication_context,
    },
};
use culprit_model::{
    catalog::{NativeCatalogCounters, NativeCatalogDefinition},
    coverage::StateSourceCoverage,
    error::Result,
    error_detail::CollectionStop,
    time::SourceContinuity,
};
use culprit_mysql_knowledge::{
    blocking_capture::{BlockingCapture, BlockingDetail},
    catalog::RetainedCatalogRow,
    digest_history::{DigestCounters, DigestDefinition},
    frozen_capture::{FrozenCapture, InstanceCapture},
    paged_capture::{MysqlPagedHeader, MysqlSettingsFrame, MysqlSnapshotKind, MysqlSnapshotRow},
    read_request::{BlockingRequest, CaptureSelection, ReadDeclaration, ReadKind, ReadPurpose},
    reads::sources,
    request_work::{MysqlCurrentRequestRead, MysqlProgress, valid_current_request_read},
    resource_discovery::{DiscoveredInstance, InstanceRead},
};
use culprit_mysql_knowledge::{
    capture_dataset::MysqlCaptureDataset as MysqlDataset, galera::MARIADB_GALERA_SOURCE,
    group_replication::MYSQL_GROUP_REPLICATION_SOURCE, jobs::SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE,
    thread_pool::MARIADB_THREAD_POOL_GROUPS,
};
use culprit_protocol::{CollectionTarget, SourcePartition};
use culprit_read::{ClientReadMetrics, NativePagedCapture, SnapshotRecord};

pub fn prepare_mysql_capture(
    request: &CollectionRequest,
    declarations: &[ReadDeclaration],
    database: impl FnOnce() -> Result<()>,
) -> Result<(CaptureSelection, CollectionRequest)> {
    request.validate()?;
    let declaration = declarations
        .iter()
        .find(|declaration| {
            mysql_read_selector(declaration.kind).matches(request)
                && mysql_read_subject(declaration.kind).accepts(&request.subject)
        })
        .ok_or_else(|| {
            culprit_model::error::Error::new(
                culprit_model::error::ErrorCode::Unsupported,
                culprit_model::t!("collection.unsupported"),
            )
        })?;
    let mut request = request.clone();
    request.budget = request.budget.intersection(&declaration.budget);
    request.budget.validate()?;
    let selection = mysql_capture_selection(&request, declaration.kind, database)?;
    if matches!(
        declaration.kind,
        ReadKind::Activity
            | ReadKind::DeadlockHistory
            | ReadKind::Blocking
            | ReadKind::MetadataLocks
            | ReadKind::CurrentRequestWork
            | ReadKind::Jobs
    ) {
        request.budget = (declaration.clamp)(&request.budget);
    }
    Ok((selection, request))
}

fn mysql_capture_selection(
    request: &CollectionRequest,
    kind: ReadKind,
    database: impl FnOnce() -> Result<()>,
) -> Result<CaptureSelection> {
    use culprit_model::identity::SharedResourceKind;
    use culprit_protocol::CollectionSubject;
    let invalid = || CollectionStop::InvalidPage.error();
    Ok(match kind {
        ReadKind::Activity => {
            request.subject.require_database()?;
            if request.selection != CollectionSelection::plain_activity() {
                return Err(invalid());
            }
            database()?;
            CaptureSelection::Activity
        }
        ReadKind::DeadlockHistory => {
            request.subject.require_database()?;
            let CollectionSelection::DeadlockHistory { from, until } = &request.selection else {
                return Err(invalid());
            };
            database()?;
            CaptureSelection::DeadlockHistory { from: from.clone(), until: until.clone() }
        }
        ReadKind::Blocking | ReadKind::MetadataLocks => {
            let detail = match kind {
                ReadKind::MetadataLocks => BlockingDetail::MetadataLocks,
                _ => BlockingDetail::Blocking,
            };
            let focus = mysql_blocking_request(request, detail)?;
            database()?;
            CaptureSelection::Blocking(Box::new(focus))
        }
        ReadKind::CurrentRequestWork => CaptureSelection::CurrentRequestWork(Box::new(mysql_work_request(request)?)),
        ReadKind::RuntimeDistributions | ReadKind::Jobs => {
            request.subject.require_database()?;
            let (dataset, capture) = match kind {
                ReadKind::Jobs => (SnapshotDataset::Jobs, CaptureSelection::Jobs),
                _ => {
                    (SnapshotDataset::Mysql(MysqlDataset::RuntimeDistributions), CaptureSelection::RuntimeDistributions)
                }
            };
            if request.selection != CollectionSelection::plain_snapshot(dataset) {
                return Err(invalid());
            }
            capture
        }
        ReadKind::Snapshot(kind) => {
            request.subject.require_database()?;
            database()?;
            if !matches!(
                request.selection,
                CollectionSelection::Snapshot { source: None, focus: None, target: None, partition: None, .. }
            ) {
                return Err(culprit_read::invalid_source());
            }
            CaptureSelection::Paged(kind)
        }
        kind @ (ReadKind::NativeFailures
        | ReadKind::SessionMemory
        | ReadKind::GroupReplication
        | ReadKind::Galera
        | ReadKind::ThreadPool) => {
            let (dataset, read) = match kind {
                ReadKind::NativeFailures => (SnapshotDataset::NativeFailures, InstanceRead::NativeFailures),
                ReadKind::SessionMemory => {
                    (SnapshotDataset::Mysql(MysqlDataset::SessionMemory), InstanceRead::SessionMemory)
                }
                ReadKind::GroupReplication => {
                    (SnapshotDataset::Mysql(MysqlDataset::GroupReplication), InstanceRead::GroupReplication)
                }
                ReadKind::Galera => (SnapshotDataset::Mysql(MysqlDataset::Galera), InstanceRead::Galera),
                _ => (SnapshotDataset::Operational, InstanceRead::ThreadPool),
            };
            let resource = match &request.subject {
                CollectionSubject::Shared { resource }
                    if request.selection == CollectionSelection::plain_snapshot(dataset)
                        && resource.engine == culprit_mysql_knowledge::ID
                        && resource.kind == SharedResourceKind::Instance =>
                {
                    resource.clone()
                }
                _ => {
                    return Err(culprit_model::error::Error::new(
                        culprit_model::error::ErrorCode::Unsupported,
                        culprit_model::t!("collection.unsupported"),
                    ));
                }
            };
            CaptureSelection::Instance { identity: resource, read }
        }
    })
}

pub fn mysql_blocking_request(request: &CollectionRequest, detail: BlockingDetail) -> Result<BlockingRequest> {
    use crate::telemetry::{SourceReadExecutionScope, SourceReadQuestion};
    use culprit_mysql_knowledge::read_request::accepts_blocking_origin;
    use culprit_mysql_knowledge::source_question::MysqlQuestion;
    request.validate()?;
    request.subject.require_database()?;
    let invalid = || CollectionStop::InvalidPage.error();
    let (focus, execution) = match (&request.selection, detail) {
        (CollectionSelection::Activity { focus: Some(focus) }, BlockingDetail::Blocking) => (focus.as_ref(), None),
        (CollectionSelection::SourceRead { focus, execution }, BlockingDetail::MetadataLocks)
            if focus.question == SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext) =>
        {
            match execution.as_ref() {
                SourceReadExecutionScope::Local(execution) => {
                    (focus.metadata_lock_request().ok_or_else(invalid)?, Some(execution.clone()))
                }
                _ => return Err(invalid()),
            }
        }
        _ => return Err(invalid()),
    };
    let origin = focus.request_origin();
    if focus.source != culprit_mysql_knowledge::activity::SOURCE
        || !focus.is_blocking_focus()
        || !accepts_blocking_origin(origin)
    {
        return Err(invalid());
    }
    Ok(BlockingRequest { original: origin.into_owned(), execution, detail })
}

pub fn mysql_work_request(request: &CollectionRequest) -> Result<culprit_protocol::request_work::NativeRequestOrigin> {
    use crate::telemetry::SnapshotSelectionFocus;
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::CurrentRequestWork,
        source: None,
        focus: Some(SnapshotSelectionFocus::Request(focus)),
        target: None,
        partition: None,
    } = &request.selection
    else {
        return Err(CollectionStop::InvalidPage.error());
    };
    Ok(mysql_work_origin(focus)?.into_owned())
}

pub fn mysql_work_origin(focus: &ActivityRequestFocus) -> Result<culprit_protocol::request_work::RequestOrigin<'_>> {
    let origin = focus.request_origin();
    let actor = origin.actor;
    let session = culprit_model::session_number(&actor.session.id)?;
    if !focus.is_valid()
        || origin.target.engine() != culprit_mysql_knowledge::ID
        || session == 0
        || session.to_string() != actor.session.id
        || actor
            .request
            .as_ref()
            .and_then(|request| culprit_mysql_knowledge::activity::activity_statement_identity(&actor.session, request))
            .as_ref()
            != Some(origin.statement_identity)
    {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(origin)
}

pub fn mysql_read_selector(kind: ReadKind) -> crate::telemetry::RecipeSelector {
    use crate::telemetry::{FocusedRecipeKind, RecipeSelector, SourceReadQuestion, TelemetryCollection};
    use ReadKind::*;
    use culprit_mysql_knowledge::source_question::MysqlQuestion;
    let snapshot = |dataset| RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset));
    match kind {
        Activity => RecipeSelector::Collection(TelemetryCollection::Activity),
        Blocking => RecipeSelector::Focused(FocusedRecipeKind::Blocking),
        MetadataLocks => SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext).selector(),
        DeadlockHistory => RecipeSelector::Collection(TelemetryCollection::DeadlockHistory),
        CurrentRequestWork => RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
        RuntimeDistributions => snapshot(SnapshotDataset::Mysql(MysqlDataset::RuntimeDistributions)),
        NativeFailures => snapshot(SnapshotDataset::NativeFailures),
        Jobs => snapshot(SnapshotDataset::Jobs),
        SessionMemory => snapshot(SnapshotDataset::Mysql(MysqlDataset::SessionMemory)),
        GroupReplication => snapshot(SnapshotDataset::Mysql(MysqlDataset::GroupReplication)),
        Galera => snapshot(SnapshotDataset::Mysql(MysqlDataset::Galera)),
        ThreadPool => snapshot(SnapshotDataset::Operational),
        Snapshot(kind) => snapshot(mysql_snapshot_dataset(kind)),
    }
}

pub fn mysql_read_subject(kind: ReadKind) -> crate::telemetry::RecipeSubject {
    use crate::telemetry::RecipeSubject;
    use culprit_model::identity::SharedResourceKind;
    match kind {
        ReadKind::NativeFailures
        | ReadKind::SessionMemory
        | ReadKind::GroupReplication
        | ReadKind::Galera
        | ReadKind::ThreadPool => RecipeSubject::Shared(SharedResourceKind::Instance),
        _ => RecipeSubject::Database,
    }
}

/// Qualify both ends of a native capture. The driver owns its template signature and the host owns binding bytes.
pub fn mysql_host_read_signature(driver: &str, installer: &'static str) -> String {
    culprit_protocol::declared_read_fingerprint(
        &[("mysql-native-reader", driver)],
        &[],
        [
            installer,
            include_str!("../read_adapter/paged.rs"),
            include_str!("../read_adapter/frozen.rs"),
            include_str!("../read_adapter/mysql.rs"),
            include_str!("../read_adapter/snapshot.rs"),
            include_str!("../read_adapter/profile.rs"),
            include_str!("../telemetry/snapshot_acquisition.rs"),
            include_str!("../telemetry/settings.rs"),
            include_str!("../telemetry/settings/context.rs"),
            include_str!("../telemetry/settings/mysql.rs"),
        ],
    )
}

pub fn mysql_read_catalog(
    declarations: &[ReadDeclaration],
    component: culprit_model::ComponentVersion,
    signature: &str,
) -> Vec<crate::telemetry::RecipeDescriptor> {
    use crate::telemetry::{BuiltinRecipeSafety, RecipeAdmission, RecipeDescriptor, RecipePurpose};
    declarations
        .iter()
        .map(|declaration| {
            let id = declaration.id;
            let version = declaration.version;
            let purpose = match declaration.purpose {
                ReadPurpose::Baseline => RecipePurpose::Baseline,
                ReadPurpose::Investigation => RecipePurpose::Investigation,
            };
            let selector = mysql_read_selector(declaration.kind);
            let budget = &declaration.budget;
            let admission = if declaration.kind.profile(declaration.id) {
                RecipeAdmission::BuiltinSafety(Box::new(BuiltinRecipeSafety {
                    id: format!("{id}.mysql84-mariadb118-safety"),
                    version: 1,
                    recipe_id: id.into(),
                    recipe_version: version,
                    purpose,
                    selector: selector.clone(),
                    component: component.clone(),
                    templates_sha256: signature.into(),
                    budget: budget.clone(),
                }))
            } else {
                RecipeAdmission::Unqualified
            };
            RecipeDescriptor {
                id: id.into(),
                version,
                purpose,
                selector,
                subjects: vec![mysql_read_subject(declaration.kind)],
                budget: budget.clone(),
                admission,
            }
        })
        .collect()
}

pub fn mysql_profile_selectors(declarations: &[ReadDeclaration]) -> Vec<crate::telemetry::RecipeSelector> {
    declarations
        .iter()
        .filter(|declaration| declaration.purpose == ReadPurpose::Baseline && declaration.kind.profile(declaration.id))
        .map(|declaration| mysql_read_selector(declaration.kind))
        .collect()
}

pub fn mysql_catalog_verifies(
    expected: &crate::telemetry::BuiltinRecipeSafety,
    catalog: &[crate::telemetry::RecipeDescriptor],
) -> bool {
    use crate::telemetry::RecipeAdmission;
    catalog.iter().any(|recipe| {
        expected.matches_recipe(recipe)
            && matches!(&recipe.admission, RecipeAdmission::BuiltinSafety(selected) if selected.as_ref() == expected)
    })
}

pub fn prepare_mysql_profile(
    request: &CollectionRequest,
    admission: &crate::telemetry::SourceProfileAdmission,
    declarations: &[ReadDeclaration],
    verify: impl FnOnce(&crate::telemetry::BuiltinRecipeSafety) -> Result<bool>,
    database: impl FnOnce() -> Result<()>,
) -> Result<(CaptureSelection, culprit_read::NativeProfileGuard, crate::telemetry::BuiltinRecipeSafety)> {
    let policy = admission.builtin_policy().ok_or_else(|| CollectionStop::SourceChanged.error())?;
    if !verify(policy)? {
        return Err(CollectionStop::SourceChanged.error());
    }
    let declaration = declarations
        .iter()
        .find(|declaration| {
            declaration.id == policy.recipe_id
                && declaration.kind.profile(declaration.id)
                && mysql_read_selector(declaration.kind) == admission.selector()
        })
        .ok_or_else(|| CollectionStop::InvalidPage.error())?;
    if matches!(declaration.kind, ReadKind::Snapshot(MysqlSnapshotKind::Settings)) {
        request.validate()?;
        if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::Settings) {
            return Err(CollectionStop::InvalidPage.error());
        }
    }
    if (declaration.clamp)(&request.budget) != request.budget {
        return Err(CollectionStop::InvalidPage.error());
    }
    let guard = super::SourceProfileGuard::new(request, admission)?;
    request.validate()?;
    let selection = mysql_capture_selection(request, declaration.kind, database)?;
    Ok((selection, guard.native_guard(), policy.clone()))
}

pub fn mysql_instance_discovery_budget(
    request: &crate::telemetry::ResourceDiscoveryRequest,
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
    request: &crate::telemetry::ResourceDiscoveryRequest,
    instance: DiscoveredInstance,
) -> Result<Vec<crate::telemetry::CollectionResource>> {
    use crate::telemetry::{CollectionResource, TelemetryCollection};

    let collections = instance
        .reads
        .into_iter()
        .map(|read| {
            TelemetryCollection::Snapshot(match read {
                InstanceRead::NativeFailures => SnapshotDataset::NativeFailures,
                InstanceRead::SessionMemory => SnapshotDataset::Mysql(MysqlDataset::SessionMemory),
                InstanceRead::GroupReplication => SnapshotDataset::Mysql(MysqlDataset::GroupReplication),
                InstanceRead::Galera => SnapshotDataset::Mysql(MysqlDataset::Galera),
                InstanceRead::ThreadPool => SnapshotDataset::Operational,
            })
        })
        .collect();
    let resources =
        vec![CollectionResource { identity: instance.identity, collections, observed_at: instance.observed_at }];
    request.validate_result(&resources)?;
    Ok(resources)
}

pub struct MysqlPageBinding;

impl<R> super::PageBinding<R> for MysqlPageBinding
where
    R: NativePagedCapture<
            Header = MysqlPagedHeader,
            Row = SnapshotRecord<MysqlSnapshotRow>,
            Settings = MysqlSettingsFrame,
            Work = ClientReadMetrics,
        >,
{
    fn description(&self, header: &MysqlPagedHeader) -> Result<CollectionDescription> {
        let native_source = header.sources.first().ok_or_else(culprit_read::invalid_source)?;
        let snapshot = crate::telemetry::PagedSnapshotDescription {
            dataset: mysql_snapshot_dataset(header.kind),
            observed_from: header.observed_from.clone(),
            sources: header.sources.iter().map(|source| (*source).into()).collect(),
        };
        let partition = header
            .execution
            .as_ref()
            .filter(|_| snapshot.dataset != SnapshotDataset::Settings)
            .map_or(SourcePartition::Target, |owner| owner.partition.clone());
        let observation = match &header.execution {
            Some(execution) => SourceObservation::paged_acquisition(
                snapshot,
                execution.clone(),
                header.settings.clone().map(mysql_settings_context),
            ),
            None => SourceObservation::paged(snapshot),
        };
        Ok(CollectionDescription {
            target: header.database.clone().into(),
            partition,
            source: culprit_mysql_knowledge::incidents::telemetry_source(native_source),
            continuity: SourceContinuity::Unverified,
            observation,
        })
    }

    fn record(
        &self,
        row: &SnapshotRecord<MysqlSnapshotRow>,
        _: &MysqlPagedHeader,
        description: &CollectionDescription,
    ) -> Result<super::SnapshotRecord> {
        Ok(super::SnapshotRecord {
            source: row.source.clone(),
            record: bind_mysql_snapshot_row(row.record.clone(), &row.source, description)?,
            complete_scope: row.complete_scope,
        })
    }

    fn settings(&self, settings: MysqlSettingsFrame) -> Result<crate::telemetry::NativeSettingsContext> {
        Ok(mysql_settings_context(settings))
    }

    fn work(&self, work: ClientReadMetrics) -> crate::telemetry::ReadWorkMetrics {
        work.into()
    }
}

fn mysql_settings_context(settings: MysqlSettingsFrame) -> crate::telemetry::NativeSettingsContext {
    crate::telemetry::NativeSettingsContext {
        format: crate::telemetry::NativeSettingsFormat::from(settings.flavor),
        version: settings.version,
    }
}

pub fn mysql_snapshot_dataset(kind: MysqlSnapshotKind) -> SnapshotDataset {
    use culprit_mysql_knowledge::catalog::Kind;
    match kind {
        MysqlSnapshotKind::Settings => SnapshotDataset::Settings,
        MysqlSnapshotKind::StatementCounters => SnapshotDataset::StatementCounters,
        MysqlSnapshotKind::StatementDefinitions => SnapshotDataset::StatementDefinitions,
        MysqlSnapshotKind::Replication => SnapshotDataset::Replication,
        MysqlSnapshotKind::Cleanup => SnapshotDataset::Cleanup,
        MysqlSnapshotKind::Operational => SnapshotDataset::Operational,
        MysqlSnapshotKind::Catalog(kind) => match kind {
            Kind::Tables => SnapshotDataset::Tables,
            Kind::Indexes => SnapshotDataset::Indexes,
            Kind::Columns => SnapshotDataset::Columns,
            Kind::ForeignKeys => SnapshotDataset::ForeignKeys,
            Kind::Checks => SnapshotDataset::CheckConstraints,
            Kind::Objects => SnapshotDataset::Objects,
            Kind::Triggers => SnapshotDataset::Triggers,
            Kind::Partitions => SnapshotDataset::Partitions,
            Kind::Statistics | Kind::Histograms => SnapshotDataset::Statistics,
            Kind::Sequences => SnapshotDataset::Sequences,
        },
    }
}

pub fn bind_mysql_snapshot_row(
    row: MysqlSnapshotRow,
    source: &str,
    description: &CollectionDescription,
) -> Result<TelemetryRecord> {
    use crate::{
        ObservationBody,
        telemetry::{SettingObservation, mysql_channel_observation},
    };

    match row {
        MysqlSnapshotRow::Catalog(row) => bind_mysql_catalog(row),
        MysqlSnapshotRow::Replication(row) => mysql_channel_observation(row).map(TelemetryRecord::Replication),
        MysqlSnapshotRow::Operational(row) => Ok(TelemetryRecord::Operational(Observation::sample(
            source,
            row.key()?,
            ObservationBody::CounterSet(Box::new(row)),
        ))),
        MysqlSnapshotRow::StatementCounters(row) => {
            let sample = bind_mysql_digest_counters(row)?;
            Ok(TelemetryRecord::Operational(Observation::sample(
                source,
                sample.key()?,
                ObservationBody::StatementCounters(Box::new(sample)),
            )))
        }
        MysqlSnapshotRow::StatementDefinition(row) => {
            Ok(TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
                source.into(),
                ObjectDefinitionFact::Statement(Box::new(bind_mysql_digest_definition(row, description)?)),
            )?))
        }
        MysqlSnapshotRow::Setting(row) => SettingObservation::from_mysql_global_variable(row)
            .map(TelemetryRecord::Setting)
            .ok_or_else(|| CollectionStop::InvalidPage.error()),
    }
}

pub fn bind_mysql_digest_counters(row: DigestCounters) -> Result<culprit_protocol::StatementCounterSample> {
    let sample = culprit_protocol::StatementCounterSample {
        member: None,
        scope: culprit_model::MeasurementScope::Database,
        identity: row.identity,
        observed_at: row.observed_at,
        reset: culprit_model::time::ResetMarker::Unknown,
        totals: row.totals,
        distributions: vec![],
    };
    sample.is_valid().then_some(sample).ok_or_else(|| CollectionStop::InvalidPage.error())
}

pub fn bind_mysql_digest_definition(
    row: DigestDefinition,
    source: &CollectionDescription,
) -> Result<crate::telemetry::QueryDefinition> {
    use crate::telemetry::{NativeQueryIdentityExt, QueryDefinition};
    use culprit_model::workload::StatementOrigin;

    Ok(QueryDefinition {
        id: row.identity.definition_id(source)?,
        identity: row.identity,
        sql: row.sql,
        // Normalization merges sessions and removes comments. A digest cannot establish its owner.
        origin: StatementOrigin::Unknown,
        monitoring_template_id: None,
        variant_family: None,
        context: Default::default(),
        context_available: false,
        source_text_bytes: row.source_text_bytes,
    })
}

pub fn bind_mysql_progress(read: MysqlProgress) -> Result<crate::QueryProgress> {
    let mut progress = crate::QueryProgress::unobserved(&read.session, culprit_mysql_knowledge::ID, read.taken_at);
    progress.running = read.running;
    progress.state = read.state;
    progress.wait = read.wait;
    progress.elapsed_ms = read.elapsed_ms;
    progress.rows_examined = read.rows_examined;
    progress.statement = read.statement;
    progress.plan = read.plan.map(|plan| culprit_portable_roster::BuiltinPlan::new(plan.into_parts().0)).transpose()?;
    progress.nodes = read.nodes;
    progress.phase = read.phase;
    progress.phase_percent = read.phase_percent;
    progress.note = read.note;
    progress.current_work =
        read.current_work.map(|work| bind_mysql_current_request(*work, None).map(Box::new)).transpose()?;
    progress.session_context = read.session_context;
    Ok(progress)
}

pub fn bind_mysql_catalog(row: RetainedCatalogRow) -> Result<TelemetryRecord> {
    let catalog = NativeCatalogDefinition {
        identity: row.identity,
        object_type: row.kind.object_type().into(),
        properties: row.properties,
        definition: None,
        predicate: None,
    };
    let source = row.kind.source();
    match row.counters {
        Some(counters) => {
            let record = NativeCatalogCounters { catalog, counters };
            if !record.is_valid() {
                return Err(CollectionStop::InvalidPage.error());
            }
            Ok(TelemetryRecord::Operational(Observation::sample(
                source,
                record.catalog.key()?,
                crate::ObservationBody::CatalogCounters(Box::new(record)),
            )))
        }
        None => Ok(TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
            source.into(),
            ObjectDefinitionFact::NativeCatalog(Box::new(catalog)),
        )?)),
    }
}

pub fn bind_mysql_activity_point(
    point: culprit_mysql_knowledge::activity::MysqlActivityPoint,
) -> crate::telemetry::ActivityObservation {
    use crate::telemetry::{ActivityObservation, ActivitySessionContext, SessionNativeContext};
    use culprit_mysql_knowledge::session_context::MysqlSessionContext;
    let lifecycle = MysqlSessionContext::lifecycle(point.idle, point.key.request.is_some());
    ActivityObservation::from_point(
        point,
        |native| {
            Some(Box::new(ActivitySessionContext {
                lifecycle,
                login_age_ms: None,
                last_request_end_age_ms: None,
                client_library: None,
                client_process_id: None,
                native: Some(Box::new(SessionNativeContext::Mysql(native))),
            }))
        },
        |lock| crate::blocking::NativeLockEvidence::MysqlMetadata(Box::new(lock)),
    )
}

pub fn bind_mysql_current_request(
    read: MysqlCurrentRequestRead,
    focus: Option<Box<ActivityRequestFocus>>,
) -> Result<crate::telemetry::CurrentRequestWorkSnapshot> {
    use crate::telemetry::{
        CurrentRequestWorkProfile, CurrentRequestWorkSnapshot, FocusedRequestResult, bind_mysql_request_work,
    };

    let origin = focus.as_deref().map(ActivityRequestFocus::request_origin);
    if !valid_current_request_read(&read, origin) {
        return Err(CollectionStop::InvalidPage.error());
    }
    let source = culprit_mysql_knowledge::reads::sources::CURRENT_REQUEST_WORK.name;
    let snapshot = CurrentRequestWorkSnapshot {
        profile: CurrentRequestWorkProfile::MysqlStatementEvent,
        source: source.into(),
        result: FocusedRequestResult {
            focus,
            database_writable: read.context.database_writable,
            binding: read.outcome.binding,
            membership: read.outcome.membership,
        },
        context: read.context,
        coverage: read.coverage,
        observations: read
            .observations
            .into_iter()
            .map(|point| bind_mysql_request_work(point, source))
            .collect::<Result<_>>()?,
    };
    snapshot.is_valid().then_some(snapshot).ok_or_else(|| CollectionStop::InvalidPage.error())
}

fn bind_mysql_blocking(read: BlockingCapture, request: &CollectionRequest) -> Result<FrozenObservation> {
    use crate::telemetry::{
        ActivityBlockingFocusResult, ActivityFrameEvidence, ActivityFrameRow, MetadataLockContextDescription,
    };
    use culprit_mysql_knowledge::{blocking_capture, source_question::MYSQL_METADATA_LOCK_CONTEXT_SOURCE};
    use culprit_protocol::{
        ActivityPopulation, ActivitySnapshotDescription, MAX_BLOCKING_LOOKUPS, activity::BlockingClosureDescription,
    };

    let (focus, source, metadata_focus) = match (&request.selection, read.detail) {
        (CollectionSelection::Activity { focus: Some(focus) }, BlockingDetail::Blocking) => {
            (focus.as_ref(), blocking_capture::SOURCE, None)
        }
        (CollectionSelection::SourceRead { focus, .. }, BlockingDetail::MetadataLocks) => (
            focus.metadata_lock_request().ok_or_else(culprit_read::invalid_source)?,
            MYSQL_METADATA_LOCK_CONTEXT_SOURCE,
            Some(focus),
        ),
        _ => return Err(CollectionStop::SourceChanged.error()),
    };
    let count = u32::try_from(read.participants.len()).map_err(|_| CollectionStop::InvalidPage.error())?;
    let mut coverage = StateSourceCoverage::observed(source.into(), count, false);
    if read.limited {
        coverage.stopped = Some(CollectionStop::RowLimit);
    }
    let snapshot = ActivitySnapshotDescription {
        epoch: Some(focus.epoch.clone()),
        database_writable: read.context.database_writable,
        observed_from: read.context.observed_from.clone(),
        observed_until: read.context.observed_until.clone(),
        at: read.at,
        scope: culprit_model::MeasurementScope::Database,
        population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
        native_rows: count,
        observations: count,
        coverage,
    };
    let result = ActivityBlockingFocusResult {
        focus: focus.clone(),
        binding: read.binding,
        membership: read.membership,
        request_end: read.request_end,
        closure: BlockingClosureDescription {
            status: read.status,
            max_lookups: MAX_BLOCKING_LOOKUPS,
            max_depth: blocking_capture::MAX_NATIVE_DEPTH,
            max_participants: request.budget.max_snapshot_rows,
        },
    };
    let observation = match metadata_focus {
        None => SourceObservation::focused_blocking(snapshot, Box::new(result), None),
        Some(focus) => crate::facts::mysql::metadata_lock_context_observation(
            snapshot,
            focus.key()?,
            Box::new(read.context.clone()),
            Box::new(MetadataLockContextDescription {
                request: result,
                cohort: read.participants.iter().map(|row| row.key.clone()).collect(),
            }),
        ),
    };
    let description = CollectionDescription {
        target: read.context.target,
        partition: read.context.partition,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation,
    };
    description
        .matches_request(request)
        .map_err(|mismatch| CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch))?;
    let participants = read.participants.into_iter().map(bind_mysql_activity_point).collect::<Vec<_>>();
    let rows =
        participants.iter().map(|row| ActivityFrameRow { observation: row, reference: None }).collect::<Vec<_>>();
    let frame = ActivityFrameEvidence::new(&description, &rows, true)?;
    if !description.observation.accepts_blocking_frame(&frame) {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(FrozenObservation { description, records: participants.into_iter().map(TelemetryRecord::from).collect() })
}

pub fn bind_mysql_frozen(capture: FrozenCapture, request: &CollectionRequest) -> Result<FrozenObservation> {
    match capture {
        FrozenCapture::Blocking(frame) => bind_mysql_blocking(*frame, request),
        FrozenCapture::ErrorLog { snapshot, complete_scope } => {
            let records = snapshot.observations.len() as u32;
            let resource = snapshot.resource.ok_or_else(super::invalid_source)?;
            let source = sources::NATIVE_FAILURES.name;
            let description = CollectionDescription {
                target: CollectionTarget::Shared(resource),
                partition: SourcePartition::Target,
                source: "mysql-error-log".into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                    dataset: SnapshotDataset::NativeFailures,
                    observed_from: snapshot.observed_from,
                    observed_until: snapshot.observed_until,
                    records,
                    sources: vec![StateSourceCoverage::observed(source.into(), records, complete_scope)],
                }),
            };
            let records = snapshot
                .observations
                .into_iter()
                .map(|row| {
                    Ok(TelemetryRecord::Operational(Observation::engine_sample(
                        source,
                        row.key()?,
                        EngineFact::Mysql(MysqlFact::MysqlErrorLog(Box::new(row))),
                    )))
                })
                .collect::<Result<_>>()?;
            Ok(FrozenObservation { description, records })
        }
        FrozenCapture::SessionMemory { snapshot, coverage } => {
            let description = CollectionDescription {
                target: CollectionTarget::Shared(snapshot.resource),
                partition: SourcePartition::Target,
                source: "mysql-session-memory".into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                    dataset: SnapshotDataset::Mysql(MysqlDataset::SessionMemory),
                    observed_from: snapshot.observed_from,
                    observed_until: snapshot.observed_until,
                    records: snapshot.observations.len() as u32,
                    sources: vec![coverage],
                }),
            };
            let records = snapshot
                .observations
                .into_iter()
                .map(|row| {
                    Ok(TelemetryRecord::Operational(Observation::engine_sample(
                        sources::SESSION_MEMORY.name,
                        row.key()?,
                        EngineFact::Mysql(MysqlFact::SessionMemory(Box::new(row))),
                    )))
                })
                .collect::<Result<_>>()?;
            Ok(FrozenObservation { description, records })
        }
        FrozenCapture::Galera { owner, metadata, point, coverage } => {
            let description = instance_snapshot(
                owner,
                MARIADB_GALERA_SOURCE,
                MysqlDataset::Galera,
                u32::from(point.is_some()),
                vec![coverage],
                MysqlFact::GaleraScope { metadata: Box::new(metadata) },
            );
            galera_context(&description)?;
            let records = if let Some(point) = point {
                let key = point.key()?;
                if !galera_point_fits_source(&point, &description) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                vec![TelemetryRecord::Operational(Observation::engine_sample(
                    MARIADB_GALERA_SOURCE,
                    key,
                    MysqlFact::MariadbGalera(point).into(),
                ))]
            } else {
                vec![]
            };
            Ok(FrozenObservation { description, records })
        }
        FrozenCapture::GroupReplication { owner, metadata, points, coverage } => {
            let description = instance_snapshot(
                owner,
                MYSQL_GROUP_REPLICATION_SOURCE,
                MysqlDataset::GroupReplication,
                points.len() as u32,
                coverage,
                MysqlFact::GroupReplicationScope { metadata: Box::new(metadata.clone()) },
            );
            let bounds = group_replication_context(&description)?;
            let records = points
                .into_iter()
                .map(|point| {
                    if !point.fits_capture(&metadata, &bounds.observed_from, &bounds.observed_until) {
                        return Err(CollectionStop::InvalidPage.error());
                    }
                    Ok(TelemetryRecord::Operational(Observation::engine_sample(
                        point.source(),
                        point.key()?,
                        MysqlFact::MysqlGroupReplication(Box::new(point)).into(),
                    )))
                })
                .collect::<Result<_>>()?;
            Ok(FrozenObservation { description, records })
        }
        FrozenCapture::ThreadPool { owner, groups, coverage } => {
            let records = groups.into_iter().map(bind_mariadb_thread_group).collect::<Result<Vec<_>>>()?;
            let description = CollectionDescription {
                target: CollectionTarget::Shared(owner.member.clone()),
                partition: SourcePartition::InstanceLocal {
                    member: Some(owner.member),
                    epoch: Some(owner.process_epoch),
                },
                source: MARIADB_THREAD_POOL_GROUPS.into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                    dataset: SnapshotDataset::Operational,
                    observed_from: owner.observed_from,
                    observed_until: owner.observed_until,
                    records: records.len() as u32,
                    sources: vec![coverage],
                }),
            };
            Ok(FrozenObservation { description, records })
        }
        FrozenCapture::ScheduledEvents(acquisition) => {
            check_mysql_event_wire_size(&acquisition, &request.budget)?;
            let bound = bind_event_acquisition(*acquisition);
            let records = bound.observations.into_iter().map(TelemetryRecord::Operational).collect::<Vec<_>>();
            let description = CollectionDescription {
                target: bound.context.target,
                partition: bound.context.partition,
                source: MYSQL_SCHEDULED_EVENTS_SOURCE.into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::engine_snapshot(
                    StateSnapshotDescription {
                        dataset: SnapshotDataset::Jobs,
                        observed_from: bound.context.observed_from,
                        observed_until: bound.context.observed_until,
                        records: records.len() as u32,
                        sources: bound.sources,
                    },
                    MysqlFact::MysqlEventsScope { metadata: Box::new(bound.metadata) },
                ),
            };
            Ok(FrozenObservation { description, records })
        }
        FrozenCapture::RuntimeDistributions { database, observed_from, observed_until, points, coverage } => {
            let records = points
                .into_iter()
                .map(|point| {
                    Ok(TelemetryRecord::Operational(Observation::sample(
                        point.distribution.source.clone(),
                        point.key()?,
                        crate::ObservationBody::RuntimeDistribution(Box::new(point)),
                    )))
                })
                .collect::<Result<Vec<_>>>()?;
            let description = CollectionDescription {
                target: database.into(),
                partition: SourcePartition::Target,
                source: "mysql-runtime-distributions".into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                    dataset: SnapshotDataset::Mysql(MysqlDataset::RuntimeDistributions),
                    observed_from,
                    observed_until,
                    records: records.len() as u32,
                    sources: coverage,
                }),
            };
            Ok(FrozenObservation { description, records })
        }
        FrozenCapture::Activity(frame) => {
            let description = CollectionDescription {
                target: frame.context.target,
                partition: frame.context.partition,
                source: culprit_mysql_knowledge::activity::SOURCE.into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::plain_activity(frame.snapshot),
            };
            let records = frame.rows.into_iter().map(bind_mysql_activity_point).map(TelemetryRecord::from).collect();
            Ok(FrozenObservation { description, records })
        }
        FrozenCapture::CurrentRequest(read) => {
            use crate::telemetry::SnapshotSelectionFocus;
            let CollectionSelection::Snapshot {
                dataset: SnapshotDataset::CurrentRequestWork,
                source: None,
                focus: Some(SnapshotSelectionFocus::Request(original)),
                target: None,
                partition: None,
            } = &request.selection
            else {
                return Err(CollectionStop::InvalidPage.error());
            };
            let snapshot = bind_mysql_current_request(*read, Some(original.clone()))?;
            let description = mysql_request_description(&snapshot);
            let records = snapshot.observations.into_iter().map(TelemetryRecord::Operational).collect();
            Ok(FrozenObservation { description, records })
        }
        FrozenCapture::Deadlocks { database, history, events } => {
            let description = CollectionDescription {
                target: database.into(),
                partition: SourcePartition::Target,
                source: "innodb-latest-deadlock".into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::event_history(history),
            };
            let records = events.into_iter().map(TelemetryRecord::Deadlock).collect();
            Ok(FrozenObservation { description, records })
        }
    }
}

fn instance_snapshot(
    owner: InstanceCapture,
    source: &'static str,
    dataset: MysqlDataset,
    records: u32,
    sources: Vec<StateSourceCoverage>,
    scope: MysqlFact,
) -> CollectionDescription {
    CollectionDescription {
        partition: SourcePartition::InstanceLocal {
            member: Some(owner.member.clone()),
            epoch: Some(owner.process_epoch),
        },
        target: CollectionTarget::Shared(owner.member),
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Mysql(dataset),
                observed_from: owner.observed_from,
                observed_until: owner.observed_until,
                records,
                sources,
            },
            scope,
        ),
    }
}

fn mysql_request_description(snapshot: &crate::telemetry::CurrentRequestWorkSnapshot) -> CollectionDescription {
    CollectionDescription {
        target: snapshot.context.target.clone(),
        partition: snapshot.context.partition.clone(),
        source: snapshot.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::current_request_work(
            snapshot.profile,
            StateSnapshotDescription {
                dataset: SnapshotDataset::CurrentRequestWork,
                observed_from: snapshot.context.observed_from.clone(),
                observed_until: snapshot.context.observed_until.clone(),
                records: snapshot.coverage.records,
                sources: vec![snapshot.coverage.clone()],
            },
            Box::new(snapshot.result.clone()),
        ),
    }
}

impl From<culprit_mysql_knowledge::scan::pressure::WaitReading> for crate::WaitStat {
    fn from(wait: culprit_mysql_knowledge::scan::pressure::WaitReading) -> Self {
        Self {
            mechanism: None,
            category: wait.category.into(),
            wait_type: Some(wait.top_wait),
            wait_ms: Some(wait.milliseconds),
            tasks: Some(wait.tasks),
        }
    }
}
