//! Native dataset identities, source membership and stream contracts.
use culprit_model::{EngineId, MeasurementScope, Result, SharedResourceKind, locate_error};
use culprit_protocol::{
    CollectionStop, CollectionSubject, CollectionTarget, DatasetFields, DiagnosticInputIneligibility,
    RetainedPointFamily, SourcePartition, TelemetryStream,
    declared_reads::CheckedRows,
    own_datasets::{OwnDatasets, ReadHeader},
    own_rows::MemberReads,
    saved_scan::ScanUse,
    source_observation::CollectionSource,
};

use crate::reads::{DeclaredRead, every_read, facts_of};
use crate::{facts::MssqlFact, resources::processor_capture::ProcessorRead};
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod focus;
mod row;
pub use focus::FocusedSelection;
pub(crate) use row::DatasetFacts;
pub use row::{PlainSubject, SAMPLES, Unscoped};

macro_rules! declare_datasets {
    (
        forms { $($dataset:ident = $form:ident $read:ty => $fact:ident($row:ty);)* }
        every_engine { $($common:ident = $common_form:ident $common_read:ty => $common_fact:ident($common_row:ty);)* }
        selected { $($about:ident = $about_read:ty => $about_fact:ident($about_row:ty), $selection:ident($target:ty), $scope:ident { $seen:ident: $seen_ty:ty };)* }
        own { $($own:ident = $own_read:ty => $($own_fact:ident($own_row:ty)),*;)* }
        shared { $($shared_read:ty => $($shared_fact:ident($shared_row:ty)),*;)* }
    ) => {
        /// Native acquisition identities, available before a provider has read its first row.
        #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
        #[serde(rename_all = "kebab-case")]
        #[derive(culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, fixed = crate::ID)]
        pub enum MssqlDataset {
            $($dataset,)*
            $($about,)*
            $($own,)*
        }
    };
}
every_read! { declare_datasets }
/// Additional evidence a read needs when it has no native scope attached.
pub enum UnscopedRead {
    Refused,
    Processor(ProcessorRead),
    RequestMeasurement,
    NativeMeasurement,
    PlanCacheSummary,
    ChangeCapture(MssqlChangeCaptureFamily),
    Standard,
}

pub trait DatasetRules: Sized {
    fn incident_family(self) -> Option<IncidentFamily>;
    fn scan_use(self) -> ScanUse<DatabaseAnalysis>;
    fn unscoped_read(self, target: &CollectionTarget, plain_snapshot: bool) -> UnscopedRead;
}

impl DatasetRules for MssqlDataset {
    fn incident_family(self) -> Option<IncidentFamily> {
        IncidentFamily::of(DatasetFields::Native(self))
    }

    fn scan_use(self) -> ScanUse<DatabaseAnalysis> {
        facts_of(self).read_by
    }

    fn unscoped_read(self, target: &CollectionTarget, plain_snapshot: bool) -> UnscopedRead {
        match facts_of(self).unscoped {
            Unscoped::Always(read) => read,
            Unscoped::NeedsInput if plain_snapshot => UnscopedRead::Refused,
            Unscoped::RefusedForPool
                if matches!(target, CollectionTarget::Shared(pool)
                if pool.engine == crate::ID && pool.kind == SharedResourceKind::Pool) =>
            {
                UnscopedRead::Refused
            }
            Unscoped::NeedsInput | Unscoped::RefusedForPool => UnscopedRead::Standard,
        }
    }
}

impl<Request, Source, Row> OwnDatasets for MssqlFact<Request, Source, Row> {
    fn streams(dataset: MssqlDataset) -> &'static [TelemetryStream] {
        facts_of(dataset).streams
    }

    fn validate_plain_subject(dataset: MssqlDataset, subject: &CollectionSubject) -> Result<()> {
        let is_admitted = facts_of(dataset).plain_subject.admits(subject);
        is_admitted.then_some(()).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    fn permits_plain_capture(dataset: MssqlDataset) -> bool {
        facts_of(dataset).complete_without_scope
    }

    fn retained_point_family(dataset: MssqlDataset) -> Option<RetainedPointFamily> {
        matches!(dataset, MssqlDataset::HyperscaleLogComponents | MssqlDataset::DatabasePerformanceCounters)
            .then_some(RetainedPointFamily::Commit)
    }

    fn repeats_every(dataset: MssqlDataset) -> Option<u32> {
        crate::reads::repeats_every(dataset)
    }

    fn admits_incident_original(dataset: MssqlDataset) -> bool {
        dataset.incident_family().is_some()
    }

    fn names_spilled_statements(dataset: MssqlDataset) -> bool {
        dataset == MssqlDataset::CachedDefinitions
    }

    fn holds_cached_statements(dataset: MssqlDataset) -> bool {
        dataset == MssqlDataset::CachedDefinitions
    }

    fn place_fits<Host: From<MssqlDataset> + PartialEq>(
        dataset: MssqlDataset,
        source: &impl CollectionSource,
        read: ReadHeader<'_, Host>,
    ) -> Option<bool> {
        let (target, partition) = source.target_partition();
        match dataset.unscoped_read(target, read.is_bare) {
            UnscopedRead::Refused => Some(false),
            UnscopedRead::Processor(processor) => Some(processor.fits(source, read)),
            // What a copy knows of the changes is the database's, whenever its process started.
            UnscopedRead::ChangeCapture(_) => crate::replica::is_database_copy(target, partition).then_some(true),
            UnscopedRead::RequestMeasurement
            | UnscopedRead::NativeMeasurement
            | UnscopedRead::PlanCacheSummary
            | UnscopedRead::Standard => None,
        }
    }
}

/// Which local readings may retain a database owner. The reader still has to verify its partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalResourceRead {
    Catalog,
    Measurement,
}

impl LocalResourceRead {
    pub fn for_dataset(dataset: DatasetFields<MssqlDataset>) -> Option<Self> {
        match dataset {
            DatasetFields::Operational | DatasetFields::Cleanup => Some(Self::Measurement),
            DatasetFields::Native(native) => facts_of(native).answered_by,
            _ => DeclaredRead::of(dataset)?.answered_by(),
        }
    }

    /// A copy of a database in Azure can hide when it started.
    pub fn accepts_partition(self, target: &CollectionTarget, partition: &SourcePartition) -> bool {
        let is_known = target.database().is_some()
            && matches!(partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
            && partition.is_qualified()
            && (self == Self::Measurement || crate::read_sources::owns_local_catalog_partition(target, partition));
        is_known || crate::replica::is_database_copy(target, partition)
    }
}

/// Whether this answer is about the database itself: its objects and its Query Store, which are the same on each of its
/// copies and stay when its server starts again. A read names the server that answered, except on the copy in Azure that
/// takes the writes: a database has only one of those. It doesn't have to say which run of the server it was. A read of a
/// database that is older than SQL Server 2005 can't, because its files have no GUID.
pub(crate) fn is_about_the_database(target: &CollectionTarget, partition: &SourcePartition) -> bool {
    target.engine() == crate::ID && *partition == SourcePartition::Target
        || crate::read_sources::owns_local_catalog_partition(target, partition)
        || crate::replica::is_database_copy(target, partition)
}

pub(crate) const MEMBER_READS: MemberReads<MssqlDataset> = MemberReads {
    of_one_member: |dataset| LocalResourceRead::for_dataset(dataset).is_some(),
    names_member: |dataset, target, partition| {
        LocalResourceRead::for_dataset(dataset).is_some_and(|read| read.accepts_partition(target, partition))
    },
    needs_authority: crate::resources::pool::is_mssql_pool_shared_target,
    needs_history_scope: |source| {
        source == crate::resources::readable_history::MSSQL_READABLE_RESOURCE_HISTORY_SOURCE
            || source == crate::read_sources::resources::MANAGED_INSTANCE_RESOURCES.id
    },
    keeps_failures_without_member: crate::native_failures::extended_events::permits_unidentified_member,
};

/// What the checks read from a capture of a dataset that only SQL Server has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabaseAnalysis {
    PlanCache,
    Waits,
    LastFullBackup,
    SuggestedIndexes,
    IndexCounters,
    Tuning,
    Compilations,
    MemoryGrants,
    Spills,
    DamagedPages,
    /// A check looks at each row as it is, and a scan asks the read itself.
    TheRowItself(CheckedRows),
}

/// The captures in which SQL Server's own records show a trouble.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[ts(rename = "MssqlConditionFamily")]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum IncidentFamily {
    WorkerQueues,
    Cleanup,
    MemoryFailures,
    TaskSpace,
    DamagedPages,
}

/// The source owner selects a family. Bind only the locator carried by that family's native row.
pub enum IncidentSample<'a, Request> {
    TaskSpace(&'a crate::request_work::task_space::TaskSpaceObservation<Request>),
    MemoryFailure(u32),
    DamagedPages(&'a crate::suspect_pages::SuspectPageSample),
    NoExplanation,
}

pub fn incident_sample<Row: crate::facts::snapshot::OwnRow>(
    dataset: Option<MssqlDataset>,
    point: Option<&Row>,
) -> Result<IncidentSample<'_, crate::facts::snapshot::RequestIn<Row>>> {
    use crate::facts::snapshot::SnapshotSample;
    let Some(family) = dataset.and_then(DatasetRules::incident_family) else {
        return Ok(IncidentSample::NoExplanation);
    };
    let sample = match (family, point.and_then(SnapshotSample::native_fact)) {
        (IncidentFamily::TaskSpace, Some(MssqlFact::TaskSpace(task))) => Some(IncidentSample::TaskSpace(task)),
        (IncidentFamily::MemoryFailures, Some(fact)) => {
            fact.memory_failure_point().map(|failure| IncidentSample::MemoryFailure(failure.position))
        }
        (IncidentFamily::DamagedPages, Some(MssqlFact::SuspectPages(sample))) => {
            Some(IncidentSample::DamagedPages(sample))
        }
        _ => None,
    };
    sample.ok_or_else(|| locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()))
}

impl<Row: crate::facts::snapshot::OwnRow> culprit_protocol::own_datasets::OwnIncidentDatasets<Row>
    for crate::facts::snapshot::FactIn<Row>
{
    type Report = crate::own_reports::MssqlReport;
    type ReportKind = crate::own_reports::MssqlReportKind;

    fn validate_incident_row(dataset: MssqlDataset, point: Option<&Row>) -> Result<()> {
        incident_sample(Some(dataset), point).map(drop)
    }

    fn explain_incident_row(
        dataset: MssqlDataset,
        point: Option<&Row>,
        opened: Option<&Row>,
        receipt: &culprit_protocol::DiagnosticEvidenceRef,
        explain_report: impl FnOnce(Self::ReportKind) -> Result<Self::Report>,
    ) -> Result<culprit_protocol::derived_diagnosis::explanation::IncidentExplanation> {
        use crate::own_reports::{MssqlReport, MssqlReportKind};
        let broken = || locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error());
        match incident_sample(Some(dataset), point)? {
            IncidentSample::TaskSpace(task) => match explain_report(MssqlReportKind::TaskSpace)? {
                MssqlReport::TaskSpace(report) => task.retained_incident(*report, receipt),
                _ => Err(broken()),
            },
            IncidentSample::MemoryFailure(position) => match explain_report(MssqlReportKind::MemoryFailures)? {
                MssqlReport::MemoryFailures(report) => Ok(memory_failure_incident(*report, position)),
                _ => Err(broken()),
            },
            IncidentSample::DamagedPages(sample) => {
                let opened = opened.map(|opened| incident_sample(Some(dataset), Some(opened))).transpose()?;
                let opened = opened.and_then(|opened| match opened {
                    IncidentSample::DamagedPages(opened) => Some(&opened.row),
                    _ => None,
                });
                Ok(crate::damaged_pages::incident::explain(&sample.row, opened))
            }
            IncidentSample::NoExplanation => Ok(Default::default()),
        }
    }
}

fn memory_failure_incident(
    report: crate::own_reports::MemoryFailureReport,
    position: u32,
) -> culprit_protocol::derived_diagnosis::explanation::IncidentExplanation {
    use culprit_model::derived_diagnosis::DerivedClaimKind;
    use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation;
    let Some(entry) = report.entries.iter().find(|entry| entry.position == position) else {
        return IncidentExplanation::default();
    };
    let mut explanation =
        IncidentExplanation::words(DerivedClaimKind::Observed, &entry.explanation, &entry.investigation, &entry.verify)
            .with_victim(&entry.title);
    explanation.add_limits(report.limitations);
    explanation
}

impl IncidentFamily {
    /// The family whose trouble the captures of this dataset show.
    fn of(dataset: DatasetFields<MssqlDataset>) -> Option<Self> {
        match dataset {
            DatasetFields::Operational => Some(Self::WorkerQueues),
            DatasetFields::Cleanup => Some(Self::Cleanup),
            DatasetFields::Native(MssqlDataset::MemoryFailures) => Some(Self::MemoryFailures),
            DatasetFields::Native(MssqlDataset::TaskSpace) => Some(Self::TaskSpace),
            DatasetFields::Native(MssqlDataset::SuspectPages) => Some(Self::DamagedPages),
            _ => None,
        }
    }

    pub fn for_dataset(dataset: DatasetFields<MssqlDataset>, owner: &EngineId) -> Option<Self> {
        if owner == &crate::ID { Self::of(dataset) } else { None }
    }

    /// The route to a database does not make server-wide worker counts database-local.
    pub fn qualify(
        self,
        target: &CollectionTarget,
        partition: &SourcePartition,
    ) -> std::result::Result<MeasurementScope, DiagnosticInputIneligibility> {
        use DiagnosticInputIneligibility as Issue;
        if target.engine() != crate::ID {
            return Err(Issue::UnsupportedSource);
        }
        let in_a_pool = matches!(target, CollectionTarget::Shared(owner) if owner.kind == SharedResourceKind::Pool);
        let measurement = match (self, target) {
            (Self::MemoryFailures | Self::WorkerQueues, _) if in_a_pool => MeasurementScope::Pool,
            (Self::MemoryFailures, CollectionTarget::Shared(_))
            | (Self::WorkerQueues, CollectionTarget::Database(_) | CollectionTarget::Shared(_)) => {
                MeasurementScope::Server
            }
            (Self::Cleanup | Self::TaskSpace | Self::DamagedPages, CollectionTarget::Database(_)) => {
                MeasurementScope::Database
            }
            (Self::MemoryFailures, _) => return Err(Issue::SharedOwnershipUnavailable),
            _ => return Err(Issue::DatabaseReadOwnerUnavailable),
        };
        let member = partition.diagnostic_member(target, |kind| match kind {
            SharedResourceKind::Instance => true,
            SharedResourceKind::Pool => matches!(self, Self::MemoryFailures | Self::WorkerQueues),
            // Workers belong to the server, whichever of its databases was asked.
            SharedResourceKind::Node if self == Self::WorkerQueues => true,
            SharedResourceKind::Node => crate::replica::is_database_copy(target, partition),
            _ => false,
        });
        match member {
            // What a server shows now is there, whenever that was started. But its name has to be the name of one alone.
            Err(Issue::NativeEpochUnavailable) if in_a_pool || crate::replica::names_one_copy(target, partition) => {
                Ok(measurement)
            }
            other => other.map(|_| measurement),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scan_reads_only_the_datasets_that_say_so() {
        use culprit_model::derived_diagnosis::EvidenceUse;

        assert_eq!(MssqlDataset::PlanCacheSummary.scan_use(), ScanUse::Read(DatabaseAnalysis::PlanCache));
        assert_eq!(MssqlDataset::WaitCounters.scan_use(), ScanUse::Read(DatabaseAnalysis::Waits));
        assert_eq!(MssqlDataset::BackupHistory.scan_use(), ScanUse::Read(DatabaseAnalysis::LastFullBackup));
        assert_eq!(MssqlDataset::Tuning.scan_use(), ScanUse::Read(DatabaseAnalysis::Tuning));
        assert_eq!(MssqlDataset::IndexOperations.scan_use(), ScanUse::Read(DatabaseAnalysis::IndexCounters));
        assert_eq!(MssqlDataset::MissingIndexes.scan_use(), ScanUse::Read(DatabaseAnalysis::SuggestedIndexes));
        assert_eq!(MssqlDataset::TaskSpace.scan_use(), ScanUse::EvidenceOnly(EvidenceUse::Incidents));
        assert_eq!(MssqlDataset::MemoryFailures.scan_use(), ScanUse::EvidenceOnly(EvidenceUse::Incidents));
        assert_eq!(MssqlDataset::CachedDefinitions.scan_use(), ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures));
    }

    type Facts = MssqlFact<(), (), ()>;

    #[test]
    fn the_window_of_a_warehouse_takes_the_definitions_that_name_spilled_statements() {
        assert!(Facts::names_spilled_statements(MssqlDataset::CachedDefinitions));
        assert!(!Facts::names_spilled_statements(MssqlDataset::CachedRuntime));
    }

    #[test]
    fn only_the_definitions_from_the_cache_hold_statements_with_their_plans() {
        assert!(Facts::holds_cached_statements(MssqlDataset::CachedDefinitions));
        assert!(!Facts::holds_cached_statements(MssqlDataset::CachedRuntime));
        assert!(!Facts::holds_cached_statements(MssqlDataset::PlanCacheSummary));
    }

    #[test]
    fn original_incident_datasets_have_one_declared_owner_and_family() {
        assert_eq!(
            IncidentFamily::for_dataset(DatasetFields::Operational, &crate::ID),
            Some(IncidentFamily::WorkerQueues)
        );
        assert_eq!(IncidentFamily::for_dataset(DatasetFields::Cleanup, &crate::ID), Some(IncidentFamily::Cleanup));
        assert_eq!(
            IncidentFamily::for_dataset(DatasetFields::Native(MssqlDataset::MemoryFailures), &crate::ID),
            Some(IncidentFamily::MemoryFailures)
        );
        assert!(Facts::admits_incident_original(MssqlDataset::TaskSpace));
        assert!(!Facts::admits_incident_original(MssqlDataset::IndexOperations));
        assert_eq!(IncidentFamily::for_dataset(DatasetFields::StatementCounters, &crate::ID), None);
        assert_eq!(
            IncidentFamily::for_dataset(DatasetFields::Operational, &EngineId::from_static("test-extension")),
            None
        );
    }

    #[test]
    fn of_the_reads_of_the_plan_cache_only_the_counters_say_the_role_of_their_database() {
        use crate::plan_cache::reads::{cached_runtime::CachedRuntime, capture::CacheRecipe, grants::StatementGrants};
        use crate::plan_capture::cache::CacheRead;
        assert!(CachedRuntime::records_role());
        assert!([CacheRead::Definitions, CacheRead::RetainedPlans].iter().all(|read| !read.records_role()));
        assert!(!StatementGrants::records_role());
    }

    #[test]
    fn a_question_about_the_plan_cache_accepts_the_name_that_its_capture_has() {
        use crate::plan_capture::cache::CacheRead;
        for read in [CacheRead::StatementDefinitions, CacheRead::RetainedPlans] {
            let policy = crate::source_read::definition(read.question().unwrap()).policy;
            assert!(policy.source.selector().is_none_or(|expected| expected == read.name()), "{read:?}");
        }
    }

    #[test]
    fn only_a_reading_of_one_member_keeps_its_database_owner() {
        use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity};
        let member = |kind| SharedResourceIdentity {
            engine: crate::ID,
            kind,
            namespace: NativeIdentity::new("machine"),
            native: NativeIdentity::new("member"),
        };
        let on = |kind| SourcePartition::InstanceLocal { member: Some(member(kind)), epoch: Some("start".into()) };
        let database: CollectionTarget =
            DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None).into();
        let (catalog, measurement) = (LocalResourceRead::Catalog, LocalResourceRead::Measurement);
        let instance = SharedResourceKind::Instance;
        assert!(catalog.accepts_partition(&database, &on(instance)));
        assert!(measurement.accepts_partition(&database, &on(instance)));
        assert!(measurement.accepts_partition(&database, &on(SharedResourceKind::Node)));
        assert!(!catalog.accepts_partition(&database, &on(SharedResourceKind::Node)), "a catalog has one instance");
        assert!(!measurement.accepts_partition(&database, &SourcePartition::Target));
        let mut in_azure = DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None);
        in_azure.incarnation = Some("logical-guid".into());
        let namespace = NativeIdentity::new("logical-guid").qualified("kind", crate::replica::LOGICAL_DATABASE);
        let native = crate::replica::member(None, Some("BusinessCritical"), Some(false)).unwrap();
        let copy = SharedResourceIdentity { namespace, native, ..member(SharedResourceKind::Node) };
        let in_azure = in_azure.into();
        for epoch in [None, Some("start".into())] {
            let partition = SourcePartition::InstanceLocal { member: Some(copy.clone()), epoch };
            let accepts = [catalog, measurement].map(|read| read.accepts_partition(&in_azure, &partition));
            assert_eq!(accepts, [true; 2], "{partition:?}");
            assert!(!catalog.accepts_partition(&database, &partition), "it is a copy of another database");
        }
        assert!(!measurement.accepts_partition(&CollectionTarget::Shared(member(instance)), &on(instance)));
        for (member, epoch) in [(None, Some("start".into())), (Some(member(instance)), None)] {
            assert!(!measurement.accepts_partition(&database, &SourcePartition::InstanceLocal { member, epoch }));
        }
    }

    #[test]
    fn what_a_request_holds_on_azure_belongs_to_the_copy_of_the_database_that_was_asked() {
        use crate::replica::{LOGICAL_DATABASE, member};
        use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity};
        const REPLICA: &str = "91487244-730d-4b83-8e49-d482241c7288";
        let mut database = DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None);
        database.incarnation = Some("logical-guid".into());
        let target = CollectionTarget::from(database);
        let copy = |logical: &str, tier: (Option<&str>, &str), writable, epoch: Option<&str>| {
            let member = SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Node,
                namespace: NativeIdentity::new(logical).qualified("kind", LOGICAL_DATABASE),
                native: member(tier.0, Some(tier.1), Some(writable)).unwrap(),
            };
            SourcePartition::InstanceLocal { member: Some(member), epoch: epoch.map(str::to_owned) }
        };
        let copy_of = |logical: &str| copy(logical, (None, "GeneralPurpose"), true, Some("start"));
        for (family, scope) in [
            (IncidentFamily::Cleanup, MeasurementScope::Database),
            (IncidentFamily::TaskSpace, MeasurementScope::Database),
            // The workers are those of the server that runs this copy.
            (IncidentFamily::WorkerQueues, MeasurementScope::Server),
        ] {
            let of = |partition| family.qualify(&target, &partition);
            assert_eq!(of(copy_of("logical-guid")), Ok(scope), "{family:?}");
            let foreign = match scope {
                MeasurementScope::Server => Ok(scope),
                _ => Err(DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable),
            };
            assert_eq!(of(copy_of("another-guid")), foreign, "{family:?}");
            // What it shows now is there, whenever its server was started. But two copies that only answer reads can have
            // the same name, and then only the start tells them apart.
            for (tier, writable, is_one) in [
                ((None, "GeneralPurpose"), true, true),
                ((Some(REPLICA), "Hyperscale"), true, true),
                ((Some(REPLICA), "Hyperscale"), false, true),
                ((None, "BusinessCritical"), false, false),
            ] {
                let hides_its_start = of(copy("logical-guid", tier, writable, None));
                let expected =
                    if is_one { Ok(scope) } else { Err(DiagnosticInputIneligibility::NativeEpochUnavailable) };
                assert_eq!(hides_its_start, expected, "{family:?}: {tier:?}, writable: {writable}");
            }
        }
    }

    #[test]
    fn the_counts_of_a_pool_belong_to_the_pool_that_answered() {
        use culprit_model::{NativeIdentity, SharedResourceIdentity};
        let owner = |kind| SharedResourceIdentity {
            engine: crate::ID,
            kind,
            namespace: NativeIdentity::new("fixture-server"),
            native: NativeIdentity::new("fixture-pool"),
        };
        let pool = owner(SharedResourceKind::Pool);
        let target = CollectionTarget::Shared(pool.clone());
        let process = |epoch: Option<&str>| SourcePartition::InstanceLocal {
            member: Some(pool.clone()),
            epoch: epoch.map(str::to_owned),
        };
        let server = owner(SharedResourceKind::Instance);
        let served = SourcePartition::InstanceLocal { member: Some(server.clone()), epoch: Some("start".into()) };
        let server = CollectionTarget::Shared(server);
        // A pool that hides its start also refuses the read of its workers. So only its events come without the start.
        for family in [IncidentFamily::MemoryFailures, IncidentFamily::WorkerQueues] {
            for start in [Some("start"), None] {
                assert_eq!(family.qualify(&target, &process(start)), Ok(MeasurementScope::Pool), "{family:?}");
            }
            assert_eq!(family.qualify(&server, &served), Ok(MeasurementScope::Server));
            for owner in [&target, &server] {
                let refused = family.qualify(owner, &SourcePartition::Target);
                assert_eq!(refused, Err(DiagnosticInputIneligibility::SharedOwnershipUnavailable), "{family:?}");
            }
        }
        assert_eq!(
            IncidentFamily::Cleanup.qualify(&target, &process(Some("start"))),
            Err(DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable)
        );
    }

    #[test]
    fn a_plain_read_of_a_server_is_of_a_server_of_this_engine() {
        use culprit_model::{NativeIdentity, SharedResourceIdentity};
        use culprit_protocol::CollectionSubject;
        let of = |engine, kind| CollectionSubject::Shared {
            resource: SharedResourceIdentity {
                engine,
                kind,
                namespace: NativeIdentity::new("namespace"),
                native: NativeIdentity::new("server"),
            },
        };
        let admits = |subject: &CollectionSubject| PlainSubject::Instance.admits(subject);
        assert!(admits(&of(crate::ID, SharedResourceKind::Instance)));
        assert!(!admits(&of(crate::ID, SharedResourceKind::Pool)));
        assert!(!admits(&of(EngineId::from_static("test-extension"), SharedResourceKind::Instance)));
        assert!(!admits(&CollectionSubject::Database));
    }

    /// What a poll of a database saw, only a read of that database can answer.
    #[test]
    fn a_question_about_who_blocks_goes_where_the_poll_looked() {
        use crate::test_support::page_waits::writer;
        use culprit_protocol::{CollectionSubject, activity::AskedChain};
        let mut focus = writer().0.waiter.participant;
        focus.original.waiting_on_lock = Some(true);
        let server = focus.partition.member().unwrap().clone();
        let selection = FocusedSelection::BlockingStatements { focus: &focus, chain: &AskedChain::default() };
        assert!(selection.validate(&CollectionSubject::Database).is_ok());
        assert!(selection.validate(&CollectionSubject::Shared { resource: server }).is_err());
    }
}
