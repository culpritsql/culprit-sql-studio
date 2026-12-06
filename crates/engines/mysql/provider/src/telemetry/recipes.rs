//! One source-owned catalog selects existing native readers and declares their bounded construction envelopes.
use super::*;
use culprit_core::telemetry::MysqlDataset;
use culprit_core::telemetry::MysqlQuestion;

#[derive(Clone, Copy)]
enum Acquisition {
    Activity,
    Blocking,
    MetadataLocks,
    Deadlocks,
    RuntimeDistributions,
    NativeFailures,
    Jobs,
    SessionMemory,
    GroupReplication,
    Galera,
    ThreadPool,
    CurrentRequestWork,
    Snapshot(Recipe),
}
impl Acquisition {
    fn collection(self) -> TelemetryCollection {
        match self {
            Self::Activity | Self::Blocking | Self::MetadataLocks => TelemetryCollection::Activity,
            Self::Deadlocks => TelemetryCollection::DeadlockHistory,
            Self::RuntimeDistributions => {
                TelemetryCollection::Snapshot(SnapshotDataset::Mysql(MysqlDataset::RuntimeDistributions))
            }
            Self::NativeFailures => TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures),
            Self::Jobs => TelemetryCollection::Snapshot(SnapshotDataset::Jobs),
            Self::SessionMemory => TelemetryCollection::Snapshot(SnapshotDataset::Mysql(MysqlDataset::SessionMemory)),
            Self::GroupReplication => {
                TelemetryCollection::Snapshot(SnapshotDataset::Mysql(MysqlDataset::GroupReplication))
            }
            Self::ThreadPool => TelemetryCollection::Snapshot(SnapshotDataset::Operational),
            Self::Galera => TelemetryCollection::Snapshot(SnapshotDataset::Mysql(MysqlDataset::Galera)),
            Self::CurrentRequestWork => TelemetryCollection::Snapshot(SnapshotDataset::CurrentRequestWork),
            Self::Snapshot(recipe) => TelemetryCollection::Snapshot(recipe.dataset()),
        }
    }
    fn subject(self) -> RecipeSubject {
        match self {
            Self::NativeFailures | Self::SessionMemory | Self::GroupReplication | Self::Galera | Self::ThreadPool => {
                RecipeSubject::Shared(SharedResourceKind::Instance)
            }
            _ => RecipeSubject::Database,
        }
    }
    fn budget(self) -> CollectionBudget {
        let budget = CollectionBudget::upper_limits();
        match self {
            Self::Activity => activity::bounded_budget(&budget),
            Self::Blocking => blocking::bounded_budget(&budget),
            Self::MetadataLocks => blocking::metadata_budget(&budget),
            Self::RuntimeDistributions => runtime_distributions::bounded_budget(&budget),
            Self::NativeFailures => crate::native_failures::bounded_budget(&budget),
            Self::Jobs => crate::jobs::bounded_budget(&budget),
            Self::SessionMemory => crate::session_memory::bounded_budget(&budget),
            Self::Snapshot(Recipe::Settings) => settings_profile::bounded_budget(&budget),
            Self::GroupReplication => crate::group_replication::bounded_budget(&budget),
            Self::ThreadPool => thread_pool::budget(),
            Self::Galera => crate::galera::bounded_budget(&budget),
            Self::CurrentRequestWork => crate::progress::bounded_budget(&budget),
            Self::Deadlocks => events::bounded_budget(&budget),
            Self::Snapshot(_) => budget,
        }
    }
    fn frozen(
        connector: Arc<Connector>,
        request: &CollectionRequest,
        dataset: SnapshotDataset,
        open: fn(Arc<Connector>, SharedResourceIdentity, &CollectionBudget) -> FrozenReader,
    ) -> Result<MysqlSource> {
        let expected = shared_instance(request, dataset)?.clone();
        Ok(MysqlSource::Frozen {
            request: Box::new(request.clone()),
            reader: open(connector, expected, &request.budget),
        })
    }

    fn open(self, connector: Arc<Connector>, request: &CollectionRequest) -> Result<MysqlSource> {
        let source = match self {
            Self::Activity => return activity::source(connector, request),
            Self::Blocking => blocking::source(connector, request),
            Self::MetadataLocks => blocking::metadata_source(connector, request),
            Self::Deadlocks => return events::source(connector, request),
            Self::RuntimeDistributions => {
                request.subject.require_database()?;
                if request.selection
                    != CollectionSelection::plain_snapshot(SnapshotDataset::Mysql(MysqlDataset::RuntimeDistributions))
                {
                    return Err(native::invalid());
                }
                return Ok(MysqlSource::Frozen {
                    request: Box::new(request.clone()),
                    reader: runtime_distributions::source(connector, &request.budget),
                });
            }
            Self::NativeFailures => {
                return Self::frozen(connector, request, SnapshotDataset::NativeFailures, native_failures::source);
            }
            Self::Jobs => {
                request.subject.require_database()?;
                if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::Jobs) {
                    return Err(native::invalid());
                }
                let mut request = request.clone();
                request.budget = crate::jobs::bounded_budget(&request.budget);
                request.budget.validate()?;
                return Ok(MysqlSource::Frozen {
                    reader: crate::jobs::source(connector, &request.budget),
                    request: Box::new(request),
                });
            }
            Self::SessionMemory => {
                return Self::frozen(
                    connector,
                    request,
                    SnapshotDataset::Mysql(MysqlDataset::SessionMemory),
                    session_memory::source,
                );
            }
            Self::GroupReplication => {
                return Self::frozen(
                    connector,
                    request,
                    SnapshotDataset::Mysql(MysqlDataset::GroupReplication),
                    crate::group_replication::source,
                );
            }
            Self::ThreadPool => {
                let expected = shared_instance(request, SnapshotDataset::Operational)?.clone();
                return Ok(MysqlSource::Frozen {
                    request: Box::new(request.clone()),
                    reader: thread_pool::source(connector, expected, &request.budget)?,
                });
            }
            Self::Galera => {
                return Self::frozen(
                    connector,
                    request,
                    SnapshotDataset::Mysql(MysqlDataset::Galera),
                    crate::galera::source,
                );
            }
            Self::CurrentRequestWork => return crate::progress::source(connector, request),
            Self::Snapshot(recipe) => return snapshot_source(connector, request, recipe),
        }?;
        Ok(MysqlSource::Framed(source))
    }
    fn available_on_instance(self, platform: &native::instance::Platform) -> bool {
        match self {
            Self::NativeFailures => {
                native::error_log::availability(platform.flavor, &platform.version, platform.performance_schema)
                    == native::error_log::Availability::Available
            }
            Self::GroupReplication => {
                native::group_replication::supported(platform.flavor, &platform.version, platform.performance_schema)
            }
            Self::ThreadPool => thread_pool::supported(platform),
            Self::Galera => native::galera::supported(platform.flavor, &platform.version),
            Self::SessionMemory => {
                native::session_memory::availability(platform.flavor, &platform.version, platform.performance_schema)
                    == native::session_memory::Availability::Available
            }
            _ => false,
        }
    }
}

struct Registration {
    id: &'static str,
    version: u32,
    purpose: RecipePurpose,
    acquisition: Acquisition,
}
impl Registration {
    const fn baseline(id: &'static str, acquisition: Acquisition) -> Self {
        Self { id, version: 1, purpose: RecipePurpose::Baseline, acquisition }
    }
    const fn investigation(id: &'static str, acquisition: Acquisition) -> Self {
        Self { id, version: 1, purpose: RecipePurpose::Investigation, acquisition }
    }
    fn descriptor(&self) -> RecipeDescriptor {
        RecipeDescriptor {
            id: self.id.into(),
            version: self.version,
            purpose: self.purpose,
            selector: self.selector(),
            subjects: vec![self.acquisition.subject()],
            budget: self.acquisition.budget(),
            admission: crate::builtin_safety::policy(
                self.id,
                self.version,
                self.selector(),
                &self.acquisition.budget(),
            )
            .map(|policy| RecipeAdmission::BuiltinSafety(Box::new(policy)))
            .unwrap_or(RecipeAdmission::Unqualified),
        }
    }
    fn accepts(&self, request: &CollectionRequest) -> bool {
        self.selector().matches(request) && self.acquisition.subject().accepts(&request.subject)
    }
    fn selector(&self) -> RecipeSelector {
        match self.acquisition {
            Acquisition::Blocking => RecipeSelector::Focused(FocusedRecipeKind::Blocking),
            Acquisition::MetadataLocks => SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext).selector(),
            Acquisition::CurrentRequestWork => RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
            _ => RecipeSelector::Collection(self.acquisition.collection()),
        }
    }
    fn bounded_request(&self, request: &CollectionRequest) -> CollectionRequest {
        let mut request = request.clone();
        request.budget = request.budget.intersection(&self.acquisition.budget());
        request
    }
}

const REGISTRATIONS: &[Registration] = &[
    Registration { version: 3, ..Registration::baseline("mysql.activity", Acquisition::Activity) },
    Registration::investigation("mysql.blocking", Acquisition::Blocking),
    Registration::investigation("mysql.metadata-lock-context", Acquisition::MetadataLocks),
    Registration { version: 2, ..Registration::baseline("mysql.deadlock-history", Acquisition::Deadlocks) },
    Registration {
        version: 2,
        ..Registration::baseline("mysql.statement-counters", Acquisition::Snapshot(Recipe::Statements))
    },
    Registration {
        version: 5,
        ..Registration::baseline(
            "mysql.operational",
            Acquisition::Snapshot(Recipe::Operational(native::operational::Kind::Status)),
        )
    },
    Registration {
        version: 2,
        ..Registration::baseline("mysql.replication", Acquisition::Snapshot(Recipe::Replication))
    },
    Registration { version: 2, ..Registration::baseline("mysql.settings", Acquisition::Snapshot(Recipe::Settings)) },
    Registration::baseline("mysql.native-failures", Acquisition::NativeFailures),
    Registration::investigation("mysql.runtime-distributions", Acquisition::RuntimeDistributions),
    Registration::investigation("mysql.session-memory", Acquisition::SessionMemory),
    Registration::investigation("mysql.group-replication", Acquisition::GroupReplication),
    Registration::investigation("mariadb.galera", Acquisition::Galera),
    Registration::investigation("mariadb.thread-pool", Acquisition::ThreadPool),
    Registration::investigation("mysql.jobs", Acquisition::Jobs),
    Registration {
        version: 2,
        ..Registration::investigation("mysql.current-request-work", Acquisition::CurrentRequestWork)
    },
    Registration {
        version: 2,
        ..Registration::investigation("mysql.statement-definitions", Acquisition::Snapshot(Recipe::Definitions))
    },
    Registration::investigation(
        "mysql.cleanup",
        Acquisition::Snapshot(Recipe::Operational(native::operational::Kind::Transactions)),
    ),
    Registration::investigation("mysql.tables", Acquisition::Snapshot(Recipe::Catalog(native::catalog::Kind::Tables))),
    Registration::investigation(
        "mysql.indexes",
        Acquisition::Snapshot(Recipe::Catalog(native::catalog::Kind::Indexes)),
    ),
    Registration::investigation(
        "mysql.columns",
        Acquisition::Snapshot(Recipe::Catalog(native::catalog::Kind::Columns)),
    ),
    Registration::investigation(
        "mysql.foreign-keys",
        Acquisition::Snapshot(Recipe::Catalog(native::catalog::Kind::ForeignKeys)),
    ),
    Registration::investigation(
        "mysql.check-constraints",
        Acquisition::Snapshot(Recipe::Catalog(native::catalog::Kind::Checks)),
    ),
    Registration::investigation(
        "mysql.objects",
        Acquisition::Snapshot(Recipe::Catalog(native::catalog::Kind::Objects)),
    ),
    Registration::investigation(
        "mysql.triggers",
        Acquisition::Snapshot(Recipe::Catalog(native::catalog::Kind::Triggers)),
    ),
    Registration::investigation(
        "mysql.partitions",
        Acquisition::Snapshot(Recipe::Catalog(native::catalog::Kind::Partitions)),
    ),
    Registration::investigation(
        "mysql.statistics",
        Acquisition::Snapshot(Recipe::Catalog(native::catalog::Kind::Statistics)),
    ),
    Registration::investigation(
        "mysql.sequences",
        Acquisition::Snapshot(Recipe::Catalog(native::catalog::Kind::Sequences)),
    ),
];

pub(super) fn profile_selectors() -> Vec<RecipeSelector> {
    REGISTRATIONS
        .iter()
        .filter(|registration| {
            registration.purpose == RecipePurpose::Baseline
                && matches!(
                    registration.acquisition,
                    Acquisition::Activity | Acquisition::Deadlocks | Acquisition::Snapshot(Recipe::Settings)
                )
        })
        .map(Registration::selector)
        .collect()
}

pub(super) fn declarations() -> Vec<RecipeDescriptor> {
    REGISTRATIONS.iter().map(Registration::descriptor).collect()
}
pub(super) fn open(connector: Arc<Connector>, request: &CollectionRequest) -> Result<MysqlSource> {
    request.validate()?;
    let registration = REGISTRATIONS
        .iter()
        .find(|registration| registration.accepts(request))
        .ok_or_else(|| Error::new(ErrorCode::Unsupported, culprit_core::t!("collection.unsupported")))?;
    let bounded = registration.bounded_request(request);
    bounded.budget.validate()?;
    registration.acquisition.open(connector, &bounded)
}

pub(super) fn instance_collections(platform: &native::instance::Platform) -> Vec<TelemetryCollection> {
    REGISTRATIONS
        .iter()
        .filter(|registration| registration.acquisition.available_on_instance(platform))
        .map(|registration| registration.acquisition.collection())
        .collect()
}

#[cfg(test)]
mod tests;
