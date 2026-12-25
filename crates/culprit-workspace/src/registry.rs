//! Maps an engine to its provider. New engines plug in here behind a cargo feature.

#[cfg(feature = "clickhouse")]
mod clickhouse;
#[cfg(feature = "mssql")]
pub(crate) mod mssql;
#[cfg(feature = "mysql")]
pub(crate) mod mysql;
#[cfg(any(feature = "postgres", feature = "yugabyte"))]
mod pgwire;
#[cfg(feature = "postgres")]
pub(crate) mod postgres;
#[cfg(feature = "sqlite")]
mod sqlite;
#[cfg(feature = "yugabyte")]
mod yugabyte;

use crate::{Provider, ProviderRegistration};
use culprit_model::{
    EngineId,
    coverage::Source,
    error::{Error, Result},
    t,
};
#[cfg(any(
    feature = "mssql",
    feature = "postgres",
    feature = "yugabyte",
    feature = "mysql",
    feature = "sqlite",
    feature = "clickhouse"
))]
use culprit_portable_roster::engine_ids;
use culprit_protocol::{connection::ConnectionSpec, recipes::DeclaredReads};
#[cfg(any(
    feature = "mssql",
    feature = "postgres",
    feature = "yugabyte",
    feature = "mysql",
    feature = "sqlite",
    feature = "clickhouse"
))]
use std::sync::Arc;

/// An engine this build can connect to: its ID, what it declares about its reads, and how to build its provider.
type Installed = (EngineId, DeclaredReads, fn() -> Result<ProviderRegistration>);

/// A new engine is one row here and a file of its own beside this one.
const INSTALLED: &[Installed] = &[
    #[cfg(feature = "mssql")]
    (engine_ids::MSSQL, culprit_mssql_provider::capture_recipes::DECLARED_READS, mssql_registration),
    #[cfg(feature = "postgres")]
    (engine_ids::POSTGRES, culprit_postgres_provider::recipes::DECLARED_READS, postgres_registration),
    #[cfg(feature = "clickhouse")]
    (engine_ids::CLICKHOUSE, culprit_clickhouse_provider::DECLARED_READS, clickhouse_registration),
    #[cfg(feature = "yugabyte")]
    (engine_ids::YUGABYTE, culprit_yugabyte_provider::recipes::DECLARED_READS, yugabyte_registration),
    #[cfg(feature = "mysql")]
    (engine_ids::MYSQL, culprit_mysql_provider::DECLARED_READS, mysql_registration),
    #[cfg(feature = "sqlite")]
    (engine_ids::SQLITE, culprit_sqlite_provider::sources::DECLARED_READS, sqlite_registration),
];

fn installed(engine: &EngineId) -> Option<&'static Installed> {
    INSTALLED.iter().find(|(id, ..)| id == engine)
}

/// Every source a scan reads on `engine`, as the engine declares them in its `DECLARED_READS`. Empty for an engine that
/// this build has no provider for.
pub fn sources(engine: EngineId) -> &'static [Source] {
    installed(&engine).map_or(&[], |(_, reads, _)| reads.sources)
}

pub fn provider(spec: &ConnectionSpec) -> Result<Box<dyn Provider>> {
    let id = engine(spec)?;
    driver_registration(id).map_err(|error| error.for_engine(id))?.open(spec)
}

pub(crate) fn engine(spec: &ConnectionSpec) -> Result<&EngineId> {
    spec.engine.as_ref().ok_or_else(|| {
        Error::invalid(t!("engine.connection.unknown_engine")).with_hint(t!("engine.registry.unknown_engine_hint"))
    })
}

/// Static source declarations and native construction are selected together; no factory runs while listing.
pub fn registration(engine: EngineId) -> Result<ProviderRegistration> {
    driver_registration(&engine).map_err(|error| error.for_engine(&engine))
}

#[derive(Debug)]
pub enum DriverAdmissionError {
    Refused(culprit_model::EngineRefusal),
    Registration(Error),
}

#[derive(Debug)]
pub(crate) enum DriverSelectionError {
    NotInstalled(EngineId),
    Registration(Error),
}

impl From<DriverSelectionError> for DriverAdmissionError {
    fn from(error: DriverSelectionError) -> Self {
        match error {
            DriverSelectionError::NotInstalled(id) => {
                Self::Refused(culprit_model::EngineRefusal::DriverNotInstalled { id })
            }
            DriverSelectionError::Registration(error) => Self::Registration(error),
        }
    }
}

impl DriverSelectionError {
    pub(crate) fn for_engine(self, engine: &EngineId) -> Error {
        self.for_label(|| engine.to_string())
    }

    pub(crate) fn for_admitted_engine(self, engine: culprit_model::Engine) -> Error {
        self.for_label(|| engine.to_string())
    }

    fn for_label(self, label: impl FnOnce() -> String) -> Error {
        match self {
            Self::Registration(error) => error,
            Self::NotInstalled(_) => Error::new(
                culprit_model::error::ErrorCode::Unsupported,
                t!("engine.registry.unsupported", engine = label()),
            ),
        }
    }
}

/// An admitted operation owns the profile, even when the caller installed a
/// custom roster. Only standalone factories fall back to their built-in profile.
#[cfg(any(
    test,
    feature = "mssql",
    feature = "postgres",
    feature = "yugabyte",
    feature = "mysql",
    feature = "sqlite",
    feature = "clickhouse"
))]
fn driver_owner(
    spec: &ConnectionSpec,
    context: &crate::ProviderReadContext,
    expected: EngineId,
) -> Result<culprit_model::Engine> {
    if let Some(owner) = context.admitted_engine() {
        culprit_model::engine_access::EngineAccess::admitted(owner).require_owner(&expected)?;
        culprit_protocol::ResolvedConnection::open(spec, owner)?;
        return Ok(owner);
    }
    if spec.engine.as_ref().is_some_and(|id| id != &expected) {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    culprit_portable_roster::builtin_roster().require(&expected)
}

pub(crate) fn driver_registration(
    engine: &EngineId,
) -> std::result::Result<ProviderRegistration, DriverSelectionError> {
    let (_, reads, register) = installed(engine).ok_or_else(|| DriverSelectionError::NotInstalled(engine.clone()))?;
    Ok(register().map_err(DriverSelectionError::Registration)?.with_rights(reads.rights))
}

#[cfg(feature = "sqlite")]
fn sqlite_registration() -> Result<ProviderRegistration> {
    ProviderRegistration::new(
        engine_ids::SQLITE,
        Arc::new(|spec, context| Ok(Box::new(sqlite::SqliteBinding::open(spec, context)?))),
        crate::ProviderConstructionPolicy::DeferredNativeWork,
        sqlite::recipes::declarations(),
    )
}

#[cfg(feature = "yugabyte")]
fn yugabyte_registration() -> Result<ProviderRegistration> {
    ProviderRegistration::new(
        engine_ids::YUGABYTE,
        Arc::new(|spec, context| {
            let driver = culprit_yugabyte_provider::YugabyteProvider::new_in(
                spec,
                driver_owner(spec, &context, engine_ids::YUGABYTE)?,
                pgwire::observe(&context),
            )?;
            context.complete_reader_coverage();
            Ok(Box::new(yugabyte::YugabyteBinding(driver)))
        }),
        crate::ProviderConstructionPolicy::DeferredNativeWork,
        yugabyte::declarations(),
    )
}

#[cfg(feature = "clickhouse")]
fn clickhouse_registration() -> Result<ProviderRegistration> {
    let registration = ProviderRegistration::new(
        engine_ids::CLICKHOUSE,
        Arc::new(|spec, context| Ok(Box::new(clickhouse::ClickHouseBinding::open(spec, context)?))),
        crate::ProviderConstructionPolicy::DeferredNativeWork,
        clickhouse::recipes::telemetry_recipes(),
    )?
    .with_builtin_safety(
        culprit_clickhouse_provider::component_version(),
        Arc::new(clickhouse::recipes::verify_builtin_safety),
    )?;
    #[cfg(feature = "collector")]
    let registration = registration.with_profile_selectors(clickhouse::recipes::telemetry_profile_selectors())?;
    Ok(registration)
}
#[cfg(feature = "mysql")]
fn mysql_registration() -> Result<ProviderRegistration> {
    let registration = ProviderRegistration::new(
        engine_ids::MYSQL,
        Arc::new(|spec, context| Ok(Box::new(mysql::MysqlBinding::new(spec, context)?))),
        crate::ProviderConstructionPolicy::DeferredNativeWork,
        mysql::recipe_catalog(),
    )?
    .with_builtin_safety(culprit_mysql_provider::component_version(), Arc::new(mysql::verify_builtin_safety))?;
    #[cfg(feature = "collector")]
    let registration = registration.with_profile_selectors(mysql::profile_selectors())?;
    Ok(registration)
}

#[cfg(feature = "postgres")]
fn postgres_registration() -> Result<ProviderRegistration> {
    let registration = ProviderRegistration::new(
        engine_ids::POSTGRES,
        Arc::new(|spec, context| {
            let driver = culprit_postgres_provider::PostgresProvider::new_in(
                spec,
                driver_owner(spec, &context, engine_ids::POSTGRES)?,
                pgwire::observe(&context),
            )?;
            context.complete_reader_coverage();
            Ok(Box::new(postgres::PostgresBinding(driver)))
        }),
        crate::ProviderConstructionPolicy::DeferredNativeWork,
        postgres::declarations(),
    )?;
    let registration = registration.with_builtin_safety(
        culprit_postgres_provider::component_version(),
        Arc::new(postgres::verify_builtin_safety),
    )?;
    #[cfg(feature = "collector")]
    let registration = registration.with_profile_selectors(postgres::recipes::profile_selectors())?;
    Ok(registration)
}

#[cfg(feature = "mssql")]
fn profile_intake(registration: ProviderRegistration) -> Result<ProviderRegistration> {
    #[cfg(feature = "collector")]
    let registration = registration.with_profile_selectors(mssql::recipes::profile_selectors())?;
    Ok(registration)
}

/// Bind an already constructed SQL Server driver to Workspace's interactive provider contract.
#[cfg(feature = "mssql")]
pub fn bind_mssql(driver: culprit_mssql_provider::MssqlProvider) -> Box<dyn Provider> {
    Box::new(mssql::MssqlBinding(driver))
}

#[cfg(feature = "mssql")]
fn mssql_registration() -> Result<ProviderRegistration> {
    let registration = ProviderRegistration::new(
        engine_ids::MSSQL,
        Arc::new(|spec, context| Ok(Box::new(mssql::MssqlBinding::new(spec, context)?))),
        crate::ProviderConstructionPolicy::DeferredNativeWork,
        mssql::recipes::declarations(),
    )?
    .with_builtin_safety(
        culprit_mssql_provider::component_version(),
        Arc::new(crate::registry::mssql::builtin_safety::verify),
    )?;
    #[cfg(feature = "collector")]
    let registration = registration.with_native_qualification_issuer(
        Arc::new(|spec, request| {
            mssql::MssqlBinding(culprit_mssql_provider::MssqlProvider::new(spec)?).qualification_source(request)
        }),
        Arc::new(|evidence| {
            culprit_core::facts::mssql::assess_recipe_qualification(evidence.manifest, evidence.captured.source())
        }),
    )?;
    profile_intake(registration)
}

#[cfg(test)]
mod tests {
    use culprit_model::EngineId;
    use culprit_protocol::connection::ConnectionSpec;

    use super::*;
    use culprit_model::error::ErrorCode;

    #[test]
    fn driver_requires_the_admitted_profile_and_wire_owner_to_agree() {
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            let context = crate::ProviderReadContext::unobserved().with_admitted_template_grammar(owner);
            let standalone = crate::ProviderReadContext::unobserved();
            let wire = ConnectionSpec { engine: Some(owner.id()), ..Default::default() };
            assert_eq!(driver_owner(&wire, &context, owner.id()).unwrap().id(), owner.id());
            assert!(driver_owner(&ConnectionSpec::default(), &context, owner.id()).is_err());
            for other in roster.engines().filter(|other| other.id() != owner.id()) {
                let foreign = ConnectionSpec { engine: Some(other.id()), ..Default::default() };
                assert!(driver_owner(&wire, &context, other.id()).is_err());
                assert!(driver_owner(&foreign, &context, owner.id()).is_err());
                assert!(driver_owner(&foreign, &standalone, owner.id()).is_err());
            }
        }
    }

    #[test]
    fn builtins_declare_only_the_selected_feature_gated_provider_catalog() {
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            let engine = owner.id();
            match registration(engine.clone()) {
                Ok(registration) => {
                    assert!(!sources(engine.clone()).is_empty(), "{engine:?} has no sources");
                    assert!(culprit_protocol::recipes::recipe_catalog_is_valid(registration.telemetry_recipes()));
                    #[cfg(feature = "mssql")]
                    if engine == engine_ids::MSSQL {
                        assert_eq!(registration.telemetry_recipes(), mssql::recipes::declarations());
                        assert!(!registration.telemetry_recipes().is_empty());
                    }
                    assert!(
                        !registration.telemetry_recipes().is_empty(),
                        "{engine:?} hides implemented native sources"
                    );
                }
                Err(error) if !cfg!(feature = "default") => {
                    assert!(sources(engine.clone()).is_empty());
                    assert_eq!(error.code, ErrorCode::Unsupported);
                }
                Err(error) => panic!("missing default registration for {engine:?}: {error}"),
            }
        }
    }

    #[cfg(feature = "default")]
    #[test]
    fn shared_snapshot_datasets_have_two_installed_provider_owners() {
        use culprit_core::telemetry::{FocusedRecipeKind, RecipeSelector, SnapshotDataset, TelemetryCollection};

        fn snapshot(selector: &RecipeSelector) -> Option<SnapshotDataset> {
            match selector {
                RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset))
                | RecipeSelector::Source { collection: TelemetryCollection::Snapshot(dataset), .. } => Some(*dataset),
                RecipeSelector::Focused(FocusedRecipeKind::MaintenanceProgress) => {
                    Some(SnapshotDataset::MaintenanceProgress)
                }
                RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork) => {
                    Some(SnapshotDataset::CurrentRequestWork)
                }
                _ => None,
            }
        }

        // Source checks keep this list exhaustive. Count an installed engine once,
        // even when several subjects or recipes expose the same dataset.
        let shared = [
            SnapshotDataset::StatementCounters,
            SnapshotDataset::StatementDefinitions,
            SnapshotDataset::Sequences,
            SnapshotDataset::Cleanup,
            SnapshotDataset::Operational,
            SnapshotDataset::Replication,
            SnapshotDataset::Settings,
            SnapshotDataset::CurrentRequestWork,
            SnapshotDataset::ReadableSecondaryRecovery,
            SnapshotDataset::NativeFailures,
            SnapshotDataset::Jobs,
            SnapshotDataset::Tables,
            SnapshotDataset::ForeignKeys,
            SnapshotDataset::Columns,
            SnapshotDataset::Statistics,
            SnapshotDataset::Indexes,
            SnapshotDataset::CheckConstraints,
            SnapshotDataset::MaintenanceProgress,
            SnapshotDataset::Objects,
            SnapshotDataset::Triggers,
            SnapshotDataset::Partitions,
            SnapshotDataset::RetainedPlans,
        ];
        let registrations: Vec<_> = culprit_portable_roster::builtin_roster()
            .engines()
            .map(|owner| (owner.id(), registration(owner.id()).unwrap()))
            .collect();
        for dataset in shared {
            let owners: Vec<_> = registrations
                .iter()
                .filter(|(_, registered)| {
                    registered.telemetry_recipes().iter().any(|recipe| snapshot(&recipe.selector) == Some(dataset))
                })
                .map(|(engine, _)| engine)
                .collect();
            assert!(owners.len() >= 2, "{dataset:?} registered only by {owners:?}");
        }
    }

    #[test]
    fn every_builtin_registration_uses_its_own_native_dispatch_catalog() {
        type Catalog = fn() -> Vec<culprit_core::telemetry::RecipeDescriptor>;
        let catalogs: &[(EngineId, Catalog)] = &[
            #[cfg(feature = "clickhouse")]
            (engine_ids::CLICKHOUSE, clickhouse::recipes::telemetry_recipes),
            #[cfg(feature = "mssql")]
            (engine_ids::MSSQL, mssql::recipes::declarations),
            #[cfg(feature = "postgres")]
            (engine_ids::POSTGRES, postgres::declarations),
            #[cfg(feature = "yugabyte")]
            (engine_ids::YUGABYTE, yugabyte::declarations),
            #[cfg(feature = "mysql")]
            (engine_ids::MYSQL, mysql::recipe_catalog),
            #[cfg(feature = "sqlite")]
            (engine_ids::SQLITE, sqlite::recipes::declarations),
        ];
        for (engine, catalog) in catalogs {
            assert_eq!(registration(engine.clone()).unwrap().telemetry_recipes(), catalog(), "{engine:?}");
        }
    }

    #[cfg(feature = "collector")]
    fn profile_selectors(engine: &EngineId) -> Vec<culprit_core::telemetry::RecipeSelector> {
        match engine.as_str() {
            #[cfg(feature = "clickhouse")]
            "clickhouse" => clickhouse::recipes::telemetry_profile_selectors(),
            #[cfg(feature = "postgres")]
            "postgres" => postgres::recipes::profile_selectors(),
            #[cfg(feature = "mssql")]
            "mssql" => mssql::recipes::profile_selectors(),
            #[cfg(feature = "mysql")]
            "mysql" => mysql::profile_selectors(),
            _ => vec![],
        }
    }

    #[cfg(feature = "collector")]
    fn scheduled(selector: &culprit_core::telemetry::RecipeSelector) -> culprit_core::telemetry::CollectionSelection {
        use culprit_core::telemetry::{CollectionSelection, RecipeSelector, TelemetryCollection};
        let (from, until) = ("2026-01-01T00:00:00Z".to_owned(), "2026-01-01T00:10:00Z".to_owned());
        let RecipeSelector::Collection(collection) = selector else { panic!("no schedule asks a focused question") };
        match collection {
            TelemetryCollection::Activity => CollectionSelection::plain_activity(),
            TelemetryCollection::Snapshot(dataset) => CollectionSelection::plain_snapshot(*dataset),
            TelemetryCollection::QueryHistory => CollectionSelection::QueryHistory { from, until },
            TelemetryCollection::ResourceHistory => CollectionSelection::ResourceHistory { from, until },
            TelemetryCollection::DeadlockHistory => CollectionSelection::DeadlockHistory { from, until },
            other => panic!("the default schedule doesn't collect {other:?}"),
        }
    }

    /// The default schedule enrolls each baseline read that has a profile route and a built-in policy.
    #[cfg(feature = "collector")]
    #[test]
    fn every_read_that_the_default_schedule_enrolls_opens_with_its_builtin_policy() {
        use culprit_core::telemetry::{CollectionRequest, RecipeAdmission};
        use culprit_model::identity::{NativeIdentity, SharedResourceIdentity};
        use culprit_protocol::{CollectionBudget, CollectionSubject, RecipePurpose, recipes::RecipeSubject};
        for owner in culprit_portable_roster::builtin_roster().engines() {
            let engine = owner.id();
            let registration = registration(engine.clone()).unwrap();
            let mut opened = Vec::new();
            for recipe in registration.telemetry_recipes() {
                if recipe.purpose != RecipePurpose::Baseline || !registration.supports_profile_source(&recipe.selector)
                {
                    continue;
                }
                let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else { continue };
                let provider = registration
                    .open(&ConnectionSpec {
                        engine: Some(engine.clone()),
                        host: "fixture.invalid".into(),
                        database: Some("shop".into()),
                        user: Some("reader".into()),
                        ..Default::default()
                    })
                    .unwrap();
                for subject in &recipe.subjects {
                    let request = CollectionRequest {
                        subject: match subject {
                            RecipeSubject::Database => CollectionSubject::Database,
                            RecipeSubject::Shared(kind) => CollectionSubject::Shared {
                                resource: SharedResourceIdentity {
                                    engine: engine.clone(),
                                    kind: *kind,
                                    namespace: NativeIdentity::new("fixture-network"),
                                    native: NativeIdentity::new("fixture-instance"),
                                },
                            },
                        },
                        selection: scheduled(&recipe.selector),
                        budget: CollectionBudget::default().intersection(&recipe.budget),
                    };
                    let route = culprit_model::plan::digest(b"saved route");
                    let budget = request.budget.clone();
                    let profile =
                        crate::SourceProfileAdmission::for_builtin(route, *policy.clone(), None, budget, || true)
                            .unwrap();
                    let source = registration
                        .profile_source(provider.as_ref(), &request, &profile)
                        .unwrap_or_else(|error| panic!("{} is scheduled but never collected: {error}", recipe.id));
                    assert_eq!(source.query_count(), 0, "{}", recipe.id);
                }
                if !opened.contains(&recipe.selector) {
                    opened.push(recipe.selector.clone());
                }
            }
            let missing: Vec<_> =
                profile_selectors(&engine).into_iter().filter(|selector| !opened.contains(selector)).collect();
            assert!(missing.is_empty(), "{engine} promises a profile route without a built-in policy: {missing:?}");
        }
    }

    /// Each scheduled read has a row limit of its own. These need more than the 500 rows of a request that names none.
    #[cfg(feature = "collector")]
    #[test]
    fn scheduled_reads_that_may_take_more_than_500_rows() {
        use culprit_core::telemetry::RecipeAdmission;
        use culprit_protocol::{CollectionBudget, RecipePurpose};
        let mut larger = Vec::new();
        for owner in culprit_portable_roster::builtin_roster().engines() {
            let registration = registration(owner.id().clone()).unwrap();
            for recipe in registration.telemetry_recipes() {
                let scheduled = recipe.purpose == RecipePurpose::Baseline
                    && !matches!(recipe.admission, RecipeAdmission::Unqualified);
                let rows = CollectionBudget::for_monitoring().intersection(&recipe.budget).max_snapshot_rows;
                if scheduled && rows > CollectionBudget::default().max_snapshot_rows {
                    larger.push((recipe.id.clone(), rows));
                }
            }
        }
        assert_eq!(larger, [("postgres.statement-counters".to_owned(), 5_000)]);
    }

    #[cfg(feature = "collector")]
    #[test]
    fn baseline_profile_intake_names_only_provider_owned_guarded_routes_without_approving_costs() {
        use culprit_core::telemetry::*;
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            let engine = owner.id();
            let Ok(registration) = registration(engine.clone()) else {
                continue;
            };
            let profiles = profile_selectors(&engine);
            for recipe in registration.telemetry_recipes() {
                assert!(!matches!(recipe.admission, RecipeAdmission::Measured(_)));
                assert_eq!(registration.supports_profile_source(&recipe.selector), profiles.contains(&recipe.selector));
            }
        }
    }

    #[test]
    fn unresolved_forwarding_never_falls_back_to_a_direct_builtin_provider() {
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            let engine = owner.id();
            let spec = ConnectionSpec {
                engine: Some(engine.clone()),
                host: "db.example.com".into(),
                database: Some("shop".into()),
                user: Some("reader".into()),
                ssh: Some(culprit_protocol::connection::SshConfig {
                    destination: "bastion".into(),
                    port: None,
                    identity_file: None,
                }),
                ..Default::default()
            };
            assert!(provider(&spec).is_err(), "{engine:?} ignored an unresolved SSH route");
        }
    }

    // Each engine's sources are one list anyone can read (`culprit sources`): every engine this build serves has one,
    // and a source's name, which its notes carry, says which one it was.
    #[test]
    fn every_engine_declares_its_sources_once() {
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            let engine = owner.id();
            let list = sources(engine.clone());
            if list.is_empty() {
                let spec = ConnectionSpec {
                    engine: Some(engine.clone()),
                    host: "fixture.invalid".into(),
                    ..Default::default()
                };
                let error = provider(&spec).err().expect("a registered provider must declare its native sources");
                assert_eq!(error.code, ErrorCode::Unsupported, "{engine:?} lacks sources for a selectable provider");
                continue;
            }
            let mut names: Vec<&str> = list.iter().map(|s| s.name).collect();
            names.sort();
            let before = names.len();
            names.dedup();
            assert_eq!(names.len(), before, "{engine:?} names two sources the same");
        }
    }

    // What a person reads, word for word: its messages come from locales/en.json.
    #[test]
    fn a_spec_without_an_engine_says_how_to_name_one_in_english() {
        let Err(e) = provider(&ConnectionSpec::default()) else { panic!("no engine, no provider") };
        assert_eq!(e.message, "Can't tell which database engine this is");
        assert_eq!(e.hint.as_deref(), Some("Use a postgres://, mssql://, mysql:// or sqlite:// URL, or pass --engine"));
    }
}

#[cfg(all(test, feature = "postgres", feature = "collector"))]
mod builtin_safety_tests {
    use culprit_model::plan::digest;
    use culprit_protocol::CollectionSubject;
    use culprit_protocol::RecipePurpose;

    use super::*;
    use crate::SourceProfileAdmission;
    use culprit_core::telemetry::*;
    #[test]
    fn selected_registration_admits_only_declared_builtin_readers_and_rejects_forged_policies() {
        let registration = postgres_registration().unwrap();
        for recipe in registration
            .telemetry_recipes()
            .iter()
            .filter(|recipe| matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)))
        {
            let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else { unreachable!() };
            assert!(registration.verify_builtin_safety(policy).unwrap());
            let mut forged = policy.as_ref().clone();
            forged.templates_sha256 = digest(b"not-the-selected-reader");
            assert!(!registration.verify_builtin_safety(&forged).unwrap());
            if recipe.purpose == RecipePurpose::Baseline {
                let request = CollectionRequest {
                    subject: CollectionSubject::Database,
                    selection: match &recipe.selector {
                        RecipeSelector::Collection(TelemetryCollection::Activity) => {
                            CollectionSelection::plain_activity()
                        }
                        RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset)) => {
                            CollectionSelection::plain_snapshot(*dataset)
                        }
                        _ => panic!("baseline safety must retain its declared collection selector"),
                    },
                    budget: recipe.budget.clone(),
                };
                let profile = SourceProfileAdmission::for_builtin(
                    digest(b"saved-native-route"),
                    policy.as_ref().clone(),
                    None,
                    request.budget.clone(),
                    || true,
                )
                .unwrap();
                assert!(profile.qualification().is_none());
                registration.validate_profile(&request, &profile).unwrap();
                let untrusted = ProviderRegistration::new(
                    registration.engine().clone(),
                    Arc::new(|_, _| panic!("listing/admission never opens a factory")),
                    crate::ProviderConstructionPolicy::DeferredNativeWork,
                    registration.telemetry_recipes().to_vec(),
                )
                .unwrap();
                assert!(!untrusted.verify_builtin_safety(policy).unwrap());
                assert!(untrusted.validate_profile(&request, &profile).is_err());
            }
        }
        #[cfg(feature = "mssql")]
        {
            let mssql = mssql_registration().unwrap();
            let mut admitted = mssql
                .telemetry_recipes()
                .iter()
                .filter(|recipe| matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)))
                .map(|recipe| {
                    let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else { unreachable!() };
                    assert!(mssql.verify_builtin_safety(policy).unwrap());
                    let mut forged = policy.as_ref().clone();
                    forged.templates_sha256 = digest(b"foreign-mssql-reader");
                    assert!(!mssql.verify_builtin_safety(&forged).unwrap());
                    recipe.id.as_str()
                })
                .collect::<Vec<_>>();
            admitted.sort_unstable();
            assert_eq!(admitted, mssql::builtin_safety::BUILTIN_SAFETY_IDS);
        }
    }
}

#[cfg(all(test, feature = "mysql", feature = "collector"))]
mod mysql_safety_tests {
    use culprit_model::plan::digest;
    use culprit_portable_roster::engine_ids;
    use culprit_protocol::{CollectionSubject, connection::ConnectionSpec};

    use super::*;
    use crate::SourceProfileAdmission;
    use culprit_core::telemetry::*;
    #[test]
    fn trusted_mysql_registration_admits_baseline_safety_without_factory_work_or_measured_cost() {
        let registration = mysql_registration().unwrap();
        let recipes = registration.telemetry_recipes();
        let activity = recipes.iter().find(|recipe| recipe.id == "mysql.activity").unwrap();
        let RecipeAdmission::BuiltinSafety(policy) = &activity.admission else { panic!() };
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_activity(),
            budget: activity.budget.clone(),
        };
        let profile = SourceProfileAdmission::for_builtin(
            digest(b"saved mysql native route"),
            policy.as_ref().clone(),
            None,
            request.budget.clone(),
            || true,
        )
        .unwrap();
        assert!(profile.qualification().is_none());
        registration.validate_profile(&request, &profile).unwrap();
        let provider = culprit_mysql_provider::MysqlProvider::new(&ConnectionSpec {
            engine: Some(engine_ids::MYSQL),
            host: "fixture.invalid".into(),
            database: Some("shop".into()),
            user: Some("reader".into()),
            ..Default::default()
        })
        .unwrap();
        let source = registration.profile_source(&mysql::MysqlBinding(provider), &request, &profile).unwrap();
        assert_eq!(source.query_count(), 0, "profile construction must not open native work");
        for recipe in recipes.iter().filter(|recipe| matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_))) {
            let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else { panic!() };
            assert!(registration.verify_builtin_safety(policy).unwrap());
            let mut foreign = policy.as_ref().clone();
            foreign.templates_sha256 = digest(b"foreign-reader");
            assert!(!registration.verify_builtin_safety(&foreign).unwrap());
        }
        let mut admitted = recipes
            .iter()
            .filter(|recipe| matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)))
            .map(|recipe| recipe.id.as_str())
            .collect::<Vec<_>>();
        admitted.sort_unstable();
        assert_eq!(
            admitted,
            [
                "mysql.activity",
                "mysql.blocking",
                "mysql.current-request-work",
                "mysql.deadlock-history",
                "mysql.metadata-lock-context",
                "mysql.settings",
            ]
        );
        let untrusted = ProviderRegistration::new(
            engine_ids::MYSQL,
            Arc::new(|_, _| panic!("metadata listing never calls a factory")),
            crate::ProviderConstructionPolicy::DeferredNativeWork,
            recipes.to_vec(),
        )
        .unwrap();
        assert!(!untrusted.verify_builtin_safety(policy).unwrap());
        assert!(untrusted.validate_profile(&request, &profile).is_err());
    }
}

#[cfg(test)]
mod driver_admission_tests {
    use culprit_model::error::Error;
    use culprit_portable_roster::engine_ids;

    use super::*;

    #[test]
    fn only_a_missing_driver_reads_the_engine_label() {
        let error = Error::invalid("controlled-registration");
        let failure = DriverSelectionError::Registration(error.clone());
        assert_eq!(failure.for_label(|| panic!("registration failure has no engine label")).message, error.message);
        let id = engine_ids::SQLITE;
        let failure = DriverSelectionError::NotInstalled(id.clone());
        assert!(matches!(
            DriverAdmissionError::from(failure),
            DriverAdmissionError::Refused(culprit_model::EngineRefusal::DriverNotInstalled { id }) if id == engine_ids::SQLITE
        ));
        assert_eq!(
            DriverSelectionError::NotInstalled(id.clone()).for_engine(&id).code,
            culprit_model::error::ErrorCode::Unsupported
        );
    }
}
