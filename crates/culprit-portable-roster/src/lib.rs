//! Compose the shipped portable owners without depending on Core or any driver.

use culprit_model::{EngineId, EngineRefusal, Roster, RosterBuildError};

mod entries;
pub use entries::engine_ids;
use entries::{BUILTIN_PROFILES, COMPARISON_ORDER};

#[cfg(all(test, feature = "all-engines"))]
mod deadlock_tests;
#[cfg(all(test, feature = "all-engines"))]
mod engine_suite;
#[cfg(all(test, feature = "all-engines"))]
mod fingerprint_tests;
#[cfg(all(test, feature = "all-engines"))]
mod roster_suite;
#[cfg(all(test, feature = "all-engines"))]
mod schema;
#[cfg(all(test, feature = "all-engines"))]
mod sql_tests;

mod plan_edit;
mod plan_entries;
mod plan_lift;
pub use culprit_model::plan::PlanRegistration;
pub use plan_entries::{AnyNativePlan, BuiltinPlan, BuiltinPlanExt, ExtendedEventsBatch, PLAN_REGISTRATIONS};
pub use plan_lift::lift_plan;

pub type PlanSample = culprit_model::plan::PlanSample<AnyNativePlan>;
#[cfg(any(not(target_arch = "wasm32"), feature = "native-profile"))]
pub type PlanView<'a> = culprit_model::engine_access::PlanView<'a, AnyNativePlan>;

/// Resolve the closed static [`culprit_model::AdviceFragmentSet`] for `engine_tag` during deserialization.
///
/// Honors any explicit roster scope installed via [`culprit_model::with_roster_advice_fragments`]
/// first; otherwise resolves built-in engine fragment tables directly from the portable roster.
pub fn advice_fragments_for_read(engine_tag: &str) -> Option<culprit_model::AdviceFragmentSet> {
    culprit_model::resolve_read_advice_fragments(engine_tag, |tag| {
        profile_for_tag(tag).map(|profile| profile.dialect().advice_fragments())
    })
}

/// All built-in engine profiles in presentation order, for syntax and driver recognition before workspace admission.
pub fn builtin_profiles() -> &'static [&'static culprit_model::Profile] {
    BUILTIN_PROFILES
}

/// Inventory coverage includes recognizable services whose database owner is
/// absent from the operation's roster. These declarations cannot admit an owner.
#[cfg(feature = "native-profile")]
pub fn inventory_services() -> impl Iterator<Item = &'static culprit_model::profile::CloudDiscovery> {
    BUILTIN_PROFILES.iter().filter_map(|profile| profile.connection.cloud_discovery)
}

/// Look up a built-in portable profile by engine ID without issuing an admission handle.
pub fn profile_for_id(id: &EngineId) -> Option<&'static culprit_model::Profile> {
    profile_for_tag(id.as_str())
}

/// Look up a built-in portable profile by engine tag without issuing an admission handle.
pub fn profile_for_tag(tag: &str) -> Option<&'static culprit_model::Profile> {
    BUILTIN_PROFILES.iter().copied().find(|profile| profile.id.as_str() == tag)
}

/// All shipped portable profiles in presentation order, regardless of installed drivers.
/// Resolve an installed engine before inspecting SQL with its grammar and read policy.
///
/// ```
/// use culprit_model::sql;
/// let engine = culprit_portable_roster::builtin_roster().require(&culprit_postgres_portable::ID).unwrap();
/// assert!(sql::reads_only_for_grammar("SELECT 1", engine));
/// assert_eq!(sql::read_only_statement_for_grammar("SELECT 1", engine).unwrap(), "SELECT 1");
/// assert!(sql::check_for_grammar("SELECT 1", engine).reads_only);
/// ```
pub fn builtin_roster() -> Roster {
    Roster::new(BUILTIN_PROFILES.iter().copied(), COMPARISON_ORDER)
        .expect("generated built-in profile registration must be valid")
}

#[derive(Debug)]
pub enum BuiltinSubsetError {
    UnknownEngine(EngineRefusal),
    InvalidRoster(RosterBuildError),
}

impl std::fmt::Display for BuiltinSubsetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownEngine(refusal) => std::fmt::Display::fmt(&culprit_model::Error::from(refusal.clone()), f),
            Self::InvalidRoster(RosterBuildError::DuplicateId(id)) => write!(f, "duplicate engine id: {id}"),
            Self::InvalidRoster(RosterBuildError::MissingProduct(id)) => {
                write!(f, "engine profile has no product: {id}")
            }
        }
    }
}

impl std::error::Error for BuiltinSubsetError {}

/// Admit only the requested built-ins, in presentation order. Comparisons keep the complete built-in order.
pub fn builtin_subset(ids: &[EngineId]) -> Result<Roster, BuiltinSubsetError> {
    let builtin = builtin_roster();
    let mut profiles = ids
        .iter()
        .map(|id| builtin.resolve(id).map(|engine| engine.spec()).map_err(BuiltinSubsetError::UnknownEngine))
        .collect::<Result<Vec<_>, _>>()?;
    profiles.sort_by_key(|profile| {
        BUILTIN_PROFILES.iter().position(|entry| entry.id == profile.id).expect("profile came from the built-in roster")
    });
    Roster::new(profiles, COMPARISON_ORDER).map_err(BuiltinSubsetError::InvalidRoster)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "all-engines")]
    use std::cmp::Ordering;

    #[test]
    fn plan_registration_ids_follow_builtin_presentation_order() {
        let roster = builtin_roster();
        assert_eq!(roster.engines().len(), PLAN_REGISTRATIONS.len());
        for (engine, registration) in roster.engines().zip(PLAN_REGISTRATIONS) {
            let from_profile = engine.plan_policy();
            let narrow = registration.policy;
            assert_eq!(registration.id, from_profile.id);
            assert_eq!(narrow.id, from_profile.id);
            assert!(std::ptr::eq(narrow.plan, from_profile.plan));
            assert!(std::ptr::eq(narrow.grammar, from_profile.grammar));
            assert!(std::ptr::eq(narrow.products, from_profile.products));
            assert_eq!(narrow.label, from_profile.label);
            assert_eq!(narrow.native_plan_extension, from_profile.native_plan_extension);
            assert_eq!(narrow.preserves_generated_index_name_case, from_profile.preserves_generated_index_name_case);
            assert_eq!(narrow.requires_sharding_for_index_catalog, from_profile.requires_sharding_for_index_catalog);
            assert_eq!(narrow.read_unit, from_profile.read_unit);
            assert_eq!(narrow.read_per_run_key, from_profile.read_per_run_key);
            assert_eq!(narrow.monitoring, from_profile.monitoring);
            assert_eq!(narrow.system_databases, from_profile.system_databases);
        }
    }

    #[cfg(feature = "all-engines")]
    #[test]
    fn disjoint_subsets_keep_the_builtin_orders() {
        let [first, second, third, ..] = PLAN_REGISTRATIONS else { panic!("at least three built-in profiles") };
        let left = builtin_subset(&[third.id.clone(), first.id.clone()]).unwrap();
        let right = builtin_subset(std::slice::from_ref(second.id)).unwrap();
        assert!(left.engines().map(|engine| engine.id()).eq([first.id.clone(), third.id.clone()]));
        assert!(right.engines().map(|engine| engine.id()).eq([second.id.clone()]));
        assert!(left.resolve(second.id).is_err());
        assert!(right.resolve(first.id).is_err());
        for rank in COMPARISON_ORDER.windows(2) {
            assert_eq!(left.compare(rank[0], rank[1]), Ordering::Less);
            assert_eq!(right.compare(rank[0], rank[1]), Ordering::Less);
        }
    }

    #[cfg(feature = "all-engines")]
    #[test]
    fn test_owned_engine_admits_its_wire_claim_in_only_its_own_roster() {
        static ID: EngineId = EngineId::from_static("test-engine");
        let shipped = builtin_roster();
        let base = shipped.engines().next().unwrap();
        let profile = Box::leak(Box::new(culprit_model::Profile { id: &ID, debug_name: "TestEngine", ..*base.spec() }));
        let other = Roster::new([&*profile], &[&ID]).unwrap();

        let decoded: EngineId = serde_json::from_str(r#""test-engine""#).unwrap();
        let owner = other.resolve(&decoded).unwrap();
        assert!(std::ptr::eq(owner.spec(), profile));
        assert_eq!(owner.id(), decoded);
        assert!(shipped.resolve(&decoded).is_err());
        assert!(other.resolve(&base.id()).is_err());
        assert!(other.admit_value(std::slice::from_ref(&decoded)).is_ok());
        assert!(shipped.admit_value(std::slice::from_ref(&decoded)).is_err());
        assert!(matches!(
            Roster::new([&*profile, &*profile], &[&ID]),
            Err(RosterBuildError::DuplicateId(id)) if id == ID
        ));
    }

    #[cfg(feature = "all-engines")]
    #[test]
    fn roster_refuses_a_profile_with_no_product() {
        static ID: EngineId = EngineId::from_static("no-product");
        let shipped = builtin_roster();
        let base = shipped.engines().next().unwrap();
        let profile = Box::leak(Box::new(culprit_model::Profile {
            id: &ID,
            debug_name: "NoProduct",
            products: &[],
            ..*base.spec()
        }));
        let server = culprit_model::ServerInfo {
            engine: ID.clone(),
            product: String::new(),
            version: String::new(),
            edition: None,
            cloud: None,
            platform: None,
            database: String::new(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: false,
            capabilities: Vec::new(),
            missing: Vec::new(),
        };
        assert!(matches!(profile.server_policy(&server), Err(EngineRefusal::InvalidSource)));
        assert!(matches!(
            Roster::new([&*profile], &[&ID]),
            Err(RosterBuildError::MissingProduct(id)) if id == ID
        ));
    }

    #[cfg(feature = "all-engines")]
    #[test]
    fn subset_rejects_duplicate_and_unknown_ids() {
        let id = PLAN_REGISTRATIONS[0].id;
        assert!(matches!(
            builtin_subset(&[id.clone(), id.clone()]),
            Err(BuiltinSubsetError::InvalidRoster(RosterBuildError::DuplicateId(_)))
        ));
        let unknown: EngineId = serde_json::from_str(r#""unlisted""#).unwrap();
        assert!(matches!(
            builtin_subset(&[unknown]),
            Err(BuiltinSubsetError::UnknownEngine(EngineRefusal::UnknownEngine { .. }))
        ));
        assert_eq!(builtin_subset(&[]).unwrap().engines().len(), 0);
    }

    #[cfg(feature = "all-engines")]
    #[test]
    fn builtin_profiles_pin_monitoring_markers_and_prefixes() {
        let roster = builtin_roster();
        use culprit_model::MonitoringProfile;
        let common = MonitoringProfile::PORTABLE;
        assert_eq!(common.schemas, ["information_schema"]);
        assert_eq!(
            common.bookkeeping_tables,
            ["__efmigrationshistory", "schema_migrations", "ar_internal_metadata", "django_migrations"]
        );
        let family = MonitoringProfile {
            schemas: &["information_schema", "pg_catalog"],
            relation_prefixes: &["pg_stat_"],
            relations: &[
                "pg_class",
                "pg_attribute",
                "pg_namespace",
                "pg_index",
                "pg_constraint",
                "pg_type",
                "pg_proc",
                "pg_database",
                "pg_settings",
                "pg_roles",
                "pg_extension",
            ],
            functions: &["pg_options_to_table", "pg_stat_reset", "pg_stat_statements_reset"],
            ..common
        };
        let expected = [
            (
                "mssql",
                MonitoringProfile {
                    schemas: &["information_schema", "sys"],
                    relation_prefixes: &["query_store_"],
                    ..common
                },
            ),
            ("postgres", family),
            ("yugabyte", family),
            (
                "mysql",
                MonitoringProfile { schemas: &["information_schema", "performance_schema", "mysql", "sys"], ..common },
            ),
            (
                "sqlite",
                MonitoringProfile {
                    schemas: &[],
                    relations: &["sqlite_master", "sqlite_schema", "sqlite_temp_master"],
                    relation_prefixes: &["pragma_"],
                    statement_keywords: &["pragma"],
                    functions: &["sqlite_version"],
                    ..common
                },
            ),
            ("clickhouse", common),
        ];
        assert_eq!(roster.engines().len(), expected.len());
        for (id, policy) in expected {
            let engine = roster.require(&EngineId::from_static(id)).unwrap();
            assert_eq!(engine.spec().monitoring(), policy, "{id} profile");
            assert_eq!(engine.plan_policy().monitoring, policy, "{id} plan");
            for markers in [
                policy.schemas,
                policy.relations,
                policy.relation_prefixes,
                policy.bookkeeping_tables,
                policy.statement_keywords,
                policy.functions,
            ] {
                for marker in markers {
                    assert!(!marker.is_empty(), "{id} empty marker");
                    assert_eq!(*marker, marker.to_ascii_lowercase(), "{id} marker must be lowercase: {marker}");
                }
            }
        }
    }

    #[cfg(feature = "all-engines")]
    #[test]
    fn native_quoting_and_only_complete_relations_can_exclude_application_work() {
        let roster = builtin_roster();
        for (id, statement, expected) in [
            ("mssql", "SELECT x FROM [sys].[dm_exec_requests] WHERE y=1", true),
            ("mssql", "SELECT x FROM [sys.objects]", false),
            ("mssql", "SELECT x FROM [system].[dm_exec_requests]", false),
            ("mssql", "SELECT x FROM query_store_query", true),
            ("mssql", "SELECT 'query_store_query' AS q FROM users", false),
            ("mssql", "SELECT * FROM sys.objects UNION SELECT * FROM sys.columns", true),
            ("mssql", "SELECT * FROM sys.objects, orders", false),
            ("mysql", "SELECT * FROM `performance_schema` . `events`", true),
            ("mysql", "SELECT * FROM mysql.orders INNER JOIN users u ON true", false),
            ("mysql", "SELECT * FROM sys.objects /* unfinished", false),
            ("mysql", "SELECT * FROM `mysql.orders`", false),
            ("postgres", "SELECT * FROM PG_CLASS", true),
            ("postgres", r#"SELECT * FROM "pg_class""#, true),
            ("postgres", r#"SELECT * FROM "PG_CLASS""#, false),
            ("postgres", "SELECT * FROM pg_catalog.pg_class WHERE x IN (SELECT id FROM users)", false),
            (
                "yugabyte",
                "SELECT * FROM pg_class c LEFT JOIN LATERAL pg_options_to_table(c.reloptions) o ON true",
                true,
            ),
            ("sqlite", "SELECT sqlite_version()", true),
            ("sqlite", "SELECT sqlite_version() FROM users", false),
            ("sqlite", "SELECT * FROM pragma_table_info('test')", true),
            ("sqlite", "pragma table_info('users'); SELECT * FROM users", false),
            ("postgres", "SELECT * FROM public.schema_migrations", true),
            ("postgres", "SELECT * FROM app_schema_migrations", false),
            ("clickhouse", "SELECT * FROM pg_class", false),
        ] {
            let owner = roster.require(&EngineId::from_static(id)).unwrap();
            assert_eq!(owner.spec().is_monitoring_text(statement), expected, "{id} {statement}");
            assert_eq!(owner.plan_policy().is_monitoring_text(statement), expected, "{id} {statement}");
        }
    }

    #[cfg(feature = "all-engines")]
    #[test]
    fn supports_auth_kind_rejects_invalid_slugs_and_decides_builtin_kinds_before_custom() {
        use culprit_model::profile::{ConnectValues, ConnectionAuthentication, ConnectionDisplay, ConnectionProfile};

        static AUTH: ConnectionAuthentication = ConnectionAuthentication {
            password_supported: false,
            none_supported: false,
            aws_iam_token_supported: false,
            aws_iam_token_refusal: None,
            aws_iam_connection_refusal: None,
            entra_resource: None,
            entra_username_from_token: false,
            custom_auth_kinds: &[
                "valid-idp",
                "Password",
                " password",
                "password ",
                "bad_slug",
                "bad:slug",
                "VALID-IDP",
                "valid--idp",
                "-leading",
                "trailing-",
                "",
                "password",
                "none",
                "aws-iam",
                "entra",
            ],
        };

        let make_connection = |authentication: Option<&'static ConnectionAuthentication>,
                               base: &'static ConnectionProfile|
         -> &'static ConnectionProfile {
            Box::leak(Box::new(ConnectionProfile {
                display: ConnectionDisplay::STANDARD,
                connection_security: None,
                connect: ConnectValues { choice: "test", file: None, ssh: false, example: "", accepts: "" },
                authentication,
                ..*base
            }))
        };

        let base = builtin_roster().engines().next().unwrap().spec();
        let profile = culprit_model::Profile { connection: make_connection(Some(&AUTH), base.connection), ..*base };

        assert!(profile.supports_auth_kind("valid-idp"));

        for invalid in [
            "Password",
            " password",
            "password ",
            "bad_slug",
            "bad:slug",
            "VALID-IDP",
            " valid-idp",
            "valid-idp ",
            "valid--idp",
            "-leading",
            "trailing-",
            "",
            "password\n",
            "password\0",
        ] {
            assert!(!profile.supports_auth_kind(invalid), "must reject invalid auth slug {invalid:?}");
        }

        for builtin in ["password", "none", "aws-iam", "entra"] {
            assert!(
                !profile.supports_auth_kind(builtin),
                "built-in auth kind {builtin:?} must be decided before custom_auth_kinds"
            );
        }

        let no_auth_profile = culprit_model::Profile { connection: make_connection(None, base.connection), ..*base };
        assert!(!no_auth_profile.supports_auth_kind("valid-idp"));
        assert!(!no_auth_profile.supports_auth_kind("password"));
    }

    #[cfg(feature = "all-engines")]
    #[test]
    fn builtin_profiles_custom_auth_kinds_are_valid_non_builtin_slugs() {
        use culprit_model::AuthKind;

        for engine in builtin_roster().engines() {
            let Some(policy) = engine.spec().connection.authentication else {
                continue;
            };
            for &kind in policy.custom_auth_kinds {
                let parsed = AuthKind::parse(kind).unwrap_or_else(|error| {
                    panic!("engine {} declares invalid custom auth kind {kind:?}: {error}", engine.id())
                });
                assert!(
                    parsed != AuthKind::PASSWORD
                        && parsed != AuthKind::NONE
                        && parsed != AuthKind::AWS_IAM
                        && parsed != AuthKind::ENTRA,
                    "engine {} must not list built-in auth kind {kind:?} in custom_auth_kinds",
                    engine.id()
                );
            }
        }
    }
}
