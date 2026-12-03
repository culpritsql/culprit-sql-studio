//! Admit engine ownership carried by Rust fields and explicitly classified native formats.
use std::fmt;

use culprit_model::engine_owners::OwnerClaims;

use super::{EngineRefusal, Roster};
use crate::{EngineId, EngineOwners, OwnerVisitor, OwnerWalkError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueAdmissionError {
    Refused(EngineRefusal),
    InvalidValue,
    DepthLimit,
}

impl fmt::Display for ValueAdmissionError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => write!(out, "{refusal:?}"),
            Self::InvalidValue => out.write_str("missing or incompatible native owner context"),
            Self::DepthLimit => out.write_str("engine admission depth limit exceeded"),
        }
    }
}

impl std::error::Error for ValueAdmissionError {}

impl From<ValueAdmissionError> for EngineRefusal {
    fn from(error: ValueAdmissionError) -> Self {
        match error {
            ValueAdmissionError::Refused(refusal) => refusal,
            ValueAdmissionError::InvalidValue => Self::InvalidSource,
            ValueAdmissionError::DepthLimit => Self::DepthLimit,
        }
    }
}

impl From<ValueAdmissionError> for crate::Error {
    fn from(error: ValueAdmissionError) -> Self {
        EngineRefusal::from(error).into()
    }
}

pub(super) fn admit<T: EngineOwners<EngineId> + ?Sized>(roster: &Roster, value: &T) -> Result<(), ValueAdmissionError> {
    admit_claims(collect_claims(value)?, |id| roster.resolve(id).map(|_| ()))
}

pub(in crate::engines) fn collect_claims(
    value: &(impl EngineOwners<EngineId> + ?Sized),
) -> Result<OwnerClaims<EngineId>, ValueAdmissionError> {
    // EngineId is a closed enum, so the first-occurrence list is bounded by the number of engines.
    OwnerVisitor::collect(value).map_err(|error| match error {
        OwnerWalkError::Refused | OwnerWalkError::InvalidContext | OwnerWalkError::ClaimLimit => {
            ValueAdmissionError::InvalidValue
        }
        OwnerWalkError::DepthLimit => ValueAdmissionError::DepthLimit,
    })
}

pub(in crate::engines) fn admit_claims(
    claims: OwnerClaims<EngineId>,
    mut require: impl FnMut(&EngineId) -> super::ResolveResult<()>,
) -> Result<(), ValueAdmissionError> {
    claims.admit(|id| require(id).map_err(ValueAdmissionError::Refused), || ValueAdmissionError::InvalidValue)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{Engine, EngineOwners, OwnerVisitor, OwnerWalkResult, engines::builtin_roster};

    fn sqlite_only() -> Roster {
        Roster::new([Engine::Sqlite]).unwrap()
    }

    fn refused(roster: &Roster, engine: Engine) -> ValueAdmissionError {
        ValueAdmissionError::Refused(roster.resolve(&engine).unwrap_err())
    }

    #[test]
    fn the_id_leaf_preserves_the_public_refusal_for_each_id() {
        let roster = crate::builtin_roster();
        let empty = Roster::new([]).unwrap();
        for id in roster.engines().map(crate::ResolvedEngine::id) {
            assert_eq!(empty.admit_value(&id), Err(refused(&empty, id)));
        }
    }

    #[test]
    fn text_and_unrelated_enum_variants_are_not_engine_ids() {
        mod unrelated {
            #[derive(crate::EngineOwners, serde::Serialize)]
            #[serde(rename_all = "lowercase")]
            pub enum Engine {
                Region,
            }
        }
        #[derive(crate::EngineOwners, serde::Serialize)]
        struct Reply {
            engine: String,
            label: unrelated::Engine,
        }
        let roster = sqlite_only();
        assert_eq!(roster.admit_value("mysql"), Ok(()));
        assert_eq!(roster.admit_value(&BTreeMap::from([("mysql", Engine::Sqlite)])), Ok(()));
        assert_eq!(roster.admit_value(&Reply { engine: "mysql".into(), label: unrelated::Engine::Region }), Ok(()));
    }

    #[test]
    fn compound_values_walk_in_field_order_including_map_keys_and_skipped_fields() {
        #[derive(crate::EngineOwners, serde::Serialize)]
        struct Newtype(Engine);
        #[derive(crate::EngineOwners, serde::Serialize)]
        struct TupleStruct(Engine, Engine);
        #[derive(crate::EngineOwners, serde::Serialize)]
        enum Child {
            Newtype(Engine),
            Tuple(Engine, Engine),
            Struct { engine: Engine },
        }
        #[derive(crate::EngineOwners, serde::Serialize)]
        struct Flat {
            owner: Option<Engine>,
            #[serde(skip_serializing_if = "Option::is_none")]
            absent: Option<Engine>,
            #[serde(skip)]
            _internal: Engine,
        }
        #[derive(crate::EngineOwners, serde::Serialize)]
        struct Reply {
            #[serde(flatten)]
            flat: Flat,
            owners: BTreeMap<Engine, Vec<Child>>,
        }
        use Engine::{Clickhouse, Mssql, Mysql, Postgres, Sqlite, Yugabyte};
        let reply = Reply {
            flat: Flat { owner: Some(Sqlite), absent: None, _internal: Mysql },
            owners: BTreeMap::from([(
                Yugabyte,
                vec![Child::Newtype(Mssql), Child::Tuple(Mysql, Clickhouse), Child::Struct { engine: Postgres }],
            )]),
        };
        let input = (Newtype(Mssql), TupleStruct(Sqlite, Postgres), reply);
        let mut observed = Vec::new();
        OwnerVisitor::walk(&input, &mut |id| {
            observed.push(*id);
            true
        })
        .unwrap();
        assert_eq!(observed, [Mssql, Sqlite, Postgres, Mysql, Yugabyte, Clickhouse]);
        let roster = sqlite_only();
        assert_eq!(roster.admit_value(&input), Err(refused(&roster, Mssql)));
        assert_eq!(roster.admit_value(&BTreeMap::from([(Mysql, Postgres)])), Err(refused(&roster, Mysql)));
        assert_eq!(
            roster.admit_value(&Flat { owner: None, absent: None, _internal: Mysql }),
            Err(refused(&roster, Mysql))
        );
    }

    #[test]
    fn a_manual_visitor_cannot_swallow_the_first_refusal() {
        struct Claims;
        impl EngineOwners<EngineId> for Claims {
            fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
                let _ = visitor.claim(&Engine::Mysql);
                let _ = visitor.claim(&Engine::Mssql);
                Ok(())
            }
        }

        let roster = sqlite_only();
        assert_eq!(roster.admit_value(&Claims), Err(refused(&roster, Engine::Mysql)));
    }

    #[cfg(feature = "telemetry")]
    mod fixtures {
        use super::*;
        use crate::{
            BaselinePurpose, BaselineReference, PlanHistory, PlanHistoryKind, Report, ResolvedSnapshot, ScanReference,
            Snapshot,
        };
        use serde::de::DeserializeOwned;

        macro_rules! fixture {
            ($file:literal) => {
                include_str!(concat!("../../../../../fixtures/", $file, ".json"))
            };
        }

        fn measure<T: DeserializeOwned + EngineOwners<EngineId>>(roster: &Roster, name: &str, input: &str) {
            let value: T = serde_json::from_str(input).unwrap();
            assert_eq!(roster.admit_value(&value), Ok(()), "{name}");
            let mut ids = 0;
            OwnerVisitor::walk(&value, &mut |_| {
                ids += 1;
                true
            })
            .unwrap();
            assert!(ids > 0, "{name} contains no recognized engine ids");
            println!("{name}: {ids}");
        }

        fn set_plan_depth(plan: &mut crate::Plan, depth: usize) {
            plan.root.children.clear();
            let leaf = plan.root.clone();
            let mut node = leaf.clone();
            for _ in 1..depth {
                let mut parent = leaf.clone();
                parent.children.push(node);
                node = parent;
            }
            plan.root = node;
            assert_eq!(plan.depth(), depth);
        }

        fn fixture_plan(input: &str) -> crate::Plan {
            let snapshot: Snapshot = serde_json::from_str(input).unwrap();
            snapshot.workload.unwrap().queries.into_iter().find_map(|query| query.plan).unwrap()
        }

        #[test]
        fn every_demo_snapshot_and_report_passes_the_full_roster() {
            let roster = builtin_roster();
            macro_rules! demos {
                ($type:ty, $($file:literal),+ $(,)?) => {
                    $(measure::<$type>(&roster, concat!($file, ".json"), fixture!($file));)+
                };
            }
            demos!(
                Snapshot,
                "clickhouse-demo",
                "mssql-demo",
                "mysql-demo",
                "postgres-demo",
                "sqlite-demo",
                "yugabyte-demo"
            );
            demos!(
                Report,
                "mariadb-demo.report",
                "mssql-demo-staging.report",
                "mssql-demo.report",
                "mysql-demo.report",
                "pg-demo.report",
                "sqlite-demo.report",
                "timescale-demo.report",
                "yugabyte-demo.report"
            );
        }

        #[test]
        fn demo_snapshot_refusal_matches_the_existing_constructor() {
            let roster = sqlite_only();
            let snapshot: Snapshot = serde_json::from_str(fixture!("mssql-demo")).unwrap();
            let expected = ResolvedSnapshot::resolve(&snapshot, &roster).err().unwrap();
            let actual = roster.admit_value(&snapshot).unwrap_err();
            assert_eq!(actual, ValueAdmissionError::Refused(expected.clone()));
            let existing =
                crate::Error::invalid(crate::message!("engine.connection.unknown_engine")).with_hint("mssql");
            let rendered = |error| serde_json::to_value(error).unwrap();
            assert_eq!(rendered(crate::Error::from(expected)), rendered(existing.clone()));
            assert_eq!(rendered(crate::Error::from(actual)), rendered(existing));
        }

        #[test]
        fn postgres_fact_refuses_on_its_own_and_in_sqlite_evidence() {
            use crate::{
                Observation, ObservationBody,
                facts::{EngineFact, PostgresFact},
                operations::FreezeAge,
            };

            let observation = Observation::database(
                "multixacts",
                ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(FreezeAge {
                    subject: "app".into(),
                    age: 1000.0,
                    freeze_max_age: Some(400_000_000.0),
                }))),
            );
            let roster = sqlite_only();
            let refusal = roster.resolve(&Engine::Postgres).unwrap_err();
            assert_eq!(roster.admit_value(&observation), Err(ValueAdmissionError::Refused(refusal.clone())));

            let mut snapshot: Snapshot = serde_json::from_str(fixture!("sqlite-demo")).unwrap();
            snapshot.observations.push(observation.clone());
            assert_eq!(ResolvedSnapshot::resolve(&snapshot, &roster).err(), Some(refusal.clone()));

            let mut report: Report = serde_json::from_str(fixture!("sqlite-demo.report")).unwrap();
            report.snapshot.observations.push(observation);
            assert_eq!(crate::ResolvedReport::resolve(&report, &roster).err(), Some(refusal));
        }

        #[test]
        fn native_dataset_tags_claim_their_engine_instead_of_their_names() {
            use crate::telemetry::{PostgresDataset, SnapshotDataset};

            let dataset = SnapshotDataset::Postgres(PostgresDataset::TransactionMetadata);
            let roster = sqlite_only();
            assert_eq!(roster.admit_value(&dataset), Err(refused(&roster, Engine::Postgres)));
            assert_eq!(roster.admit_value(&SnapshotDataset::Tables), Ok(()));
            assert_eq!(Roster::new([Engine::Postgres]).unwrap().admit_value(&dataset), Ok(()));
        }

        #[test]
        fn postgres_session_format_requires_its_own_records_compatible_owner() {
            use crate::telemetry::{PostgresSessionContext, SessionNativeContext};

            #[derive(crate::EngineOwners)]
            #[engine_owners(owner = Self::record_owner)]
            struct Record {
                owner: EngineId,
                context: SessionNativeContext,
            }
            impl Record {
                fn record_owner(&self) -> Option<EngineId> {
                    Some(self.owner)
                }
            }

            let context = SessionNativeContext::Postgres(PostgresSessionContext {
                database_oid: Some("481".into()),
                database_name: Some("shop".into()),
                backend_type: Some("client backend".into()),
            });
            let yugabyte = Roster::new([Engine::Yugabyte]).unwrap();
            assert_eq!(yugabyte.admit_value(&context), Err(ValueAdmissionError::InvalidValue));
            let bound = Record { owner: Engine::Yugabyte, context: context.clone() };
            assert_eq!(yugabyte.admit_value(&bound), Ok(()));
            let bound = Record { owner: Engine::Sqlite, context };
            assert_eq!(builtin_roster().admit_value(&bound), Err(ValueAdmissionError::InvalidValue));
        }

        #[test]
        fn saved_plan_walk_is_bounded_on_a_small_worker() {
            const CHILD: &str = "CULPRIT_OWNER_DEPTH_TEST_CHILD";
            const TEST: &str =
                "engines::roster::value_admission::tests::fixtures::saved_plan_walk_is_bounded_on_a_small_worker";
            if std::env::var_os(CHILD).is_none() {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST, "--nocapture"])
                    .env(CHILD, "1")
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
                assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
                return;
            }

            let mut report: Report = serde_json::from_str(fixture!("sqlite-demo.report")).unwrap();
            let mut at_limit = report.snapshot.queries().iter().find_map(|query| query.plan.clone()).unwrap();
            set_plan_depth(&mut at_limit, crate::plan::MAX_PLAN_DEPTH);
            let mut too_deep = at_limit.clone();
            set_plan_depth(&mut too_deep, usize::from(culprit_model::engine_owners::MAX_OWNER_DEPTH) + 32);
            let mut input = report.snapshot.clone();
            input.workload.as_mut().unwrap().queries[0].plan = Some(at_limit.clone());
            report.evidence = Some(crate::ReportEvidence {
                input: Box::new(input.clone()),
                collected: Some(Box::new(input)),
                recorded_changes: Vec::new(),
            });

            let roster = sqlite_only();
            std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .stack_size(256 * 1024)
                    .spawn_scoped(scope, || {
                        assert_eq!(roster.admit_value(&at_limit), Ok(()));
                        assert_eq!(roster.admit_value(&report), Ok(()));
                        assert_eq!(roster.admit_value(&too_deep), Err(ValueAdmissionError::DepthLimit));
                    })
                    .unwrap()
                    .join()
                    .unwrap();
            });

            report.snapshot.workload.as_mut().unwrap().queries[0].plan = Some(too_deep);
            assert_eq!(roster.admit_value(&report), Err(ValueAdmissionError::DepthLimit));
            assert_eq!(ResolvedSnapshot::resolve(&report.snapshot, &roster).err(), Some(EngineRefusal::DepthLimit));
            assert_eq!(crate::ResolvedReport::resolve(&report, &roster).err(), Some(EngineRefusal::DepthLimit));
            let open_error =
                ResolvedSnapshot::open(&report.snapshot, &roster, roster.require(&Engine::Sqlite).unwrap())
                    .err()
                    .unwrap();
            assert_eq!(
                serde_json::to_value(open_error).unwrap(),
                serde_json::to_value(crate::Error::from(EngineRefusal::InvalidSource)).unwrap()
            );

            report.snapshot.server.engine = Engine::Mysql;
            report.snapshot.identity.as_mut().unwrap().engine = Engine::Mysql;
            assert_eq!(ResolvedSnapshot::resolve(&report.snapshot, &roster).err(), Some(EngineRefusal::DepthLimit));
            assert_eq!(crate::ResolvedReport::resolve(&report, &roster).err(), Some(EngineRefusal::DepthLimit));
        }

        #[test]
        fn a_deep_plan_subtree_wins_even_with_an_earlier_excluded_claim() {
            use crate::engines::lookup_observer::observe;

            let full = builtin_roster();
            let narrow = sqlite_only();
            let other = Roster::new([Engine::Postgres]).unwrap();
            let handle = full.require(&Engine::Sqlite).unwrap();
            let mut snapshot: Snapshot = serde_json::from_str(fixture!("sqlite-demo")).unwrap();
            let queries = &mut snapshot.workload.as_mut().unwrap().queries;
            queries[0].plan = Some(fixture_plan(fixture!("mysql-demo")));
            queries[1].plan = Some(fixture_plan(fixture!("sqlite-demo")));
            assert_eq!(snapshot.queries()[0].plan.as_ref().unwrap().engine, Engine::Mysql);
            assert_eq!(snapshot.queries()[1].plan.as_ref().unwrap().engine, Engine::Sqlite);
            assert_eq!(narrow.admit_value(&snapshot), Err(refused(&narrow, Engine::Mysql)));
            assert_eq!(ResolvedSnapshot::resolve(&snapshot, &other).err(), other.resolve(&handle.id()).err());
            assert!(ResolvedSnapshot::open(&snapshot, &full, handle).is_ok());
            let public_error = serde_json::to_value(crate::Error::from(EngineRefusal::DepthLimit)).unwrap();

            for index in 0..=1 {
                let mut deep = snapshot.clone();
                let plan = deep.workload.as_mut().unwrap().queries[index].plan.as_mut().unwrap();
                set_plan_depth(plan, usize::from(culprit_model::engine_owners::MAX_OWNER_DEPTH) + 32);
                for roster in [&full, &narrow, &other] {
                    assert_eq!(observe(|| roster.admit_value(&deep)), (Err(ValueAdmissionError::DepthLimit), 0, 0));
                    assert_eq!(
                        observe(|| ResolvedSnapshot::resolve(&deep, roster).err()),
                        (Some(EngineRefusal::DepthLimit), 0, 0)
                    );
                    let (error, roster_calls, native_calls) =
                        observe(|| ResolvedSnapshot::open(&deep, roster, handle).err());
                    assert_eq!(
                        (serde_json::to_value(error.unwrap()).unwrap(), roster_calls, native_calls),
                        (public_error.clone(), 0, 0)
                    );
                }
            }
        }

        #[test]
        fn plan_views_refuse_operator_depth_before_a_lookup_or_handle_check() {
            use crate::engines::{PlanView, lookup_observer::observe_policy};

            let full = builtin_roster();
            let narrow = sqlite_only();
            let mut plan = fixture_plan(fixture!("postgres-demo"));
            let postgres = full.require(&Engine::Postgres).unwrap();
            let sqlite = narrow.require(&Engine::Sqlite).unwrap();
            assert_eq!(plan.engine, postgres.id());
            for depth in [56, 57] {
                set_plan_depth(&mut plan, depth);
                assert!(PlanView::resolve(&plan, &full).is_ok());
                assert!(PlanView::open(&plan, postgres.plan_policy()).is_ok());
                assert_eq!(PlanView::resolve(&plan, &narrow).err(), narrow.resolve(&postgres.id()).err());
            }

            set_plan_depth(&mut plan, 160);
            assert_eq!(full.admit_value(&plan), Err(ValueAdmissionError::DepthLimit));
            let public_error = serde_json::to_value(crate::Error::from(EngineRefusal::DepthLimit)).unwrap();
            for roster in [&full, &narrow] {
                assert_eq!(
                    observe_policy(|| PlanView::resolve(&plan, roster).err()),
                    (Some(EngineRefusal::DepthLimit), 0, 0, 0)
                );
            }
            for policy in [postgres.plan_policy(), sqlite.plan_policy()] {
                let (error, roster_calls, native_calls, profile_calls) =
                    observe_policy(|| PlanView::open(&plan, policy).err());
                assert_eq!(
                    (serde_json::to_value(error.unwrap()).unwrap(), roster_calls, native_calls, profile_calls),
                    (public_error.clone(), 0, 0, 0)
                );
            }
        }

        #[test]
        fn plan_views_admit_nested_claims_even_when_the_root_matches() {
            use crate::engines::PlanView;
            use crate::telemetry::{MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus};

            let mut plan = fixture_plan(fixture!("sqlite-demo"));
            let roster = sqlite_only();
            let policy = roster.require(&plan.engine).unwrap().plan_policy();
            assert!(PlanView::open(&plan, policy).is_ok());
            plan.facts_mut().current_type_schema = Some(Box::new(MssqlCurrentTypeSchema::unavailable(
                "2026-11-19T12:00:00Z".into(),
                MssqlCurrentTypeSchemaStatus::Restricted,
            )));
            let excluded = roster.resolve(&Engine::Mssql).unwrap_err();
            assert_eq!(roster.admit_value(&plan), Err(ValueAdmissionError::Refused(excluded.clone())));
            assert_eq!(PlanView::resolve(&plan, &roster).err(), Some(excluded.clone()));
            assert!(PlanView::open(&plan, policy).is_ok());
            assert!(PlanView::resolve(&plan, &builtin_roster()).is_ok());
        }

        #[test]
        fn plan_admission_checks_a_fixed_native_payload_independently_of_the_plan() {
            use crate::telemetry::{MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus};

            let snapshot: Snapshot = serde_json::from_str(fixture!("sqlite-demo")).unwrap();
            let mut plan = snapshot.queries().iter().find_map(|query| query.plan.clone()).unwrap();
            let roster = sqlite_only();
            assert_eq!(roster.admit_value(&plan), Ok(()));
            plan.facts_mut().current_type_schema = Some(Box::new(MssqlCurrentTypeSchema::unavailable(
                "2026-11-19T12:00:00Z".into(),
                MssqlCurrentTypeSchemaStatus::Restricted,
            )));
            assert_eq!(roster.admit_value(&plan), Err(refused(&roster, Engine::Mssql)));
            assert_eq!(builtin_roster().admit_value(&plan), Ok(()));
        }

        #[test]
        fn sqlite_values_refuse_each_independent_mysql_child() {
            let roster = sqlite_only();
            let expected = Err(refused(&roster, Engine::Mysql));
            let sqlite: Snapshot = serde_json::from_str(fixture!("sqlite-demo")).unwrap();
            let mysql: Snapshot = serde_json::from_str(fixture!("mysql-demo")).unwrap();
            let mysql_plan = mysql.workload.as_ref().unwrap().queries[0].plan.as_ref().unwrap();
            let mysql_baseline = BaselineReference {
                purpose: BaselinePurpose::WorkloadTrend,
                scan: ScanReference::of(&mysql),
                measurement: None,
            };
            assert_eq!(roster.admit_value(&sqlite), Ok(()));

            let mut current = sqlite.clone();
            current.workload.as_mut().unwrap().queries[0].plan = Some(mysql_plan.clone());
            assert_eq!(roster.admit_value(&current), expected, "current plan");

            let mut retained = sqlite.clone();
            retained.workload.as_mut().unwrap().queries[0].plan_history = Some(PlanHistory {
                source: Default::default(),
                kind: PlanHistoryKind::Cache,
                note: Default::default(),
                captured_plan_id: None,
                captured_plan: Some(mysql_plan.clone()),
            });
            assert_eq!(roster.admit_value(&retained), expected, "retained plan");

            let mut identified = sqlite.clone();
            identified.identity = Some(mysql.database_identity());
            assert_eq!(roster.admit_value(&identified), Err(ValueAdmissionError::InvalidValue), "snapshot identity");

            let mut historical = sqlite;
            historical.workload.as_mut().unwrap().history_inputs.push(mysql_baseline.clone());
            assert_eq!(roster.admit_value(&historical), expected, "workload history scan database");

            let mut report: Report = serde_json::from_str(fixture!("sqlite-demo.report")).unwrap();
            assert_eq!(roster.admit_value(&report), Ok(()));
            report.provenance.as_mut().unwrap().baselines.push(mysql_baseline);
            assert_eq!(roster.admit_value(&report), expected, "report provenance baseline");
        }
    }
}
