use std::collections::BTreeMap;

use culprit_model::{EngineId, EngineRefusal, Roster, ValueAdmissionError};
use culprit_model::{EngineOwners, OwnerVisitor, OwnerWalkResult};

fn sqlite_only() -> Roster {
    culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap()
}

fn refused(roster: &Roster, engine: EngineId) -> ValueAdmissionError {
    ValueAdmissionError::Refused(roster.resolve(&engine).unwrap_err())
}

#[test]
fn the_id_leaf_preserves_the_public_refusal_for_each_id() {
    let roster = culprit_portable_roster::builtin_roster();
    let empty = culprit_portable_roster::builtin_subset(&[]).unwrap();
    for id in roster.engines().map(|owner| owner.id()) {
        assert_eq!(empty.admit_value(&id), Err(refused(&empty, id.clone())));
    }
}

#[test]
fn text_and_unrelated_enum_variants_are_not_engine_ids() {
    mod unrelated {
        #[derive(culprit_model::EngineOwners, serde::Serialize)]
        #[serde(rename_all = "lowercase")]
        pub enum Engine {
            Region,
        }
    }
    #[derive(culprit_model::EngineOwners, serde::Serialize)]
    struct Reply {
        engine: String,
        label: unrelated::Engine,
    }
    let roster = sqlite_only();
    assert_eq!(roster.admit_value("mysql"), Ok(()));
    assert_eq!(roster.admit_value(&BTreeMap::from([("mysql", culprit_portable_roster::engine_ids::SQLITE)])), Ok(()));
    assert_eq!(roster.admit_value(&Reply { engine: "mysql".into(), label: unrelated::Engine::Region }), Ok(()));
}

#[test]
fn compound_values_walk_in_field_order_including_map_keys_and_skipped_fields() {
    #[derive(culprit_model::EngineOwners, serde::Serialize)]
    struct Newtype(EngineId);
    #[derive(culprit_model::EngineOwners, serde::Serialize)]
    struct TupleStruct(EngineId, EngineId);
    #[derive(culprit_model::EngineOwners, serde::Serialize)]
    enum Child {
        Newtype(EngineId),
        Tuple(EngineId, EngineId),
        Struct { engine: EngineId },
    }
    #[derive(culprit_model::EngineOwners, serde::Serialize)]
    struct Flat {
        owner: Option<EngineId>,
        #[serde(skip_serializing_if = "Option::is_none")]
        absent: Option<EngineId>,
        #[serde(skip)]
        _internal: EngineId,
    }
    #[derive(culprit_model::EngineOwners, serde::Serialize)]
    struct Reply {
        #[serde(flatten)]
        flat: Flat,
        owners: BTreeMap<EngineId, Vec<Child>>,
    }
    use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES, SQLITE, YUGABYTE};
    let reply = Reply {
        flat: Flat { owner: Some(SQLITE), absent: None, _internal: MYSQL },
        owners: BTreeMap::from([(
            YUGABYTE,
            vec![Child::Newtype(MSSQL), Child::Tuple(MYSQL, CLICKHOUSE), Child::Struct { engine: POSTGRES }],
        )]),
    };
    let input = (Newtype(MSSQL), TupleStruct(SQLITE, POSTGRES), reply);
    let mut observed = Vec::new();
    OwnerVisitor::walk(&input, &mut |id| {
        observed.push(id.clone());
        true
    })
    .unwrap();
    assert_eq!(observed, [MSSQL, SQLITE, POSTGRES, MYSQL, YUGABYTE, CLICKHOUSE]);
    let roster = sqlite_only();
    assert_eq!(roster.admit_value(&input), Err(refused(&roster, MSSQL)));
    assert_eq!(roster.admit_value(&BTreeMap::from([(MYSQL, POSTGRES)])), Err(refused(&roster, MYSQL)));
    assert_eq!(roster.admit_value(&Flat { owner: None, absent: None, _internal: MYSQL }), Err(refused(&roster, MYSQL)));
}

#[test]
fn a_manual_visitor_cannot_swallow_the_first_refusal() {
    struct Claims;
    impl EngineOwners<EngineId> for Claims {
        fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
            let _ = visitor.claim(&culprit_portable_roster::engine_ids::MYSQL);
            let _ = visitor.claim(&culprit_portable_roster::engine_ids::MSSQL);
            Ok(())
        }
    }

    let roster = sqlite_only();
    assert_eq!(roster.admit_value(&Claims), Err(refused(&roster, culprit_portable_roster::engine_ids::MYSQL)));
}

mod fixtures {
    use super::{
        EngineId, EngineOwners, EngineRefusal, OwnerVisitor, Roster, ValueAdmissionError, refused, sqlite_only,
    };
    use crate::{PlanHistory, Report, ResolvedSnapshot, SnapshotDraft as Snapshot};
    use culprit_model::{
        identity::{BaselinePurpose, BaselineReference, ScanReference},
        workload::PlanHistoryKind,
    };
    use serde::de::DeserializeOwned;

    macro_rules! fixture {
        ($file:literal) => {
            include_str!(concat!("../../../../fixtures/", $file, ".json"))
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

    fn set_plan_depth(plan: &mut culprit_portable_roster::BuiltinPlan, depth: usize) {
        let mut leaf = plan.root.clone();
        leaf.children.clear();
        let mut node = leaf.clone();
        for index in 1..depth {
            let mut parent = leaf.clone();
            parent.id = leaf.id.checked_add(index as u32).unwrap();
            parent.children.push(node);
            node = parent;
        }
        plan.replace_tree(node, &Default::default()).unwrap();
        assert_eq!(plan.depth(), depth);
    }

    fn fixture_plan(input: &str) -> culprit_portable_roster::BuiltinPlan {
        let snapshot: Snapshot = serde_json::from_str(input).unwrap();
        snapshot.workload.unwrap().queries.into_iter().find_map(|query| query.plan).unwrap()
    }

    #[test]
    fn every_demo_snapshot_and_report_passes_the_full_roster() {
        let roster = culprit_portable_roster::builtin_roster();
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
            culprit_model::error::Error::invalid(culprit_model::message!("engine.connection.unknown_engine"))
                .with_hint("mssql");
        let rendered = |error| serde_json::to_value(error).unwrap();
        assert_eq!(rendered(culprit_model::error::Error::from(expected)), rendered(existing.clone()));
        assert_eq!(rendered(culprit_model::error::Error::from(actual)), rendered(existing));
    }

    #[test]
    fn postgres_fact_refuses_on_its_own_and_in_sqlite_evidence() {
        use crate::{
            Observation, ObservationBody,
            facts::{EngineFact, PostgresFact},
        };
        use culprit_postgres_knowledge::maintenance::FreezeAge;

        let observation = Observation::database(
            "multixacts",
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(FreezeAge {
                subject: "app".into(),
                age: 1000.0,
                freeze_max_age: Some(400_000_000.0),
            }))),
        );
        let roster = sqlite_only();
        let refusal = roster.resolve(&culprit_portable_roster::engine_ids::POSTGRES).unwrap_err();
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
        use crate::telemetry::SnapshotDataset;
        use culprit_postgres_portable::capture::PostgresDataset;

        let dataset = SnapshotDataset::Postgres(PostgresDataset::TransactionMetadata);
        let roster = sqlite_only();
        assert_eq!(roster.admit_value(&dataset), Err(refused(&roster, culprit_portable_roster::engine_ids::POSTGRES)));
        assert_eq!(roster.admit_value(&SnapshotDataset::Tables), Ok(()));
        assert_eq!(
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES])
                .unwrap()
                .admit_value(&dataset),
            Ok(())
        );
    }

    #[test]
    fn postgres_session_format_requires_its_own_records_compatible_owner() {
        use crate::telemetry::{PostgresSessionContext, SessionNativeContext};

        #[derive(culprit_model::EngineOwners)]
        #[engine_owners(owner = Self::record_owner)]
        struct Record {
            owner: EngineId,
            context: SessionNativeContext,
        }
        impl Record {
            fn record_owner(&self) -> Option<EngineId> {
                Some(self.owner.clone())
            }
        }

        let context = SessionNativeContext::Postgres(PostgresSessionContext {
            database_oid: Some("481".into()),
            database_name: Some("shop".into()),
            backend_type: Some("client backend".into()),
        });
        let yugabyte =
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::YUGABYTE]).unwrap();
        assert_eq!(yugabyte.admit_value(&context), Err(ValueAdmissionError::InvalidValue));
        let bound = Record { owner: culprit_portable_roster::engine_ids::YUGABYTE, context: context.clone() };
        assert_eq!(yugabyte.admit_value(&bound), Ok(()));
        let bound = Record { owner: culprit_portable_roster::engine_ids::SQLITE, context };
        assert_eq!(
            culprit_portable_roster::builtin_roster().admit_value(&bound),
            Err(ValueAdmissionError::InvalidValue)
        );
    }

    #[test]
    #[allow(clippy::disallowed_types, reason = "test fixture spawns a child process")]
    fn saved_plan_walk_is_bounded_on_a_small_worker() {
        const CHILD: &str = "CULPRIT_OWNER_DEPTH_TEST_CHILD";
        const TEST: &str = "engines::value_admission_tests::fixtures::saved_plan_walk_is_bounded_on_a_small_worker";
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
        set_plan_depth(&mut at_limit, culprit_model::plan::MAX_PLAN_DEPTH);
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
        let open_error = ResolvedSnapshot::open(
            &report.snapshot,
            &roster,
            roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap(),
        )
        .err()
        .unwrap();
        assert_eq!(
            serde_json::to_value(open_error).unwrap(),
            serde_json::to_value(culprit_model::error::Error::from(EngineRefusal::InvalidSource)).unwrap()
        );

        report.snapshot.server.engine = culprit_portable_roster::engine_ids::MYSQL;
        report.snapshot.identity.as_mut().unwrap().engine = culprit_portable_roster::engine_ids::MYSQL;
        assert_eq!(ResolvedSnapshot::resolve(&report.snapshot, &roster).err(), Some(EngineRefusal::DepthLimit));
        assert_eq!(crate::ResolvedReport::resolve(&report, &roster).err(), Some(EngineRefusal::DepthLimit));
    }

    #[test]
    fn a_deep_plan_subtree_wins_even_with_an_earlier_excluded_claim() {
        use culprit_model::lookup_observer::observe;

        let full = culprit_portable_roster::builtin_roster();
        let narrow = sqlite_only();
        let other = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let handle = full.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
        let mut snapshot: Snapshot = serde_json::from_str(fixture!("sqlite-demo")).unwrap();
        let queries = &mut snapshot.workload.as_mut().unwrap().queries;
        queries[0].plan = Some(fixture_plan(fixture!("mysql-demo")));
        queries[1].plan = Some(fixture_plan(fixture!("sqlite-demo")));
        assert_eq!(snapshot.queries()[0].plan.as_ref().unwrap().engine, culprit_portable_roster::engine_ids::MYSQL);
        assert_eq!(snapshot.queries()[1].plan.as_ref().unwrap().engine, culprit_portable_roster::engine_ids::SQLITE);
        assert_eq!(narrow.admit_value(&snapshot), Err(refused(&narrow, culprit_portable_roster::engine_ids::MYSQL)));
        assert_eq!(ResolvedSnapshot::resolve(&snapshot, &other).err(), other.resolve(&handle.id()).err());
        assert!(ResolvedSnapshot::open(&snapshot, &full, handle).is_ok());
        let public_error = serde_json::to_value(culprit_model::error::Error::from(EngineRefusal::DepthLimit)).unwrap();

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
        use crate::engines::PlanView;
        use culprit_model::lookup_observer::observe_policy;

        let full = culprit_portable_roster::builtin_roster();
        let narrow = sqlite_only();
        let mut plan = fixture_plan(fixture!("postgres-demo"));
        let postgres = full.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let sqlite = narrow.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
        assert_eq!(plan.engine, postgres.id());
        for depth in [56, 57] {
            set_plan_depth(&mut plan, depth);
            assert!(PlanView::resolve(&plan, &full).is_ok());
            assert!(PlanView::open(&plan, postgres.plan_policy()).is_ok());
            assert_eq!(PlanView::resolve(&plan, &narrow).err(), narrow.resolve(&postgres.id()).err());
        }

        set_plan_depth(&mut plan, 160);
        assert_eq!(full.admit_value(&plan), Err(ValueAdmissionError::DepthLimit));
        let public_error = serde_json::to_value(culprit_model::error::Error::from(EngineRefusal::DepthLimit)).unwrap();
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
    fn plan_views_refuse_warnings_from_a_foreign_producer_at_construction() {
        use crate::engines::PlanView;
        let mut portable = fixture_plan(fixture!("sqlite-demo")).portable().clone();
        let sqlite = sqlite_only();
        let policy = sqlite.require(&portable.engine).unwrap().plan_policy();
        let mut plan = culprit_portable_roster::BuiltinPlan::new(portable.clone()).unwrap();
        assert!(PlanView::open(&plan, policy).is_ok());

        let bytes = plan.encode_wire().unwrap();
        let warning = culprit_model::plan::PlanWarning::MemoryGrant;
        assert!(
            plan.edit_portable(|plan| {
                plan.warnings.push(warning);
                Ok(())
            })
            .is_err()
        );
        assert_eq!(plan.encode_wire().unwrap(), bytes);

        portable.warnings.push(warning);
        assert!(culprit_portable_roster::BuiltinPlan::new(portable).is_err());
        let mut wire = serde_json::to_value(&plan).unwrap();
        wire["warnings"] = serde_json::to_value([warning]).unwrap();
        let bytes = serde_json::to_vec(&wire).unwrap();
        for roster in [&sqlite, &culprit_portable_roster::builtin_roster()] {
            assert!(culprit_portable_roster::BuiltinPlan::decode_wire(&bytes, roster, None).is_err());
        }

        let mssql = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let mut portable = crate::plan::plan_fixture(culprit_portable_roster::engine_ids::MSSQL);
        portable.warnings.push(warning);
        let plan = culprit_portable_roster::BuiltinPlan::new(portable).unwrap();
        assert!(PlanView::resolve(&plan, &mssql).is_ok());
    }

    #[test]
    fn plan_admission_checks_a_fixed_native_payload_independently_of_the_plan() {
        use culprit_mssql_portable::plan::{MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus};

        let attachment =
            culprit_portable_roster::AnyNativePlan::Mssql(Box::new(culprit_mssql_portable::plan::MssqlPlanFacts {
                current_type_schema: Some(Box::new(MssqlCurrentTypeSchema::unavailable(
                    "2026-11-19T12:00:00Z".into(),
                    MssqlCurrentTypeSchemaStatus::Restricted,
                ))),
                ..Default::default()
            }));
        let portable = crate::plan::plan_fixture(culprit_portable_roster::engine_ids::MSSQL);
        let plan = culprit_portable_roster::BuiltinPlan::from_parts(portable, Some(attachment.clone())).unwrap();
        let roster = sqlite_only();
        assert_eq!(roster.admit_value(&attachment), Err(refused(&roster, culprit_portable_roster::engine_ids::MSSQL)));
        assert_eq!(roster.admit_value(&plan), Err(refused(&roster, culprit_portable_roster::engine_ids::MSSQL)));
        assert_eq!(culprit_portable_roster::builtin_roster().admit_value(&plan), Ok(()));
        let foreign = crate::plan::plan_fixture(culprit_portable_roster::engine_ids::SQLITE);
        assert!(culprit_portable_roster::BuiltinPlan::from_parts(foreign, Some(attachment)).is_err());
    }

    #[test]
    fn current_type_schema_cannot_be_attached_to_a_postgres_plan() {
        use culprit_mssql_portable::plan::{MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus};
        use culprit_portable_roster::BuiltinPlanExt;

        let mut plan = culprit_portable_roster::BuiltinPlan::new(crate::plan::plan_fixture(
            culprit_portable_roster::engine_ids::POSTGRES,
        ))
        .unwrap();
        let original = plan.encode_wire().unwrap();
        let catalog = Box::new(MssqlCurrentTypeSchema::unavailable(
            "2026-01-01T12:00:01Z".into(),
            MssqlCurrentTypeSchemaStatus::Restricted,
        ));
        assert!(plan.set_current_type_schema(Some(catalog.clone())).is_err());
        assert_eq!(plan.encode_wire().unwrap(), original);

        let mut wire = serde_json::to_value(&plan).unwrap();
        wire["native"] = serde_json::to_value(culprit_portable_roster::AnyNativePlan::Mssql(Box::new(
            culprit_mssql_portable::plan::MssqlPlanFacts { current_type_schema: Some(catalog), ..Default::default() },
        )))
        .unwrap();
        let bytes = serde_json::to_vec(&wire).unwrap();
        let narrow = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        for roster in [&narrow, &culprit_portable_roster::builtin_roster()] {
            assert!(culprit_portable_roster::BuiltinPlan::decode_wire(&bytes, roster, None).is_err());
        }
    }

    #[test]
    fn sqlite_values_refuse_each_independent_mysql_child() {
        let roster = sqlite_only();
        let expected = Err(refused(&roster, culprit_portable_roster::engine_ids::MYSQL));
        let sqlite: Snapshot = serde_json::from_str(fixture!("sqlite-demo")).unwrap();
        let mysql: Snapshot = serde_json::from_str(fixture!("mysql-demo")).unwrap();
        let mysql_plan = mysql.workload.as_ref().unwrap().queries[0].plan.as_ref().unwrap();
        let mysql_baseline = BaselineReference {
            purpose: BaselinePurpose::WorkloadTrend,
            scan: ScanReference::from(&mysql),
            measurement: None,
            redaction_stamps: None,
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
