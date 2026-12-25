//! Portable plan facts used by Core's capture and report adapters.

mod native_admission_tests;

mod legacy_owner_tests;

mod redaction_round_trip_tests {
    use culprit_model::plan::{NodeKind, PlanIndexHint, PlanKind, PlanNode, PortablePlan};
    use culprit_model::{EngineId, PlanRelationKind, PlanRelationName, Properties, Roster, SqlIdent};
    use culprit_mssql_portable::plan::MssqlPlanFacts;
    use culprit_portable_roster::BuiltinPlan as Plan;
    use culprit_portable_roster::engine_ids as ids;
    use culprit_portable_roster::{AnyNativePlan, BuiltinPlanExt};

    fn owner_roster(id: &EngineId) -> Roster {
        culprit_portable_roster::builtin_subset(std::slice::from_ref(id)).unwrap()
    }

    fn plan_fixture(engine: EngineId) -> PortablePlan {
        PortablePlan {
            engine,
            kind: PlanKind::Estimated,
            statement: None,
            total_cost: 0.0,
            root: PlanNode {
                id: 1,
                names: Default::default(),
                op: "Scan".into(),
                kind: NodeKind::Scan,
                detail: None,
                object: None,
                index: None,
                seek_predicate: None,
                predicate: None,
                est_rows: 0.0,
                est_executions: 1.0,
                act_rows: None,
                act_executions: None,
                rows_read: None,
                table_rows: None,
                subtree_cost: 0.0,
                self_cost: 0.0,
                act_time_ms: None,
                runtime: None,
                warnings: Vec::new(),
                props: Properties::new(),
                facts: Default::default(),
                children: Vec::new(),
            },
            warnings: Vec::new(),
            index_hints: Vec::new(),
            props: Properties::new(),
            facts: Default::default(),
            raw: None,
            insights: None,
            view: None,
        }
    }

    #[test]
    fn typed_names_and_native_counters_survive_redaction_and_reopen() {
        let roster = owner_roster(&ids::MSSQL);
        let mut portable = plan_fixture(ids::MSSQL);
        let name = |decoded| SqlIdent::new(decoded).unwrap();
        let target = PlanRelationName {
            catalog: Some(name("local_catalog")),
            schema: Some(name("s.on")),
            relation: name("a.b"),
        };
        portable.root.names.relation = Some(target.clone());
        portable.root.facts.relation_kind = Some(PlanRelationKind::IndexedView);
        portable.index_hints.push(PlanIndexHint {
            target: Some(target),
            equality: vec![name("using")],
            inequality: vec![name("x\"y")],
            include: Vec::new(),
            impact_pct: 4.0,
        });
        let io = culprit_mssql_portable::plan::page_server_io::PlanPageServerIo {
            threads_observed: 1,
            reads: Some(u64::MAX.to_string()),
            read_aheads: Some("0".into()),
            lob_reads: Some("0".into()),
            lob_read_aheads: Some("0".into()),
            issues: Vec::new(),
        };
        let native = AnyNativePlan::Mssql(Box::new(MssqlPlanFacts {
            page_server_io: [(1, io.clone())].into(),
            ..Default::default()
        }));
        let original = Plan::from_parts(portable, Some(native)).unwrap();
        let view = crate::engines::PlanView::resolve(&original, &roster).unwrap();
        let redacted = crate::redact::redact_plan_in(view);
        let bytes = serde_json::to_vec(&redacted).unwrap();
        let reopened = Plan::decode_wire(&bytes, &roster, Some(&ids::MSSQL)).unwrap();
        let relation = reopened.root.names.relation.as_ref().unwrap();
        assert_eq!(relation.catalog.as_ref().unwrap().as_str(), "local_catalog");
        assert_eq!(relation.schema.as_ref().unwrap().as_str(), "s.on");
        assert_eq!(relation.relation.as_str(), "a.b");
        assert!(reopened.facts.constants_redacted, "a reader has to know that values are hidden");
        assert_eq!(reopened.root.facts.relation_kind, Some(PlanRelationKind::IndexedView));
        assert_eq!(reopened.index_hints[0].target.as_ref(), Some(relation));
        assert_eq!(reopened.index_hints[0].inequality[0].as_str(), "x\"y");
        assert_eq!(reopened.mssql_facts().unwrap().page_server_io[&1], io);
    }
}
