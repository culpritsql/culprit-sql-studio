use std::path::Path;

use serde_json::{Value, json};

use super::*;
use crate::{PlanRelationKind, PlanRelationName, SqlIdent, plan::plan_fixture, signals::DocdbMetrics};

#[test]
fn write_plan_bindings_to_core_stage() {
    if let Some(directory) = std::env::var_os("TS_RS_EXPORT_DIR") {
        let config = ts_rs::Config::from_env().with_out_dir(Path::new(&directory));
        PortablePlan::export(&config).unwrap();
        MssqlPlanFacts::export(&config).unwrap();
        YugabytePlanFacts::export(&config).unwrap();
        ClickHousePlanFacts::export(&config).unwrap();
    }
}

fn owner_roster(id: &EngineId) -> Roster {
    culprit_portable_roster::builtin_subset(std::slice::from_ref(id)).unwrap()
}

fn wire(owner: EngineId) -> Value {
    serde_json::to_value(Plan::new(plan_fixture(owner)).unwrap()).unwrap()
}

#[test]
fn accepts_only_the_current_plan_wire_version_and_rejects_flat_native_fields() {
    let roster = owner_roster(&ids::SQLITE);
    let original = wire(ids::SQLITE);
    assert_eq!(original["plan_version"], 1);
    assert!(original.get("plan").is_none());
    assert!(original.get("native").is_none());
    let bytes = serde_json::to_vec(&original).unwrap();
    let plan = Plan::decode_wire(&bytes, &roster, Some(&ids::SQLITE)).unwrap();
    assert_eq!(plan.plan_version(), 1);
    assert_eq!(serde_json::to_value(plan).unwrap(), original);

    let mut missing = original.clone();
    missing.as_object_mut().unwrap().remove("plan_version");
    let mut wrong = original.clone();
    wrong["plan_version"] = json!(2);
    for value in [missing, wrong] {
        assert!(serde_json::from_value::<Plan>(value.clone()).is_err());
        assert!(Plan::decode_wire(&serde_json::to_vec(&value).unwrap(), &roster, None).is_err());
    }
    let mut flat = original;
    flat["facts"]["docdb"] = json!(null);
    assert!(serde_json::from_value::<Plan>(flat).is_err());
}

#[test]
fn companion_owner_is_bound_before_typed_decoding() {
    let sqlite = owner_roster(&ids::SQLITE);
    let full = culprit_portable_roster::builtin_roster();
    let mut foreign = wire(ids::SQLITE);
    foreign["native"] = json!({"engine":"mssql", "facts":{"page_server_io":false}});
    let bytes = serde_json::to_vec(&foreign).unwrap();
    for roster in [&sqlite, &full] {
        assert!(Plan::preflight_wire(&bytes, roster, None).is_err());
        assert!(Plan::decode_wire(&bytes, roster, None).is_err());
    }
    assert!(serde_json::from_value::<Plan>(foreign.clone()).is_err());

    foreign["engine"] = json!("mssql");
    let bytes = serde_json::to_vec(&foreign).unwrap();
    assert!(Plan::preflight_wire(&bytes, &full, Some(&ids::SQLITE)).is_err());
    assert!(Plan::preflight_wire(&bytes, &full, Some(&ids::MSSQL)).is_ok());
    let error = Plan::decode_wire(&bytes, &sqlite, None).unwrap_err();
    let excluded = Error::from(sqlite.resolve(&ids::MSSQL).unwrap_err());
    assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(excluded).unwrap());
    assert!(Plan::decode_wire(&bytes, &full, None).is_err());
}

#[test]
fn refuses_duplicate_noncanonical_and_orphaned_native_node_ids() {
    let roster = owner_roster(&ids::YUGABYTE);
    let original = wire(ids::YUGABYTE);
    let metrics = serde_json::to_string(&DocdbMetrics::default()).unwrap();
    let with_nodes = |nodes: &str| {
        let mut encoded = original.to_string();
        assert_eq!(encoded.pop(), Some('}'));
        encoded.push_str(r#","native":{"engine":"yugabyte","facts":{"nodes":{"#);
        encoded.push_str(nodes);
        encoded.push_str("}}}}");
        encoded
    };
    let valid = with_nodes(&format!(r#""1":{metrics}"#));
    assert!(Plan::decode_wire(valid.as_bytes(), &roster, None).is_ok());
    for nodes in [format!(r#""1":{metrics},"1":{metrics}"#), format!(r#""01":{metrics}"#), format!(r#""2":{metrics}"#)]
    {
        let encoded = with_nodes(&nodes);
        assert!(serde_json::from_str::<Plan>(&encoded).is_err(), "{nodes}");
        assert!(Plan::decode_wire(encoded.as_bytes(), &roster, None).is_err(), "{nodes}");
    }
    let mut repeated = original;
    repeated["root"]["children"] = json!([repeated["root"].clone()]);
    assert!(serde_json::from_value::<Plan>(repeated).is_err());
}

#[test]
fn replaces_tree_atomically_and_rekeys_only_surviving_facts() {
    let mut portable = plan_fixture(ids::YUGABYTE);
    let mut child = portable.root.clone();
    child.id = 2;
    let mut pruned = child.clone();
    pruned.id = 3;
    portable.root.children = vec![child, pruned];
    let full = DocdbMetrics { read_requests: Some(50.0), ..Default::default() };
    let local = |reads| DocdbMetrics { read_requests: Some(reads), ..Default::default() };
    let native = AnyNativePlan::Yugabyte(YugabytePlanFacts {
        docdb: Some(full.clone()),
        nodes: [(2, local(4.0)), (3, local(9.0))].into(),
    });
    let mut plan = Plan::from_parts(portable, Some(native)).unwrap();
    let original = serde_json::to_vec(&plan).unwrap();
    let mut replacement = plan.root.clone();
    replacement.id = 10;
    replacement.children.pop().unwrap();
    replacement.children[0].id = 20;
    for map in [[(1, 10), (2, 10)], [(1, 10), (2, 30)], [(1, 10), (5, 20)]] {
        assert!(plan.replace_tree(replacement.clone(), &map.into()).is_err());
        assert_eq!(serde_json::to_vec(&plan).unwrap(), original);
    }
    assert!(
        plan.edit_portable(|plan| {
            plan.root.id = 7;
            Ok(())
        })
        .is_err()
    );
    assert_eq!(serde_json::to_vec(&plan).unwrap(), original);
    plan.replace_tree(replacement, &[(1, 10), (2, 20)].into()).unwrap();
    assert_eq!(plan.nodes().iter().map(|node| node.id).collect::<Vec<_>>(), [10, 20]);
    let expected = YugabytePlanFacts { docdb: Some(full), nodes: [(20, local(4.0))].into() };
    assert_eq!(plan.yugabyte_facts().unwrap(), &expected);
    let reopened: Plan = serde_json::from_slice(&serde_json::to_vec(&plan).unwrap()).unwrap();
    assert_eq!(reopened.yugabyte_facts().unwrap(), &expected);
}

#[test]
fn typed_names_and_native_counters_survive_redaction_and_reopen() {
    let roster = owner_roster(&ids::MSSQL);
    let mut portable = plan_fixture(ids::MSSQL);
    let name = |decoded| SqlIdent::new(decoded).unwrap();
    let target =
        PlanRelationName { catalog: Some(name("local_catalog")), schema: Some(name("s.on")), relation: name("a.b") };
    portable.root.names.relation = Some(target.clone());
    portable.root.facts.relation_kind = Some(PlanRelationKind::IndexedView);
    portable.index_hints.push(PlanIndexHint {
        target: Some(target),
        equality: vec![name("using")],
        inequality: vec![name("x\"y")],
        include: Vec::new(),
        impact_pct: 4.0,
    });
    let io = crate::PlanPageServerIo {
        threads_observed: 1,
        reads: Some(u64::MAX.to_string()),
        read_aheads: Some("0".into()),
        lob_reads: Some("0".into()),
        lob_read_aheads: Some("0".into()),
        issues: Vec::new(),
    };
    let native =
        AnyNativePlan::Mssql(MssqlPlanFacts { page_server_io: [(1, io.clone())].into(), ..Default::default() });
    let original = Plan::from_parts(portable, Some(native)).unwrap();
    let view = crate::engines::PlanView::resolve(&original, &roster).unwrap();
    let redacted = crate::redact::redact_plan_in(view);
    let bytes = serde_json::to_vec(&redacted).unwrap();
    let reopened = Plan::decode_wire(&bytes, &roster, Some(&ids::MSSQL)).unwrap();
    let relation = reopened.root.names.relation.as_ref().unwrap();
    assert!(relation.catalog.is_none());
    assert_eq!(relation.schema.as_ref().unwrap().as_str(), "s.on");
    assert_eq!(relation.relation.as_str(), "a.b");
    assert_eq!(reopened.root.facts.relation_kind, Some(PlanRelationKind::IndexedView));
    assert_eq!(reopened.index_hints[0].target.as_ref(), Some(relation));
    assert_eq!(reopened.index_hints[0].inequality[0].as_str(), "x\"y");
    assert_eq!(reopened.mssql_facts().unwrap().page_server_io[&1], io);
}
