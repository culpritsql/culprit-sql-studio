use super::*;

const WRITE: &str = r#"<RelOp NodeId="10" PhysicalOp="Clustered Index Insert" LogicalOp="Insert">
    <Update><Object Database="[shop]" Schema="[sales]" Table="[order.items]" Index="[PK]]items]"/></Update>
    </RelOp>"#;
const READ: &str = r#"<RelOp NodeId="1" PhysicalOp="Index Seek" LogicalOp="Index Seek"><IndexScan/></RelOp>"#;

fn target() -> WriteTarget<'static> {
    let object = WrittenObject { schema: "sales", table: "order.items", index: Some("PK]items") };
    WriteTarget { database: "shop", object: Some(object) }
}

fn plan(kind: &str, operators: &str) -> String {
    format!(
        r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan">
  <BatchSequence><Batch><Statements><StmtSimple StatementText="submitted" StatementType="{kind}">
  <QueryPlan>{operators}</QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    )
}

#[test]
fn an_exact_original_statement_yields_only_typed_writes_in_node_order() {
    let second = WRITE.replace("Insert", "Update").replace("10", "2");
    let xml = plan("INSERT", &format!("{WRITE}{second}{READ}"));
    assert_eq!(
        planned_writes(&xml, " submitted ", target(), 2),
        Some(PlannedWrites::Target(vec![
            MssqlPageWriteAccess { node_id: 2, operation: PageWriteOperation::Update },
            MssqlPageWriteAccess { node_id: 10, operation: PageWriteOperation::Insert },
        ]))
    );
    assert_eq!(planned_writes(&xml, "submitted", target(), 1), None);
    assert_eq!(planned_writes(&xml, "another statement", target(), 2), None);
}

#[test]
fn read_only_and_different_targets_require_positive_native_evidence() {
    assert_eq!(planned_writes(&plan("SELECT", READ), "submitted", target(), 0), Some(PlannedWrites::ReadOnly));
    assert_eq!(planned_writes(&plan("INSERT", READ), "submitted", target(), 0), None);
    for other in ["shop", "sales", "order.items", "PK]]items"] {
        let xml = plan("INSERT", &WRITE.replace(other, "other"));
        assert_eq!(planned_writes(&xml, "submitted", target(), 1), Some(PlannedWrites::OtherTarget));
    }
}

#[test]
fn a_write_to_an_index_of_a_table_without_a_clustered_one_is_no_write_to_its_rows() {
    let classified = |operator: &str| {
        let rows = WrittenObject { schema: "sales", table: "order.items", index: None };
        planned_writes(&plan("INSERT", operator), "submitted", WriteTarget { database: "shop", object: Some(rows) }, 1)
    };
    let to_the_rows = WRITE.replace("Clustered Index Insert", "Table Insert").replace(" Index=\"[PK]]items]\"", "");
    let own = MssqlPageWriteAccess { node_id: 10, operation: PageWriteOperation::Insert };
    assert_eq!(classified(&to_the_rows), Some(PlannedWrites::Target(vec![own])));
    let to_an_index = WRITE.replace("Clustered Index Insert", "Index Insert");
    assert_eq!(classified(&to_an_index), Some(PlannedWrites::OtherTarget));
}

#[test]
fn a_plan_still_tells_whether_it_writes_to_the_database_of_a_target_without_a_name() {
    let classified = |kind, operators: &str| {
        planned_writes(&plan(kind, operators), "submitted", WriteTarget { object: None, ..target() }, 1)
    };
    let elsewhere = WRITE.replace("[shop]", "[tempdb]").replace("10", "2");
    assert_eq!(classified("INSERT", WRITE), Some(PlannedWrites::Unnamed));
    assert_eq!(classified("INSERT", &format!("{elsewhere}{WRITE}")), Some(PlannedWrites::Unnamed));
    assert_eq!(classified("INSERT", &elsewhere), Some(PlannedWrites::OtherTarget));
    assert_eq!(classified("SELECT", READ), Some(PlannedWrites::ReadOnly));
    assert_eq!(classified("INSERT", READ), None);
}

#[test]
fn malformed_ambiguous_and_nested_writes_never_establish_a_catalog_binding() {
    for unsafe_shape in [
        format!("{WRITE}{WRITE}"),
        format!("<UDF>{WRITE}</UDF>"),
        format!("<InternalInfo>{WRITE}</InternalInfo>"),
        format!("<QueryPlan>{WRITE}</QueryPlan>"),
        WRITE.replace("Clustered Index Insert", "Index Merge"),
        WRITE.replace("LogicalOp=\"Insert\"", "LogicalOp=\"Update\""),
        WRITE.replace("Index=\"[PK]]items]\"", ""),
        WRITE.replace("[order.items]", "order.items"),
        WRITE.replace("Database=", "Server=\"[other]\" Database="),
        WRITE.replace("</Update>", "<Object/></Update>"),
    ] {
        assert_eq!(planned_writes(&plan("INSERT", &unsafe_shape), "submitted", target(), 2), None);
    }
    assert_eq!(planned_writes("<malformed>", "submitted", target(), 1), None);
}
