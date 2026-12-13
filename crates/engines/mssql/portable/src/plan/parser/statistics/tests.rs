use crate::plan::test_support::parse_native_statement;
use crate::plan::{MssqlPlan, MssqlPlanStatistic};
use culprit_model::{PlanRelationName, SqlIdent};

fn plan(body: &str) -> MssqlPlan {
    let xml = format!(
        r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan">
      <StmtSimple StatementText="SELECT * FROM dbo.orders">
        <QueryPlan>{body}<RelOp NodeId="1" PhysicalOp="Table Scan" LogicalOp="Table Scan">
          <TableScan><Object Schema="[dbo]" Table="[orders]" /></TableScan>
        </RelOp></QueryPlan>
      </StmtSimple></ShowPlanXML>"#
    );
    parse_native_statement(&xml, None).unwrap()
}

fn statistic(database: Option<&str>, schema: &str, table: &str, name: &str) -> MssqlPlanStatistic {
    let ident = |value: &str| SqlIdent::new(value).unwrap();
    MssqlPlanStatistic {
        relation: PlanRelationName {
            catalog: database.map(ident),
            schema: Some(ident(schema)),
            relation: ident(table),
        },
        name: ident(name),
    }
}

#[test]
fn plan_statistics_extracts_unquoted_schema_table_and_name_from_showplan_xml() {
    assert!(plan("").native().is_none());
    let captured = plan(
        r#"<OptimizerStatsUsage>
            <StatisticsInfo Database="[app]" Schema="[dbo]" Table="[orders]" Statistics="[_WA_Sys_00000001]" />
            <StatisticsInfo Schema="sales" Table="items" Statistics="IX_items_sku" />
            <StatisticsInfo Database="[app.eu]" Schema="[we]]st]" Table="[a&amp;b]" Statistics="[ix]]2]" />
        </OptimizerStatsUsage>"#,
    );
    assert_eq!(
        captured.native().unwrap().statistics,
        vec![
            statistic(Some("app"), "dbo", "orders", "_WA_Sys_00000001"),
            statistic(None, "sales", "items", "IX_items_sku"),
            statistic(Some("app.eu"), "we]st", "a&b", "ix]2"),
        ]
    );
}

#[test]
fn only_native_direct_optimizer_references_with_valid_qualifiers_survive() {
    const ROW: &str = r#"<StatisticsInfo Database="[app]" Schema="[dbo]" Table="[orders]" Statistics="[ix]" />"#;
    let group = format!("<OptimizerStatsUsage>{ROW}</OptimizerStatsUsage>");
    for unrelated in [
        ROW.to_string(),
        format!("<!-- {group} -->"),
        format!("<Extension>{group}</Extension>"),
        format!("{group}{group}"),
        format!("<OptimizerStatsUsage><Extension>{ROW}</Extension></OptimizerStatsUsage>"),
        group.replace("StatisticsInfo ", r#"StatisticsInfo xmlns="urn:other" "#),
        group.replace("StatisticsInfo ", r#"StatisticsInfo Server="[elsewhere]" "#),
        group.replace("[app]", "[missing_bracket"),
        group.replace("[dbo]", "[]"),
        group.replace("[orders]", "[s].[t]"),
        group.replace("[ix]", "[one].[two]"),
        group.replace(r#"Statistics="[ix]""#, ""),
    ] {
        assert!(plan(&unrelated).native().is_none(), "{unrelated}");
    }
}

#[test]
fn a_stored_statistics_reference_cannot_shed_its_schema() {
    let mut captured = plan(
        r#"<OptimizerStatsUsage>
        <StatisticsInfo Database="[app]" Schema="[dbo]" Table="[orders]" Statistics="[ix]" />
        </OptimizerStatsUsage>"#,
    );
    let mut malformed = captured.native().unwrap().clone();
    malformed.statistics[0].relation.schema = None;
    assert!(captured.set_native(Some(malformed)).is_err());
    assert_eq!(captured.native().unwrap().statistics, [statistic(Some("app"), "dbo", "orders", "ix")]);
}
