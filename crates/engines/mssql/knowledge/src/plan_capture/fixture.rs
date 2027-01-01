use crate::plan_cache::definitions::MssqlModuleParameters;
use crate::plan_capture::{
    CachedInputContext, MssqlPlan, PlanInputOrigin, parse_cached_statement, parse_native_statement, scope,
};
use culprit_model::plan::facts::{RelationalInput, RelationalInputKind as Kind};
use culprit_model::{ErrorCode, Result, t};
use culprit_mssql_portable::ID;
use culprit_protocol::NativeReadContext;

pub fn test_read_context(database: &str) -> culprit_protocol::NativeReadContext {
    use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    use culprit_protocol::{NativeReadContext, SourcePartition};
    NativeReadContext {
        target: culprit_model::DatabaseIdentity {
            engine: ID,
            database: database.into(),
            location: culprit_model::DatabaseLocation::Server {
                host: "controlled-fixture.invalid".into(),
                port: 1433,
                instance: None,
            },
            incarnation: None,
        }
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("controlled-test"),
                native: NativeIdentity::new("instance"),
            }),
            epoch: Some("controlled-native-epoch".into()),
        },
        observed_from: "2026-11-14T12:00:00Z".into(),
        observed_until: "2026-11-14T12:00:01Z".into(),
        database_writable: None,
    }
}

pub fn insights(plan: &MssqlPlan) -> Vec<culprit_model::plan::PlanInsight> {
    culprit_plans::insights_in(
        plan,
        &culprit_model::plan::view::PlanViewContext { measurement: None, runs: None, insights: None },
        scope(),
    )
    .unwrap()
    .items
}

pub fn statement(operator: &str, parameters: &str) -> String {
    format!(
        r#"<StmtSimple StatementText="SELECT * FROM @rows" QueryHash="0xA" StatementSubTreeCost="10"><QueryPlan>
        <RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="100" EstimatedTotalSubtreeCost="10">
        <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10000" ActualExecutions="1" /></RunTimeInformation>
        {operator}</RelOp>{parameters}</QueryPlan></StmtSimple>"#
    )
}

pub fn document(statements: &str) -> String {
    format!(
        "<ShowPlanXML><BatchSequence><Batch><Statements>{statements}</Statements></Batch></BatchSequence></ShowPlanXML>"
    )
}

pub fn input(xml: &str) -> Option<RelationalInput> {
    parse_native_statement(xml, Some("0xA")).unwrap().root.facts.relational_input
}

pub const SQL: &str = "SELECT r.id FROM @Rows r JOIN dbo.Items i ON r.id=i.id";

pub const ROWS: &str = r#"Table="[@Rows]" Alias="[r]""#;

pub const ITEMS: &str = r#"Database="[app]" Schema="[dbo]" Table="[Items]" Alias="[i]""#;

pub fn scan(id: u32, object: &str) -> String {
    format!(
        r#"<RelOp NodeId="{id}" PhysicalOp="Table Scan" LogicalOp="Table Scan" Parallel="0" EstimateRows="100" EstimatedRowsRead="100" EstimatedTotalSubtreeCost="1">
<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10000" ActualRowsRead="20000" ActualExecutions="1" ActualEndOfScans="1" /></RunTimeInformation>
<TableScan><Object {object} /></TableScan></RelOp>"#
    )
}

pub fn join(sql: &str, left: &str, right: &str, declarations: &str) -> String {
    document(&format!(
        r#"{declarations}<StmtSimple StatementText="{sql}" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="3"><QueryPlan>
<RelOp NodeId="0" PhysicalOp="Nested Loops" LogicalOp="Inner Join" Parallel="0" EstimateRows="100" EstimatedTotalSubtreeCost="3">
<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="100" ActualExecutions="1" /></RunTimeInformation>
<NestedLoops>{left}{right}</NestedLoops></RelOp></QueryPlan></StmtSimple>"#
    ))
}

pub fn parse(sql: &str, xml: &str, read: Option<&NativeReadContext>) -> MssqlPlan {
    parse_result(sql, xml, read).unwrap()
}

pub fn parse_result(sql: &str, xml: &str, read: Option<&NativeReadContext>) -> Result<MssqlPlan> {
    let mut statement =
        crate::plan_cache::reads::cached_statements::context(&crate::plan_cache::reads::grants::fixture::row())
            .unwrap();
    statement.query_hash = Some("0x0123456789ABCDEF".into());
    let parameters = MssqlModuleParameters {
        database_id: statement.database_id,
        object_id: 1001,
        module_number: 1,
        sql_handle: statement.identity.sql_handle.clone(),
        table_parameters: [("@Rows".into(), vec!["dbo".into(), "RowsType".into()])].into(),
    };
    parse_cached_statement(
        xml,
        CachedInputContext {
            statement: &statement,
            module_parameters: Some(&parameters),
            text: Some(sql),
            origin: PlanInputOrigin::OriginalNative { read },
        },
    )
}

pub const DUPLICATE_CHILD_NODE_ID: (&str, &str) = ("duplicate child NodeId", r#"NodeId="1""#);

pub const MISSING_CHILD_NODE_ID: (&str, &str) = ("missing child NodeId collides with root 0", "");

pub fn assert_child_node_id_refusals(sql: &str, xml: &str, read: &NativeReadContext, cases: &[(&str, &str)]) {
    for (case, replacement) in cases {
        let changed = xml.replacen(r#"NodeId="2""#, replacement, 1);
        assert_ne!(changed, xml, "{case}");
        let error = parse_result(sql, &changed, Some(read))
            .err()
            .unwrap_or_else(|| panic!("{case}: capture accepted an ambiguous operator ID"));
        assert_eq!(error.code, ErrorCode::InvalidInput, "{case}");
        assert_eq!(error.message, t!("collection.invalid_source"), "{case}");
    }
}

pub fn kinds(plan: &MssqlPlan) -> Vec<Kind> {
    plan.root
        .children
        .iter()
        .filter_map(|node| node.facts.relational_input.map(|input| input.qualified_kind()))
        .collect()
}

pub fn counted(sql: &str) -> String {
    let filtered = scan(1, ROWS).replace("</TableScan>", r#"<Predicate><ScalarOperator ScalarString="[r].[id]&gt;(9264)"><Compare CompareOp="GT"><ScalarOperator><Identifier><ColumnReference Table="[@Rows]" Alias="[r]" Column="id" /></Identifier></ScalarOperator><ScalarOperator><Const ConstValue="(9264)" /></ScalarOperator></Compare></ScalarOperator></Predicate></TableScan>"#);
    document(&format!(
        r#"<StmtSimple StatementText="{sql}" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="2"><QueryPlan>
<RelOp NodeId="0" PhysicalOp="Stream Aggregate" LogicalOp="Aggregate" Parallel="0" EstimateRows="1" EstimatedTotalSubtreeCost="2">
<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1" ActualExecutions="1" /></RunTimeInformation>
<StreamAggregate><DefinedValues><DefinedValue><ColumnReference Column="Expr1000" /><ScalarOperator ScalarString="COUNT_BIG(*)"><Aggregate AggType="countstar" Distinct="false" /></ScalarOperator></DefinedValue></DefinedValues>{}</StreamAggregate>
</RelOp></QueryPlan></StmtSimple>"#,
        filtered
    ))
}

pub fn completed_counts() -> String {
    t!("insight.relational_input.completed_input_counts", estimated = "100", actual = "20K")
}

pub const KEY_LOOKUP_XDL: &str = r#"<deadlock-list><deadlock victim="process61">
 <process-list>
  <process id="process61" spid="61" lockMode="S" isolationlevel="read committed (2)" currentdbname="shop" loginname="app" hostname="web-1" clientapp="orders-api" logused="0">
   <executionStack><frame procname="adhoc" line="1">SELECT id, name, segment FROM shop.customers WHERE email = @P1</frame></executionStack>
   <inputbuf>(@P1 nvarchar(200))SELECT id, name, segment FROM shop.customers WHERE email = @P1</inputbuf>
  </process>
  <process id="process64" spid="64" lockMode="X" isolationlevel="read committed (2)" currentdbname="shop" loginname="app" hostname="worker-2" clientapp="billing" logused="1240">
   <executionStack><frame procname="adhoc" line="1">UPDATE shop.customers SET email = @P1 WHERE id = @P2</frame></executionStack>
   <inputbuf />
  </process>
 </process-list>
 <resource-list>
  <keylock hobtid="1" dbid="5" objectname="shop.shop.customers" indexname="ix_customers_email" id="lock1" mode="X">
   <owner-list><owner id="process64" mode="X"/></owner-list>
   <waiter-list><waiter id="process61" mode="S" requestType="wait"/></waiter-list>
  </keylock>
  <keylock hobtid="2" dbid="5" objectname="shop.shop.customers" indexname="PK_customers" id="lock2" mode="S">
   <owner-list><owner id="process61" mode="S"/></owner-list>
   <waiter-list><waiter id="process64" mode="X" requestType="wait"/></waiter-list>
  </keylock>
 </resource-list>
</deadlock></deadlock-list>"#;

pub fn event(at: &str) -> String {
    event_of(at, &KEY_LOOKUP_XDL.replace("<deadlock-list>", "").replace("</deadlock-list>", ""))
}

pub fn event_of(at: &str, graph: &str) -> String {
    format!(
        r#"<event name="xml_deadlock_report" package="sqlserver" timestamp="{at}"><data name="xml_report"><value>{graph}</value></data></event>"#
    )
}

/// A graph with everything that a server writes into it: its own numbers and times, a key's hash and what a session sent.
pub fn whole_graph(value: &str) -> String {
    format!(
        r#"<deadlock><victim-list><victimProcess id="process6007a5c28"/></victim-list><process-list>
  <process id="process6007a5c28" taskpriority="5" logused="288" waitresource="KEY: 5:72057594045792256 ({value})" waittime="1891" ownerId="6615" lasttranstarted="2026-10-11T12:04:58.070" lockMode="X" spid="65" ecid="0" lastbatchstarted="2026-10-11T12:04:58.043" clientapp="billing" hostname="worker-2" loginname="app" isolationlevel="read committed (2)" xactid="6615" currentdb="5" currentdbname="shop">
   <executionStack><frame procname="adhoc" line="1">UPDATE dbo.orders SET note = N'{value}' WHERE id = 1</frame></executionStack>
   <inputbuf>UPDATE dbo.orders SET note = N'{value}' WHERE id = 1</inputbuf></process>
  <process id="process6007a4478" logused="288" waitresource="KEY: 5:72057594045857792 ({value})" waittime="4900" ownerId="6602" lasttranstarted="2026-10-11T12:04:55.063" lockMode="X" spid="80" ecid="0" lastbatchstarted="2026-10-11T12:04:55.043" clientapp="orders-api" hostname="web-1" loginname="app" isolationlevel="read committed (2)" xactid="6602" currentdb="5" currentdbname="shop">
   <executionStack><frame procname="adhoc" line="1">DELETE dbo.items WHERE code = N'{value}'</frame></executionStack>
   <inputbuf>DELETE dbo.items WHERE code = N'{value}'</inputbuf></process></process-list>
 <resource-list>
  <keylock hobtid="72057594045792256" dbid="5" objectname="shop.dbo.orders" indexname="PK_orders" id="lock60a4f5b80" mode="X"><owner-list><owner id="process6007a4478" mode="X"/></owner-list><waiter-list><waiter id="process6007a5c28" mode="X" requestType="wait"/></waiter-list></keylock>
  <keylock hobtid="72057594045857792" dbid="5" objectname="shop.dbo.items" indexname="PK_items" id="lock60a4f6280" mode="X"><owner-list><owner id="process6007a5c28" mode="X"/></owner-list><waiter-list><waiter id="process6007a4478" mode="X" requestType="wait"/></waiter-list></keylock>
 </resource-list></deadlock>"#
    )
}
