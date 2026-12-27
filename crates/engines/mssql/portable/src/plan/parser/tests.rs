use super::*;
use crate::plan::test_support::{parse, parse_statement};
use culprit_model::plan::actual_summary_for;

#[test]
fn operator_properties_and_facts_exclude_nested_operators() {
    let source = r#"<RelOp NodeId="10" PhysicalOp="Nested Loops" LogicalOp="Cross Join">
        <OutputList><ColumnReference Column="[outer]"/><ColumnReference Column="[other]"/></OutputList>
        <Warnings><ColumnsWithNoStatistics><ColumnReference Column="[missing]"/></ColumnsWithNoStatistics></Warnings>
        <NestedLoops>
          <UserDefinedFunction FunctionName="[db].[dbo].[outer_fn]"/>
          <RelOp NodeId="7" PhysicalOp="Index Seek">
            <OutputList/>
            <IndexScan>
              <SeekPredicates><UserDefinedFunction FunctionName="[app].[inner_fn]"/></SeekPredicates>
            </IndexScan>
          </RelOp>
          <RelOp NodeId="3" PhysicalOp="Constant Scan"><ConstantScan/></RelOp>
        </NestedLoops>
    </RelOp>"#;
    let node = crate::plan::xml::read(source, |document| {
        parse_relop(document.unwrap().root_element(), 1, &mut MssqlPlanFacts::default()).unwrap()
    });
    assert_eq!(node.facts.inner_join, Some(false));
    assert_eq!(node.facts.join_kind, None);
    assert_eq!(node.facts.output_columns.as_ref().unwrap(), &["[outer]", "[other]"]);
    assert_eq!(node.props["OutputList"], "[outer], [other]");
    assert_eq!(node.facts.columns_without_statistics, ["missing"]);
    assert_eq!(node.props["ColumnsWithNoStatistics"], "missing");
    assert_eq!(node.facts.user_functions, ["dbo.outer_fn"]);
    assert_eq!(node.props["UserDefinedFunctions"], "dbo.outer_fn");
    assert_eq!(node.facts.functions_in_seek_only, Some(false));
    assert_eq!(node.children.iter().map(|child| child.id).collect::<Vec<_>>(), [7, 3]);
    let seek = &node.children[0];
    assert_eq!(seek.facts.output_columns, Some(Vec::new()));
    assert!(!seek.props.contains_key("OutputList"));
    assert_eq!(seek.facts.user_functions, ["app.inner_fn"]);
    assert_eq!(seek.facts.functions_in_seek_only, Some(true));
    assert_eq!(seek.props[culprit_model::plan::UDF_IN_SEEK_ONLY], "true");
    assert_eq!(node.children[1].facts.functions_in_seek_only, None);
}

#[test]
fn estimated_cpu_share_requires_two_valid_costs_and_a_positive_total() {
    let source = r#"EstimateIO="0" EstimateCPU="0.0002""#;
    for (attributes, expected) in [
        (r#"EstimateIO="3" EstimateCPU="1""#, Some(0.25)),
        (r#"EstimateIO="1" EstimateCPU="0""#, Some(0.0)),
        (source, Some(1.0)),
        (r#"EstimateIO="0" EstimateCPU="0""#, None),
        (r#"EstimateIO="1""#, None),
        (r#"EstimateCPU="1""#, None),
        (r#"EstimateIO="-1" EstimateCPU="2""#, None),
        (r#"EstimateIO="NaN" EstimateCPU="1""#, None),
        (r#"EstimateIO="1" EstimateCPU="inf""#, None),
        (r#"EstimateIO="bad" EstimateCPU="1""#, None),
        (r#"EstimateIO="1e308" EstimateCPU="1e308""#, None),
    ] {
        let plan = parse(&ESTIMATED.replacen(source, attributes, 1)).expect("plan");
        assert_eq!(plan.root.facts().estimated_cpu_share, expected, "{attributes}");
    }
}

#[test]
fn semantic_predicates_keep_conversions_after_long_prefixes() {
    let prefix = (0..35).map(|i| format!("[m].[field_{i}]=[@p{i}] AND ")).collect::<String>();
    let predicate = format!("{prefix}CONVERT_IMPLICIT(nvarchar(36),[m].[CustomerId],0)=[@p1]");
    assert!(prefix.len() > 600);
    let xml = ESTIMATED.replace(
        "CONVERT_IMPLICIT(nvarchar(36),[shop].[dbo].[Orders].[CustomerId] as [m].[CustomerId],0)=[@p1]",
        &predicate,
    );
    let p = parse(&xml).expect("plan");
    let saved = p.nodes().into_iter().find_map(|n| n.predicate.as_deref()).expect("predicate");
    assert_eq!(saved, predicate);
    assert!(!saved.ends_with('…'));
}

#[test]
fn empty_maintenance_showplans_are_absent_data_not_parse_failures() {
    let xml = r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements /></Batch></BatchSequence></ShowPlanXML>"#;
    assert!(super::is_empty(xml));
    assert!(!super::is_empty("<ShowPlanXML>"), "malformed XML remains a parser failure");
    assert!(!super::is_empty("<something><Statements /></something>"));
    assert!(!super::is_empty("<ShowPlanXML><Statements><StmtSimple /></Statements></ShowPlanXML>"));
    assert!(!super::is_empty("<ShowPlanXML><Statements><Unknown /></Statements></ShowPlanXML>"));
    assert!(!super::is_empty("<ShowPlanXML><Statements /><Unknown /></ShowPlanXML>"));
    assert!(!super::is_empty("<ShowPlanXML><Statements /><RelOp /></ShowPlanXML>"));
    assert!(!super::is_empty("<ShowPlanXML />"), "a missing expected structure is not a known empty plan");
}

#[test]
fn statement_types_list_every_statement_the_server_sees() {
    let xml = r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements>
        <StmtSimple StatementText="SELECT 1" StatementType="SELECT WITHOUT QUERY"/>
        <StmtSimple StatementText="COMMIT" StatementType="COMMIT TRANSACTION"/>
        <StmtCond StatementText="IF 1 = 1" StatementType="COND"><Condition/><Then><Statements>
          <StmtSimple StatementText="CREATE TABLE t (a int)" StatementType="CREATE TABLE"/>
        </Statements></Then></StmtCond>
    </Statements></Batch></BatchSequence></ShowPlanXML>"#;
    assert_eq!(
        statement_types(xml).unwrap(),
        vec!["SELECT WITHOUT QUERY", "COMMIT TRANSACTION", "COND", "CREATE TABLE"]
    );
}

#[test]
fn a_conditional_plan_keeps_its_own_operators_hash_and_measurements() {
    let xml = r#"<ShowPlanXML><BatchSequence><Batch><Statements>
      <StmtCond StatementText="IF NOT EXISTS (SELECT 1 FROM dbo.orders)" QueryHash="0x01" StatementSubTreeCost="1">
        <Condition><QueryPlan CompileTime="2"><RelOp NodeId="0" PhysicalOp="Index Seek" EstimateRows="1" EstimatedTotalSubtreeCost="1"><IndexScan><Object Schema="[dbo]" Table="[orders]" Index="[pk_orders]" /></IndexScan></RelOp></QueryPlan></Condition>
        <Then><Statements><StmtSimple StatementText="SELECT payload FROM dbo.orders" QueryHash="0x02" StatementSubTreeCost="9">
          <QueryPlan><RelOp NodeId="1" PhysicalOp="Table Scan" EstimateRows="10" EstimatedTotalSubtreeCost="9"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10" ActualExecutions="1" /></RunTimeInformation><TableScan><Object Schema="[dbo]" Table="[orders]" /></TableScan></RelOp></QueryPlan>
        </StmtSimple></Statements></Then>
      </StmtCond>
    </Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let condition = parse_statement(xml, Some("0X01")).unwrap();
    assert_eq!(condition.root.op, "Index Seek");
    assert_eq!(condition.root.object.as_deref(), Some("dbo.orders"));
    assert_eq!(condition.kind, PlanKind::Estimated, "a branch's measurements do not belong to the condition");
    assert_eq!(condition.total_cost, 1.0);
    assert_eq!(condition.props.get("CompileTime").map(String::as_str), Some("2"));
    assert!(condition.statement.as_deref().unwrap().starts_with("IF NOT EXISTS"));
    assert_eq!(parse(xml).unwrap().root.op, "Table Scan", "the default still picks the most costly statement");
    assert_eq!(parse_statement(xml, Some("0x02")).unwrap().kind, PlanKind::Actual);
}

const ESTIMATED: &str = r#"<?xml version="1.0" encoding="utf-16"?>
<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan" Version="1.564" Build="16.0.4135.4">
  <BatchSequence><Batch><Statements>
<StmtSimple StatementText="SELECT m.Id, m.Body FROM dbo.Orders m WHERE m.CustomerId = @p1 AND m.Kind = N'x'" StatementId="1" StatementCompId="1" StatementType="SELECT" StatementSubTreeCost="12.5" StatementEstRows="40" StatementOptmLevel="FULL" QueryHash="0xAB" QueryPlanHash="0xCD" CardinalityEstimationModelVersion="160">
  <QueryPlan DegreeOfParallelism="1" CachedPlanSize="40" CompileTime="3" CompileCPU="3" CompileMemory="400">
    <Warnings><PlanAffectingConvert ConvertIssue="Seek Plan" Expression="CONVERT_IMPLICIT(nvarchar(36),[m].[CustomerId],0)=[@p1]" /></Warnings>
    <MissingIndexes>
      <MissingIndexGroup Impact="97.5">
        <MissingIndex Database="[shop]" Schema="[dbo]" Table="[Orders]">
          <ColumnGroup Usage="EQUALITY"><Column Name="[CustomerId]" ColumnId="2" /></ColumnGroup>
          <ColumnGroup Usage="INCLUDE"><Column Name="[Body]" ColumnId="3" /></ColumnGroup>
        </MissingIndex>
      </MissingIndexGroup>
    </MissingIndexes>
    <ParameterList><ColumnReference Column="@p1" ParameterCompiledValue="N'abc'" /></ParameterList>
    <RelOp NodeId="0" PhysicalOp="Nested Loops" LogicalOp="Inner Join" EstimateRows="40" EstimateIO="0" EstimateCPU="0.0002" AvgRowSize="100" EstimatedTotalSubtreeCost="12.5" Parallel="0" EstimateRebinds="0" EstimateRewinds="0" EstimatedExecutionMode="Row">
      <OutputList><ColumnReference Database="[shop]" Schema="[dbo]" Table="[Orders]" Alias="[m]" Column="Id" /></OutputList>
      <NestedLoops Optimized="0">
        <OuterReferences><ColumnReference Column="Id" /></OuterReferences>
        <RelOp NodeId="1" PhysicalOp="Clustered Index Scan" LogicalOp="Clustered Index Scan" EstimateRows="40" EstimatedRowsRead="1800000" TableCardinality="1800000" EstimateIO="8" EstimateCPU="2" AvgRowSize="50" EstimatedTotalSubtreeCost="10" Parallel="0" EstimateRebinds="0" EstimateRewinds="0" EstimatedExecutionMode="Row">
          <OutputList />
          <IndexScan Ordered="0" ForcedIndex="0" ForceScan="0" NoExpandHint="0" Storage="RowStore">
            <DefinedValues />
            <Object Database="[shop]" Schema="[dbo]" Table="[Orders]" Index="[PK_Orders]" Alias="[m]" IndexKind="Clustered" Storage="RowStore" />
            <Predicate><ScalarOperator ScalarString="CONVERT_IMPLICIT(nvarchar(36),[shop].[dbo].[Orders].[CustomerId] as [m].[CustomerId],0)=[@p1]" /></Predicate>
          </IndexScan>
        </RelOp>
        <RelOp NodeId="2" PhysicalOp="Clustered Index Seek" LogicalOp="Clustered Index Seek" EstimateRows="1" EstimateIO="0.003" EstimateCPU="0.0001" AvgRowSize="4000" EstimatedTotalSubtreeCost="2.4" Parallel="0" EstimateRebinds="39" EstimateRewinds="0" EstimatedExecutionMode="Row">
          <OutputList><ColumnReference Column="Body" /></OutputList>
          <IndexScan Lookup="1" Ordered="1" ScanDirection="FORWARD" ForcedIndex="0" ForceSeek="0" ForceScan="0" NoExpandHint="0" Storage="RowStore">
            <DefinedValues />
            <Object Database="[shop]" Schema="[dbo]" Table="[Orders]" Index="[PK_Orders]" Alias="[m]" TableReferenceId="-1" IndexKind="Clustered" Storage="RowStore" />
            <SeekPredicates>
              <SeekPredicateNew>
                <SeekKeys>
                  <Prefix ScanType="EQ">
                    <RangeColumns><ColumnReference Database="[shop]" Schema="[dbo]" Table="[Orders]" Alias="[m]" Column="Id" /></RangeColumns>
                    <RangeExpressions><ScalarOperator ScalarString="[shop].[dbo].[Orders].[Id] as [m].[Id]" /></RangeExpressions>
                  </Prefix>
                </SeekKeys>
              </SeekPredicateNew>
            </SeekPredicates>
          </IndexScan>
        </RelOp>
      </NestedLoops>
    </RelOp>
  </QueryPlan>
</StmtSimple>
  </Statements></Batch></BatchSequence>
</ShowPlanXML>"#;

#[test]
fn conversions_the_query_writes_are_not_a_type_mismatch() {
    // SQL Server warns about each CONVERT in a select list; the plan keeps the text, but nothing is mismatched.
    let written = ESTIMATED.replace(
        r#"<PlanAffectingConvert ConvertIssue="Seek Plan" Expression="CONVERT_IMPLICIT(nvarchar(36),[m].[CustomerId],0)=[@p1]" />"#,
        r#"<PlanAffectingConvert ConvertIssue="Cardinality Estimate" Expression="CONVERT(varchar(36),[m].[Id],0)" />"#,
    );
    let plan = parse(&written).unwrap();
    assert!(!plan.warnings.contains(&PlanWarning::ImplicitConversion));
    assert_eq!(
        plan.props.get("PlanAffectingConvert").map(String::as_str),
        Some("Cardinality Estimate: CONVERT(varchar(36),[m].[Id],0)")
    );
}

#[test]
fn parses_an_estimated_plan() {
    let plan = parse(ESTIMATED).unwrap();
    assert_eq!(plan.kind, PlanKind::Estimated);
    assert_eq!(plan.total_cost, 12.5);
    assert!(plan.statement.as_deref().unwrap().starts_with("SELECT m.Id"));
    assert_eq!(plan.warnings, vec![PlanWarning::ImplicitConversion]);
    assert_eq!(plan.props.get("Parameters").map(String::as_str), Some("@p1 = N'abc'"));

    let root = &plan.root;
    assert_eq!(root.op, "Nested Loops");
    assert_eq!(root.detail.as_deref(), Some("Inner Join"));
    assert_eq!(root.kind, NodeKind::Join);
    assert_eq!(root.children.len(), 2);
    assert!((root.self_cost - 0.1).abs() < 1e-9);

    let scan = &root.children[0];
    assert_eq!(scan.kind, NodeKind::Scan);
    assert_eq!(scan.object.as_deref(), Some("dbo.Orders"));
    assert_eq!(scan.index.as_deref(), Some("PK_Orders"));
    assert_eq!(scan.rows_read, Some(1_800_000.0));
    assert!(scan.predicate.as_deref().unwrap().contains("CONVERT_IMPLICIT"));
    assert!(scan.warnings.contains(&PlanWarning::ResidualPredicate));
    assert_eq!(plan.hottest().unwrap().id, 1);

    let lookup = &root.children[1];
    assert_eq!(lookup.op, "Key Lookup");
    assert_eq!(lookup.kind, NodeKind::Lookup);
    assert_eq!(lookup.est_executions, 40.0);
    assert_eq!(lookup.seek_predicate.as_deref(), Some("[Id] = [shop].[dbo].[Orders].[Id] as [m].[Id]"));
    assert_eq!(lookup.props.get("OutputList").map(String::as_str), Some("Body"));

    assert_eq!(plan.index_hints.len(), 1);
    let hint = &plan.index_hints[0];
    let target = hint.target.as_ref().unwrap();
    assert_eq!(target.schema.as_ref().unwrap().as_str(), "dbo");
    assert_eq!(target.relation.as_str(), "Orders");
    assert!(matches!(hint.equality.as_slice(), [key] if key.as_str() == "CustomerId"));
    assert!(matches!(hint.include.as_slice(), [column] if column.as_str() == "Body"));
    assert_eq!(hint.impact_pct, 97.5);
}

#[test]
fn showplan_names_preserve_native_components_and_display() {
    let xml = ESTIMATED
        .replace(
            r#"Database="[shop]" Schema="[dbo]" Table="[Orders]""#,
            r#"Database="[shop.archive]" Schema="[sales &amp; billing]" Table="[Order]] Items]""#,
        )
        .replace(
            r#"Index="[PK_Orders]" Alias="[m]""#,
            r#"Index="[PK]]_Orders]" Alias="&quot;order&quot;&quot;item&quot;""#,
        )
        .replace(r#"<Column Name="[CustomerId]" ColumnId="2" />"#, r#"<Column Name="[Customer.Id]]]" ColumnId="2" />"#);
    let plan = parse(&xml).unwrap();
    let scan = &plan.root.children[0];
    let relation = scan.names.relation.as_ref().unwrap();
    assert_eq!(relation.catalog.as_ref().unwrap().as_str(), "shop.archive");
    assert_eq!(relation.schema.as_ref().unwrap().as_str(), "sales & billing");
    assert_eq!(relation.relation.as_str(), "Order] Items");
    assert_eq!(scan.names.index.as_ref().unwrap().as_str(), "PK]_Orders");
    assert_eq!(scan.names.alias.as_ref().unwrap().as_str(), "order\"item");
    assert_eq!(scan.object.as_deref(), Some("sales & billing.Order]] Items"));
    assert_eq!(scan.index.as_deref(), Some("PK]]_Orders"));
    let hint = &plan.index_hints[0];
    assert_eq!(hint.target.as_ref().unwrap(), relation);
    assert_eq!(hint.equality[0].as_str(), "Customer.Id]");
}

#[test]
fn malformed_native_names_do_not_supply_an_executable_hint_target() {
    let plan = parse(&ESTIMATED.replace(r#"Name="[CustomerId]""#, r#"Name="[First].[Second]""#)).unwrap();
    assert!(plan.index_hints[0].target.is_none(), "a malformed key must not leave a usable target");

    let plan = parse(&ESTIMATED.replace(r#"Schema="[dbo]""#, r#"Schema="[First].[Second]""#)).unwrap();
    assert!(plan.root.children[0].names.relation.is_none());
    assert!(plan.index_hints[0].target.is_none(), "a malformed schema must not look unqualified");
}

#[test]
fn reads_runtime_counters_from_actual_plans() {
    let xml = r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements>
      <StmtSimple StatementText="SELECT 1" StatementSubTreeCost="1" QueryHash="0xAB12">
        <QueryPlan>
          <ThreadStat Branches="1" UsedThreads="2" />
          <MemoryGrantInfo SerialDesiredMemory="1024" GrantedMemory="1024" MaxUsedMemory="1024" />
          <QueryTimeStats CpuTime="80" ElapsedTime="61" />
          <RelOp NodeId="0" PhysicalOp="Sort" LogicalOp="Sort" EstimateRows="10" EstimatedTotalSubtreeCost="1">
            <OutputList />
            <Warnings>
              <SpillToTempDb SpillLevel="1" SpilledThreadCount="1" />
              <SortSpillDetails GrantedMemoryKb="1024" UsedMemoryKb="1024" WritesToTempDb="96" ReadsFromTempDb="96" />
            </Warnings>
            <RunTimeInformation>
              <RunTimeCountersPerThread Thread="1" ActualRows="6000" ActualExecutions="1" ActualElapsedms="40" ActualCPUms="38" ActualLogicalReads="10" ActualPhysicalReads="1" ActualReadAheads="2" />
              <RunTimeCountersPerThread Thread="2" ActualRows="4000" ActualExecutions="1" ActualElapsedms="55" ActualCPUms="41" ActualLogicalReads="12" ActualPhysicalReads="0" ActualReadAheads="0" />
            </RunTimeInformation>
            <Sort Distinct="0" />
          </RelOp>
        </QueryPlan>
      </StmtSimple>
    </Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let mut plan = parse(xml).unwrap();
    assert_eq!(plan.kind, PlanKind::Actual);
    let sort = &plan.root;
    assert_eq!(sort.kind, NodeKind::Sort);
    assert_eq!(sort.act_rows, Some(10_000.0));
    assert_eq!(sort.act_executions, Some(2.0));
    assert_eq!(sort.act_time_ms, Some(55.0));
    assert!(sort.warnings.contains(&PlanWarning::Spill));
    assert!(sort.warnings.contains(&PlanWarning::Misestimate));
    let runtime = sort.runtime.as_ref().unwrap();
    assert_eq!(runtime.cpu_ms, Some(79.0));
    assert_eq!(runtime.logical_reads, Some(22.0));
    assert_eq!(runtime.physical_reads, Some(3.0));
    assert_eq!(runtime.thread_rows, vec![6000.0, 4000.0]);
    assert_eq!(runtime.spill_pages, Some(96.0));
    assert_eq!(plan.props.get("ElapsedMs").map(String::as_str), Some("61"));
    assert_eq!(plan.props.get("CpuMs").map(String::as_str), Some("80"));
    assert_eq!(plan.props.get("UsedThreads").map(String::as_str), Some("2"));
    let summary = actual_summary_for(&plan, Vec::new).unwrap();
    assert_eq!((summary.elapsed_ms, summary.cpu_ms, summary.spilled), (Some(61.0), Some(80.0), true));
    assert_eq!(plan.root.facts().parallel_threads, Some(2));
    plan.edit_portable(|portable| {
        portable.root.props.remove(PARALLEL_THREADS);
        portable.props.clear();
        Ok(())
    })
    .unwrap();
    assert_eq!(plan.root.runs(), 1.0, "native thread facts normalize executions without the display property");
    let summary = actual_summary_for(&plan, Vec::new).unwrap();
    assert_eq!((summary.elapsed_ms, summary.cpu_ms, summary.workers), (Some(61.0), Some(80.0), Some(2.0)));
    assert_eq!((summary.memory_granted_kb, summary.memory_used_kb), (Some(1024.0), Some(1024.0)));
}

#[test]
fn actual_counts_are_totals_and_native_time_units_are_preserved() {
    let xml = r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements>
      <StmtSimple StatementText="SELECT 1" StatementSubTreeCost="20">
        <QueryPlan>
          <MemoryGrantInfo GrantedMemory="1024" MaxUsedMemory="1024" GrantWaitTime="2" />
          <QueryTimeStats CpuTime="900" ElapsedTime="700" UdfCpuTime="500" UdfElapsedTime="450" />
          <RelOp NodeId="0" PhysicalOp="Nested Loops" LogicalOp="Inner Join" EstimateRows="1000" EstimatedTotalSubtreeCost="20">
            <OutputList />
            <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1000" ActualExecutions="1" /></RunTimeInformation>
            <NestedLoops Optimized="0">
              <RelOp NodeId="1" PhysicalOp="Parallelism" LogicalOp="Gather Streams" EstimateRows="1000" EstimatedTotalSubtreeCost="5">
                <OutputList />
                <Warnings><ExchangeSpillDetails WritesToTempDb="640" /></Warnings>
                <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1000" ActualExecutions="1" /></RunTimeInformation>
                <Parallelism>
                  <RelOp NodeId="2" PhysicalOp="Clustered Index Scan" LogicalOp="Clustered Index Scan" EstimateRows="1000" EstimatedRowsRead="500000" TableCardinality="500000" Parallel="1" EstimatedTotalSubtreeCost="4">
                    <OutputList />
                    <RunTimeInformation>
                      <RunTimeCountersPerThread Thread="1" ActualRows="400" ActualRowsRead="250000" ActualExecutions="1" />
                      <RunTimeCountersPerThread Thread="2" ActualRows="600" ActualRowsRead="250000" ActualExecutions="1" />
                    </RunTimeInformation>
                    <IndexScan><Object Database="[db]" Schema="[dbo]" Table="[t]" Index="[pk]" />
                      <Predicate><ScalarOperator ScalarString="[db].[dbo].[t].[a]=(1)" /></Predicate></IndexScan>
                  </RelOp>
                </Parallelism>
              </RelOp>
              <RelOp NodeId="3" PhysicalOp="Table Spool" LogicalOp="Lazy Spool" EstimateRows="50" EstimateRebinds="0" EstimateRewinds="999" EstimatedTotalSubtreeCost="10">
                <OutputList />
                <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="50000" ActualExecutions="1000" ActualRebinds="1" ActualRewinds="999" /></RunTimeInformation>
                <Spool>
                  <RelOp NodeId="4" PhysicalOp="Index Seek" LogicalOp="Index Seek" EstimateRows="50" EstimatedRowsRead="80" EstimatedTotalSubtreeCost="1">
                    <OutputList />
                    <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="0" ActualExecutions="0" /></RunTimeInformation>
                    <IndexScan><Object Database="[db]" Schema="[dbo]" Table="[u]" Index="[ix]" /></IndexScan>
                  </RelOp>
                </Spool>
              </RelOp>
            </NestedLoops>
          </RelOp>
        </QueryPlan>
      </StmtSimple>
    </Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let plan = parse(xml).unwrap();
    assert_eq!(plan.props.get("MemoryGrantWaitMs").map(String::as_str), Some("2"));
    assert_eq!(plan.facts().memory_grant_wait_ms, Some(2.0));
    assert_eq!(plan.props.get("UdfElapsedMs").map(String::as_str), Some("450"));
    let summary = actual_summary_for(&plan, Vec::new).unwrap();
    assert_eq!((summary.cpu_ms, summary.udf_cpu_ms, summary.udf_elapsed_ms), (Some(900.0), Some(500.0), Some(450.0)));
    let gather = &plan.root.children[0];
    // An exchange spill isn't a sort or hash short of memory.
    assert!(!gather.warnings.contains(&PlanWarning::Spill));
    assert_eq!(gather.props.get(EXCHANGE_SPILL).map(String::as_str), Some("true"));
    let scan = &gather.children[0];
    // Rows read is the measured total across threads, like actual rows; the scan ran once on each of two threads,
    // one execution as the estimate counts it, and returned the 1,000 rows it expected.
    assert_eq!(scan.rows_read, Some(500_000.0));
    assert_eq!(scan.props.get(PARALLEL_THREADS).map(String::as_str), Some("2"));
    assert_eq!(scan.runs(), 1.0);
    assert!(!scan.warnings.contains(&PlanWarning::Misestimate));
    assert!(scan.warnings.contains(&PlanWarning::ResidualPredicate));
    let spool = &plan.root.children[1];
    assert_eq!(spool.props.get("ActualRebinds").map(String::as_str), Some("1"));
    assert_eq!(spool.props.get("ActualRewinds").map(String::as_str), Some("999"));
    // Never ran: nothing to compare, and nothing read.
    let never = &spool.children[0];
    assert_eq!(never.runs(), 0.0);
    assert_eq!(never.rows_read, Some(0.0));
    assert!(!never.warnings.contains(&PlanWarning::Misestimate));

    // An estimated plan: EstimatedRowsRead is per execution, so the total multiplies by the executions.
    let estimated = parse(ESTIMATED).unwrap();
    let lookup = &estimated.root.children[1];
    assert_eq!(lookup.est_executions, 40.0);
    assert_eq!(estimated.root.children[0].rows_read, Some(1_800_000.0));
}

#[test]
fn a_time_of_zero_in_a_kept_plan_was_not_recorded() {
    let times = |plan: &PortablePlan| {
        let facts = plan.facts();
        [facts.elapsed_ms, facts.cpu_ms, facts.udf_elapsed_ms, facts.udf_cpu_ms]
    };
    let shown = ["ElapsedMs", "CpuMs", "UdfElapsedMs", "UdfCpuMs"];
    for (ms, kept) in [("0", None), ("7", Some(7.0))] {
        let mut plan = parse(ESTIMATED).unwrap().portable().clone();
        let facts = &mut plan.facts;
        for time in [&mut facts.elapsed_ms, &mut facts.cpu_ms, &mut facts.udf_elapsed_ms, &mut facts.udf_cpu_ms] {
            *time = ms.parse().ok();
        }
        plan.props.extend(shown.map(|key| (key.into(), ms.into())));
        clear_unrecorded_times(&mut plan);
        assert_eq!(times(&plan), [kept; 4]);
        assert!(shown.iter().all(|key| plan.props.contains_key(*key) == kept.is_some()), "{ms}");
    }
}

#[test]
fn native_grant_wait_milliseconds_are_shared_by_typed_facts_and_display() {
    for milliseconds in [0, 2, 320] {
        let grant = format!(r#"<MemoryGrantInfo GrantWaitTime="{milliseconds}" />"#);
        let plan = grant_wait_plan(&grant);
        assert_eq!(plan.kind, PlanKind::Actual);
        assert_eq!(plan.facts().memory_grant_wait_ms, Some(f64::from(milliseconds)));
        assert_eq!(plan.props.get("MemoryGrantWaitMs"), Some(&milliseconds.to_string()));
        // QueryTimeStats measures its own execution interval, not an upper bound on admission delay.
        assert_eq!(plan.facts().elapsed_ms, Some(95.0));
    }
}

#[test]
fn native_grant_wait_missing_or_invalid_is_unknown_in_facts_and_display() {
    let mut grants = vec![String::new(), "<MemoryGrantInfo />".into()];
    for value in ["", "-1", "NaN", "inf", "-inf", "1e309", "invalid"] {
        grants.push(format!(r#"<MemoryGrantInfo GrantWaitTime="{value}" />"#));
    }
    for grant in grants {
        let plan = grant_wait_plan(&grant);
        assert_eq!(plan.facts().memory_grant_wait_ms, None, "{grant}");
        assert!(!plan.props.contains_key("MemoryGrantWaitMs"), "{grant}");
    }
}

fn grant_wait_plan(grant: &str) -> OwnerPlan {
    let xml = format!(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements>
          <StmtSimple StatementText="SELECT 1" QueryHash="0x01" StatementSubTreeCost="1">
            <QueryPlan>{grant}<QueryTimeStats ElapsedTime="95" CpuTime="95" />
              <RelOp NodeId="0" PhysicalOp="Constant Scan" LogicalOp="Constant Scan" EstimateRows="1" EstimatedTotalSubtreeCost="1">
                <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1" ActualExecutions="1" /></RunTimeInformation>
                <ConstantScan />
              </RelOp>
            </QueryPlan>
          </StmtSimple>
        </Statements></Batch></BatchSequence></ShowPlanXML>"#,
    );
    parse_statement(&xml, Some("0x01")).unwrap()
}

#[test]
fn a_measured_zero_rows_read_is_kept() {
    // The scan ran and read nothing (the table is empty now); its estimate of 500,000 rows read is no count.
    let xml = r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements>
      <StmtSimple StatementText="SELECT 1" StatementSubTreeCost="4">
        <QueryPlan>
          <RelOp NodeId="0" PhysicalOp="Clustered Index Scan" LogicalOp="Clustered Index Scan" EstimateRows="1000" EstimatedRowsRead="500000" TableCardinality="500000" EstimatedTotalSubtreeCost="4">
            <OutputList />
            <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="0" ActualRowsRead="0" ActualExecutions="1" /></RunTimeInformation>
            <IndexScan><Object Database="[db]" Schema="[dbo]" Table="[t]" Index="[pk]" />
              <Predicate><ScalarOperator ScalarString="[db].[dbo].[t].[a]=(1)" /></Predicate></IndexScan>
          </RelOp>
        </QueryPlan>
      </StmtSimple>
    </Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let plan = parse(xml).unwrap();
    let scan = &plan.root;
    assert_eq!(scan.rows_read, Some(0.0));
    assert!(!scan.warnings.contains(&PlanWarning::ResidualPredicate), "nothing read, nothing thrown away");
}

#[test]
fn an_operator_without_estimated_rows_has_an_unknown_estimate() {
    let scan = |estimate: &str| {
        parse(&format!(
            r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT 1" StatementSubTreeCost="4">
              <QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" {estimate}
                EstimatedTotalSubtreeCost="4"><RunTimeInformation><RunTimeCountersPerThread Thread="0"
                ActualRows="5000" ActualExecutions="1" /></RunTimeInformation><TableScan /></RelOp></QueryPlan>
            </StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
        ))
        .unwrap()
        .root
        .clone()
    };
    let unknown = scan("");
    assert!(unknown.facts().estimated_rows_unavailable);
    assert_eq!(unknown.misestimate(), None);
    let zero = scan(r#"EstimateRows="0""#);
    assert!(!zero.facts().estimated_rows_unavailable);
    assert_eq!(zero.misestimate(), Some(5000.0));
}

#[test]
fn picks_the_statement_a_query_hash_names() {
    let batch = r#"<ShowPlanXML><BatchSequence><Batch><Statements>
      <StmtSimple StatementText="SELECT big" StatementSubTreeCost="9" QueryHash="0x01">
        <QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="1" EstimatedTotalSubtreeCost="9"><TableScan /></RelOp></QueryPlan>
      </StmtSimple>
      <StmtSimple StatementText="SELECT small" StatementSubTreeCost="1" QueryHash="0x02">
        <QueryPlan><RelOp NodeId="0" PhysicalOp="Index Seek" LogicalOp="Index Seek" EstimateRows="1" EstimatedTotalSubtreeCost="1"><IndexScan /></RelOp></QueryPlan>
      </StmtSimple>
    </Statements></Batch></BatchSequence></ShowPlanXML>"#;
    assert_eq!(parse(batch).unwrap().statement.as_deref(), Some("SELECT big"));
    assert_eq!(parse_statement(batch, Some("0X02")).unwrap().statement.as_deref(), Some("SELECT small"));
    assert_eq!(parse_statement(batch, Some("0x99")).unwrap().statement.as_deref(), Some("SELECT big"));
}

#[test]
fn rejects_documents_without_plans() {
    assert!(parse("<ShowPlanXML/>").is_err());
    assert!(parse("not xml").is_err());
}

fn costly_lookup() -> String {
    ESTIMATED.replace(r#"EstimateRebinds="39""#, r#"EstimateRebinds="3999""#)
}

#[test]
fn a_lookup_cannot_hide_a_distinct_or_unaddressed_index_request() {
    use crate::plan::{MssqlPlanRule, PLAN_HOOKS};
    use culprit_model::plan::{ContributionInput, PlanViewContext};

    let context = PlanViewContext { measurement: None, runs: None, insights: None };
    let lookup = costly_lookup();
    for (reason, xml) in [
        ("no lookup advice", ESTIMATED.to_owned()),
        ("another database", lookup.replacen(r#"Database="[shop]""#, r#"Database="[archive]""#, 1)),
        ("another schema", lookup.replacen(r#"Schema="[dbo]""#, r#"Schema="[audit]""#, 1)),
        ("additional columns", lookup.replace(r#"Name="[Body]""#, r#"Name="[Kind]""#)),
        (
            "different access",
            lookup.replacen(
                r#"<Object Database="[shop]" Schema="[dbo]""#,
                r#"<Object Database="[shop]" Schema="[audit]""#,
                1,
            ),
        ),
        ("different key", lookup.replace(r#"Name="[CustomerId]""#, r#"Name="[Status]""#)),
        (
            "four keys are only a prefix",
            lookup
                .replace(
                    r#"Name="[CustomerId]" ColumnId="2""#,
                    r#"Name="[CustomerId]" /><Column Name="[A]" /><Column Name="[B]" /><Column Name="[C]""#,
                )
                .replace(
                    r#"as [m].[CustomerId],0)=[@p1]""#,
                    r#"as [m].[CustomerId],0)=[@p1] AND [A]=1 AND [B]=1 AND [C]=1 AND [D]=1""#,
                ),
        ),
    ] {
        let plan = parse(&xml).unwrap();
        let input = ContributionInput { plan: plan.portable(), policy: &crate::PLAN_POLICY, context: &context };
        let mut insights = Vec::new();
        (PLAN_HOOKS.unwrap().insights)(input, plan.native(), &mut insights).unwrap();
        assert_eq!(
            insights.iter().filter(|row| row.rule == MssqlPlanRule::MissingIndexHint.id()).count(),
            1,
            "{reason}"
        );
    }
}

#[test]
fn the_owner_hook_uses_the_admitted_plan_and_refuses_a_foreign_plan() {
    use crate::plan::{MssqlPlanRule, PLAN_HOOKS};
    use culprit_model::plan::{ContributionInput, PlanViewContext};

    let context = PlanViewContext { measurement: None, runs: None, insights: None };
    let hook = PLAN_HOOKS.unwrap().insights;
    let estimate = parse(&costly_lookup()).unwrap();
    let input = |plan| ContributionInput { plan, policy: &crate::PLAN_POLICY, context: &context };
    let mut insights = Vec::new();
    // The existing lookup would propose the same keys, suppressing the duplicate hint.
    hook(input(estimate.portable()), estimate.native(), &mut insights).unwrap();
    assert!(insights.iter().any(|row| row.rule == MssqlPlanRule::KeyLookups.id()));
    assert!(!insights.iter().any(|row| row.rule == MssqlPlanRule::MissingIndexHint.id()));

    let plan = parse(&ESTIMATED.replace("Lookup=\"1\"", "Lookup=\"0\"")).unwrap();
    insights.clear();
    hook(input(plan.portable()), plan.native(), &mut insights).unwrap();
    let hint = insights.iter().find(|row| row.rule == MssqlPlanRule::MissingIndexHint.id()).unwrap();
    assert!(
        hint.fix_sql
            .as_ref()
            .unwrap()
            .render(culprit_model::AdviceDisclosure::Granted, crate::PROFILE.dialect(), &crate::GRAMMAR)
            .unwrap()
            .contains("[CustomerId]")
    );

    let mut foreign = plan.portable().clone();
    foreign.engine = culprit_model::EngineId::from_static("test-other");
    let mut insights = Vec::new();
    assert!(
        hook(ContributionInput { plan: &foreign, policy: &crate::PLAN_POLICY, context: &context }, None, &mut insights)
            .is_err()
    );
    assert!(insights.is_empty());
}
