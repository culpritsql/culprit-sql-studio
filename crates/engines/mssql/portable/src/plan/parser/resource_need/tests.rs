use super::*;

fn plan(steps: &str) -> String {
    format!(
        r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements>
<StmtSimple StatementText="SELECT 1"><QueryPlan><MemoryGrantInfo SerialRequiredMemory="3392" SerialDesiredMemory="492440"/>
{steps}</QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    )
}

fn relop(node: u32, operator: (&str, &str), rows: &str, asks: bool, inside: &str) -> String {
    let (physical, logical) = operator;
    let share = if asks { r#"<MemoryFractions Input="0.5" Output="0.5"/>"# } else { "" };
    format!(
        r#"<RelOp NodeId="{node}" PhysicalOp="{physical}" LogicalOp="{logical}" EstimateRows="{rows}" AvgRowSize="100">{share}<Any>{inside}</Any></RelOp>"#
    )
}

fn scan(node: u32, table: &str, rows: &str) -> String {
    let object = format!(r#"<Object Database="[app]" Schema="[dbo]" Table="[{table}]"/>"#);
    relop(node, ("Table Scan", "Table Scan"), rows, false, &object)
}

fn named(step: &KeepingStep) -> (u32, &str, f64, Vec<&str>) {
    (step.node, &step.name, step.rows, step.tables.iter().map(String::as_str).collect())
}

/// As SQL Server 2022 writes the plan of an aggregate over a sort over a hash join.
#[test]
fn only_a_step_with_a_share_of_the_memory_asked_for_it() {
    let inputs = scan(4, "small", "1000") + &scan(5, "large", "9e+06");
    let join = relop(3, ("Hash Match", "Inner Join"), "8e+06", true, &inputs);
    let sort = relop(2, ("Sort", "TopN Sort"), "50", true, &join);
    let merge = relop(1, ("Merge Join", "Inner Join"), "50", false, &sort);
    let need = resource_need(&plan(&relop(0, ("Hash Match", "Partial Aggregate"), "7", true, &merge))).unwrap();
    assert_eq!(need.desired_kibibytes, Some(492_440));
    let both = vec!["dbo.small", "dbo.large"];
    assert_eq!(
        need.steps.iter().map(named).collect::<Vec<_>>(),
        [
            // It sorts what it reads, whatever it returns.
            (2, "TopN Sort", 8e6, both.clone()),
            // It keeps its first input, and only compares the second with it.
            (3, "Hash Match (Inner Join)", 1_000.0, both.clone()),
            // It keeps one row for each group.
            (0, "Hash Match (Partial Aggregate)", 7.0, both),
        ]
    );
}

/// As SQL Server 2022 writes the plan of an insert that got 112 MB: the amount in the plan is 0.
#[test]
fn an_insert_into_a_table_stored_by_columns_needs_memory_that_the_plan_leaves_out() {
    let write = |logical, storage| {
        let object = format!(r#"<Object Database="[app]" Schema="[dbo]" Table="[facts]" Storage="{storage}"/>"#);
        let body = object + &scan(1, "staged", "120000");
        let xml = plan(&relop(0, ("Clustered Index Insert", logical), "120000", false, &body));
        let need = resource_need(&xml).unwrap();
        // Whoever compares two plans learns the same.
        let parsed = super::super::parse(&xml).unwrap().plan.facts;
        assert_eq!(parsed.memory_desired_is_partial, need.compresses_into.is_some());
        need
    };
    let need = write("Insert", "ColumnStore");
    assert_eq!((need.compresses_into.as_deref(), need.steps.len()), (Some("dbo.facts"), 0));
    assert_eq!(write("Insert", "RowStore").compresses_into, None);
    assert_eq!(write("Update", "ColumnStore").compresses_into, None, "the plan counts the memory of an update");
}

#[test]
fn a_plan_that_needs_no_memory_has_no_step_and_what_is_no_plan_has_no_answer() {
    let need = resource_need(&plan(&scan(0, "items", "10"))).unwrap();
    assert!(need.steps.is_empty());
    let many = (1..5).map(|at| scan(at, &format!("t{at}"), "1")).collect::<String>();
    let of_many = resource_need(&plan(&relop(0, ("Sort", "Sort"), "4", true, &many))).unwrap();
    assert_eq!(named(&of_many.steps[0]), (0, "Sort", 1.0, vec![]), "a list of many tables helps nobody");
    for no_plan in ["", "<a", "<ShowPlanXML/>", r#"<StmtSimple StatementText="WAITFOR"/>"#] {
        assert_eq!(resource_need(no_plan), None, "{no_plan}");
    }
}
