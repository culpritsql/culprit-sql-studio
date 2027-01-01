use crate::activity::reads::held::fixture::{metadata, procedure};
use crate::activity::reads::held::page_targets::fixture::{
    context, header, page_wait, participant, recordings_of, successful_replies,
};
use crate::activity::reads::roster::fixture::poll;
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;

/// Session 43 writes to the table while session 42 waits for one of its pages. In the second recording the one that waits
/// runs a procedure.
pub fn recordings() -> Vec<Answers> {
    let statement = format!("INSERT INTO dbo.orders(customer) VALUES ('{CUSTOMER_VALUE}')");
    let plan = plan_xml(&statement, "Clustered Index Insert", "Insert", "orders");
    let writer = metadata(43);
    let of = |wait: NativeRow| {
        // Who waits may write as well, and is the first one that the read asks about. It also looks for the wait at the end.
        let asked = [&wait, &writer, &wait];
        let each = |build: fn(usize, &NativeRow) -> NativeRow| {
            asked.iter().enumerate().map(|(ordinal, row)| build(ordinal, row)).collect()
        };
        let plans = [0, 1].map(|ordinal| replace(&payload(&statement, &plan), &[("ordinal", Val::Int(ordinal))]));
        let mut answers = poll(vec![wait.clone(), writer.clone()]);
        answers.extend([
            (&["<writers>"] as &[_], plans.into()),
            (&["/activity/row", "native_observed_at"], each(metadata_point)),
            (&["/activity/row", "session=\"43\""], each(participant)),
        ]);
        answers.extend(recordings_of(wait));
        answers
    };
    let wait = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let in_procedure = replace(&wait, &[("sql_handle", procedure())]);
    vec![of(wait), of(in_procedure)]
}

pub const STATEMENT: &str = "INSERT INTO dbo.orders(id) VALUES (1)";

pub fn plan_xml(statement: &str, physical: &str, logical: &str, object: &str) -> String {
    let statement_type = if logical == "Insert" { "INSERT" } else { "SELECT" };
    format!(
        "<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText=\"{statement}\" StatementType=\"{statement_type}\"><QueryPlan><RelOp NodeId=\"1\" PhysicalOp=\"{physical}\" LogicalOp=\"{logical}\" EstimateRows=\"1\" EstimateRebinds=\"0\" EstimateRewinds=\"0\" EstimateCPU=\"0.001\" EstimateIO=\"0.01\" EstimatedTotalSubtreeCost=\"0.1\" Parallel=\"false\"><Update><Object Database=\"[shop]\" Schema=\"[dbo]\" Table=\"[{object}]\" Index=\"[PK_orders]\"/></Update></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"
    )
}

pub fn write_plan() -> String {
    plan_xml(STATEMENT, "Clustered Index Insert", "Insert", "orders")
}

pub fn metadata_point(ordinal: usize, row: &NativeRow) -> NativeRow {
    let checked = participant(ordinal, row);
    let mut columns = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    for (name, value) in checked.columns() {
        if let Some((_, existing)) = columns.iter_mut().find(|(key, _)| *key == name) {
            *existing = value.clone();
        } else {
            columns.push((name, value.clone()));
        }
    }
    NativeRow::of(&columns)
}

pub fn payload(statement: &str, plan: &str) -> NativeRow {
    NativeRow::of(&[
        ("ordinal", Val::Int(0)),
        ("statement_bytes", Val::Int((statement.encode_utf16().count() * 2) as i64)),
        ("statement", Val::Text(statement.into())),
        ("plan_bytes", Val::Int((plan.encode_utf16().count() * 2) as i64)),
        ("plan", Val::Text(plan.into())),
        ("statement_changing", Val::Bool(false)),
        ("plan_changing", Val::Bool(false)),
        ("encrypted", Val::Bool(false)),
    ])
}

pub fn replies() -> Vec<ReadResult<Vec<NativeRow>>> {
    let wait = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let writer = crate::activity::reads::held::fixture::metadata(43);
    let mut replies = successful_replies(vec![wait.clone()]);
    let healthy = replies[3].as_ref().unwrap().clone();
    replies.extend([
        Ok(vec![metadata_point(0, &writer), metadata_point(1, &wait)]),
        Ok(healthy.clone()),
        Ok(vec![payload(STATEMENT, &write_plan())]),
        Ok(vec![participant(0, &writer), participant(1, &wait)]),
        Ok(healthy),
        Ok(vec![header(0, 4144)]),
        Ok(vec![context()]),
    ]);
    replies
}
