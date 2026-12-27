//! A shared copy exists to be opened by somebody else. The handles of SQL Server are withheld in it, and a reader still
//! has to see which of its statements are the same.
use super::*;
use crate::test_support::shared_copy::{HANDLES, Handles, OTHER_HANDLES, with_cached_statements};
use culprit_core::Report;
use culprit_mssql::facts::scan::statement_grants;
use culprit_mssql_portable::{Handle, reports::statements::CachedStatementIdentity};
use culprit_workspace::{AgentAccess, NewConnection, reports};
use std::path::PathBuf;

fn save(saved: &SavedWorkspace, report: &Report) {
    let ws = &saved.workspace;
    ws.connections()
        .add(NewConnection {
            name: "shop".into(),
            input: "mssql://reader@fixture.invalid/shop".into(),
            engine: Some(culprit_portable_roster::engine_ids::MSSQL),
            ..Default::default()
        })
        .unwrap();
    ws.set_agent_access("shop", AgentAccess::Stats).unwrap();
    reports::save_for_connection(ws, "shop", report).unwrap();
}

/// The file that `findings --format json` writes about a scan, and the scan.
async fn shared(handles: Handles, executions: u32) -> (SavedWorkspace, Report, PathBuf) {
    let engine = culprit_portable_roster::engine_ids::MSSQL;
    let saved = SavedWorkspace::new();
    let scan = disclosure_snapshot::marked_snapshot(&engine);
    let scan = with_cached_statements(scan, handles, disclosure_probe::VALUE, executions);
    let roster = saved.workspace.roster();
    let owner = roster.require(&engine).unwrap();
    let report = culprit_core::analysis::analyze_admitted(scan, &[], roster, owner).unwrap();
    save(&saved, &report);
    let copy = saved.publish(&["--format", "json", "findings", "shop"]).await;
    for handle in handles.all() {
        assert!(!copy.contains(&handle[2..]), "{handle}");
    }
    assert_eq!(disclosure_probe::violation(&copy), None);
    let path = saved.root.path().join("copy.json");
    std::fs::write(&path, copy).unwrap();
    (saved, report, path)
}

fn statements(report: &Report) -> Vec<&CachedStatementIdentity> {
    let reads = statement_grants(&report.snapshot);
    reads.flat_map(|read| &read.observations).map(|row| &row.context.identity).collect()
}

fn grants_too_large(report: &Report) -> Vec<&culprit_core::Finding> {
    report.findings.iter().filter(|finding| finding.facts.original_row.is_some()).collect()
}

#[tokio::test]
async fn a_shared_copy_is_opened_from_the_command_line_and_over_mcp_with_the_statements_that_it_names() {
    let (_theirs, original, path) = shared(HANDLES, 40).await;
    let found = grants_too_large(&original);
    assert_eq!(found.len(), 2, "one for each plan");

    let mine = SavedWorkspace::new();
    let copy = mine.workspace.reports().analyze_file(&path).unwrap();
    let [first, second] = statements(&copy)[..] else { panic!("both statements are in the copy") };
    assert_eq!(first.sql_handle, second.sql_handle, "both plans are of one batch");
    assert_ne!(first.plan_handle, second.plan_handle);
    assert!(!first.same_statement(second));
    let handles = [&first.sql_handle, &first.plan_handle, &second.plan_handle];
    assert!(handles.iter().all(|handle| handle.for_the_server().is_none()), "no server can be asked with them");

    let opened = grants_too_large(&copy);
    let ids = |found: &[&culprit_core::Finding]| found.iter().map(|finding| finding.id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&opened), ids(&found));
    let read = statement_grants(&copy.snapshot).next().unwrap();
    for finding in &opened {
        let row = finding.facts.original_row.as_ref().unwrap();
        assert_eq!(row.snapshot_key, read.key().unwrap());
        assert_eq!(statements(&copy).iter().filter(|statement| statement.columns() == row.named_by).count(), 1);
    }

    let analyzed = mine.json(&["--format", "json", "analyze", path.to_str().unwrap()]).await;
    let analyzed = analyzed["findings"].as_array().unwrap();
    save(&mine, &copy);
    let server = culprit_mcp::CulpritMcp::new(mine.workspace.clone(), Default::default());
    for id in ids(&found) {
        assert!(analyzed.iter().any(|finding| finding["id"] == id.as_str()), "{id}");
        let shown = mine.json(&["--format", "json", "show", "shop", id.as_str()]).await;
        assert_eq!(shown["finding"]["id"], id.as_str());
        let arguments = serde_json::json!({ "connection": "shop", "id": id });
        let reply = server.handle("contract", "finding", arguments.as_object().unwrap().clone()).await;
        assert_ne!(reply.is_error, Some(true), "{reply:?}");
        assert!(reply.content[0].as_text().unwrap().text.contains(id.as_str()));
    }
}

#[tokio::test]
async fn two_shared_copies_never_have_the_same_statement_even_if_both_call_one_withheld_1() {
    let mine = SavedWorkspace::new();
    let mut copies = Vec::new();
    for (handles, executions) in [(HANDLES, 40), (OTHER_HANDLES, 41)] {
        let (_theirs, _, path) = shared(handles, executions).await;
        assert!(std::fs::read_to_string(&path).unwrap().contains("withheld-1"));
        copies.push(mine.workspace.reports().analyze_file(&path).unwrap());
    }
    let [one, other] = &copies[..] else { unreachable!() };
    for (left, right) in statements(one).iter().zip(statements(other)) {
        let name = |statement: &CachedStatementIdentity| statement.row_name().unwrap().into_text();
        assert_eq!(name(left), name(right), "a reader sees the same of both");
        assert!(!left.same_statement(right));
        let handles =
            |statement: &CachedStatementIdentity| [statement.sql_handle.clone(), statement.plan_handle.clone()];
        let [left, right]: [[Handle; 2]; 2] = [handles(left), handles(right)];
        assert!(left.iter().all(|handle| !right.contains(handle)));
    }
}
