use super::before_an_index_change;
use crate::PROFILE;
use culprit_model::{IndexStep, ServerPolicyInput, UnfinishedIndexOperation, i18n::Message};

fn advice(step: IndexStep<'_>) -> Option<Message> {
    let server = ServerPolicyInput {
        product: &crate::PRIMARY_PRODUCT,
        version: "16.0.4135.4",
        edition: None,
        platform: None,
        database: "app",
        capabilities: &[],
    };
    before_an_index_change(server, step)
}

fn said(step: IndexStep<'_>) -> Option<String> {
    advice(step).map(|said| said.render())
}

/// Somebody can run the statement from a shared copy, too: it's ours, so nothing in it is hidden.
#[test]
fn whoever_builds_an_index_can_look_for_another_build_first() {
    for step in [IndexStep::Create, IndexStep::Rebuild] {
        let advice = advice(step).unwrap();
        let said = advice.render();
        assert_eq!(advice.shared(PROFILE.grammar()).unwrap().render(), said);
        let (_, sql) = said.split_once('\n').unwrap();
        assert!(sql.starts_with("SELECT ") && sql.contains("sys.dm_db_index_operational_stats"), "{sql}");
        assert!(sql.contains("sys.internal_tables"), "the server's own tables are no builds");
    }
    let invalid = ["by_day".to_owned()];
    let step = IndexStep::DropInvalid { indexes: &invalid, read_at: "2026-10-11T12:00:00Z" };
    assert_eq!(said(step), None, "a build that fails leaves nothing behind");
}

/// While it's paused, any other `CREATE INDEX`, `ALTER INDEX … REBUILD` or `DROP INDEX` on the table fails with error
/// 10637. While it runs, a `CREATE INDEX` fails with error 1912, and a `DROP INDEX` waits.
#[test]
fn an_operation_that_hasnt_ended_says_how_to_end_it() {
    let said = |paused, name: &str| {
        let started_at = "2026-10-11T09:30:00Z".to_owned();
        let unfinished = UnfinishedIndexOperation { index: name.into(), paused, started_at, percent_done: 40 };
        said(IndexStep::Change { schema: "dbo", table: "Order Lines", unfinished: &unfinished })
    };
    let paused = said(true, "by]day").unwrap();
    for part in ["by]day", "Oct 11, 09:30 UTC", "40%", "10637", "paused"] {
        assert!(paused.contains(part), "{part} is missing in {paused}");
    }
    let target = "ALTER INDEX [by]]day] ON [dbo].[Order Lines] ";
    assert!(["RESUME", "ABORT"].iter().all(|end| paused.contains(&format!("{target}{end}"))), "{paused}");
    let running = said(false, "by_day").unwrap();
    assert!(running.contains("running") && running.contains("1912"), "{running}");
    assert!(!running.contains("RESUME") && !running.contains("10637"), "{running}");
    assert_eq!(said(true, ""), None, "it can't be named");
}
