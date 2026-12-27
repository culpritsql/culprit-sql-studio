use super::before_an_index_change;
use crate::PROFILE;
use culprit_model::{IndexStep, ServerPolicyInput};

fn said(version: &str, step: IndexStep<'_>) -> Option<String> {
    let server = ServerPolicyInput {
        product: &crate::PRIMARY_PRODUCT,
        version,
        edition: None,
        platform: None,
        database: "app",
        capabilities: &[],
    };
    let advice = before_an_index_change(server, step)?;
    // Somebody can run the statement from a shared copy, too: it's ours, so nothing in it is hidden.
    assert_eq!(advice.shared(PROFILE.grammar()).unwrap().render(), advice.render());
    Some(advice.render())
}

fn statement(said: &str) -> &str {
    said.split_once('\n').unwrap().1
}

#[test]
fn whoever_drops_an_invalid_index_can_look_for_a_new_build_first() {
    let invalid = ["by_day".to_owned()];
    let step = IndexStep::DropInvalid { indexes: &invalid, read_at: "2026-10-11T12:00:00Z" };
    for (version, list) in [("11.22", "pg_stat_activity"), ("12.1", "pg_stat_progress_create_index")] {
        let said = said(version, step).unwrap();
        assert!(said.contains("Oct 11, 12:00 UTC") && said.contains("by_day"), "{said}");
        let sql = statement(&said);
        assert!(sql.contains(&format!("FROM {list} p")) && sql.contains("indisvalid"), "{sql}");
    }
}

/// The catalog has no row of an index until its `CREATE INDEX` ends, unless that runs concurrently.
#[test]
fn whoever_creates_an_index_can_look_for_a_build_that_isnt_listed() {
    let said = |version| said(version, IndexStep::Create);
    let sql = said("12.1").unwrap();
    assert!(statement(&sql).contains("FROM pg_stat_progress_create_index p"), "{sql}");
    assert_eq!(said("11.22"), None, "it lists no builds");
}
