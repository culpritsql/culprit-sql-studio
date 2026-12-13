use super::{execute, home};

#[test]
fn cli_plan_text_labels_the_measured_winner_and_share() {
    let h = home("measured-operator-text");
    let captured = super::repo().join("crates/culprit-workspace/tests/insights/mssql-grant.sqlplan");
    let output = execute(&h, &["--format", "text", "plan", "show", captured.to_str().unwrap()], None);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Most operator time: Sort · 18 ms (46% of timed operators)"), "{text}");
}
