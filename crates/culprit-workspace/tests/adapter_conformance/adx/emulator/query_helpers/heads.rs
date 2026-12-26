//! Controlled post-proof interpretation rows exercise the same generated head selector, not a second algorithm.
use super::*;

pub(super) async fn assert_selection(emulator: &Emulator, commands: &[String]) {
    assert_eq!(
        columns(emulator, "FriendlySmokeHeads").await,
        columns(emulator, "FriendlySmokeHeadBasis").await,
        "head selection preserves every original output column and type"
    );
    let different_detail =
        format!("iff(DetailSha256 == \"{}\",\"{}\",\"{}\")", "f".repeat(64), "e".repeat(64), "f".repeat(64));
    for (name, input, expected) in [
        (
            "FriendlySmokeHeadDuplicate",
            " | mv-expand CulpritHeadCase=dynamic([0,1]) | project-away CulpritHeadCase".to_owned(),
            1,
        ),
        (
            "FriendlySmokeHeadLatestConflict",
            format!(
                " | mv-expand CulpritHeadCase=dynamic([0,1]) to typeof(long) | extend DetailSha256=iff(CulpritHeadCase == 1,{different_detail},DetailSha256) | project-away CulpritHeadCase"
            ),
            0,
        ),
        (
            "FriendlySmokeHeadNoOlderFallback",
            format!(
                " | mv-expand CulpritHeadCase=dynamic([0,1,2]) to typeof(long) | extend RecordedAt=iff(CulpritHeadCase == 0,RecordedAt,RecordedAt+1s),DetailSha256=iff(CulpritHeadCase == 2,{different_detail},DetailSha256) | project-away CulpritHeadCase"
            ),
            0,
        ),
        ("FriendlySmokeHeadUnknownClock", " | extend RecordedAt=datetime(null)".to_owned(), 0),
    ] {
        let head = head(commands, name, &format!("(FriendlySmokeHeadBasis(Episodes,asof){input})"));
        emulator.management(true, &head);
        assert_eq!(count(emulator, &format!("{name}({EVERY_EPISODE},now())")).await, expected, "{name}");
    }
    newer_revision_by_other_rules(emulator, commands).await;
}
async fn columns(emulator: &Emulator, name: &str) -> Vec<Vec<Value>> {
    emulator
        .values(
            format!(
                "{name}({EVERY_EPISODE},now()) | getschema | project ColumnName,ColumnType | sort by ColumnName asc"
            ),
            BTreeMap::new(),
            vec![
                Column { column_name: "ColumnName".into(), column_type: "string".into() },
                Column { column_name: "ColumnType".into(), column_type: "string".into() },
            ],
        )
        .await
}
fn head(commands: &[String], name: &str, input: &str) -> String {
    let head = matrix::copied(commands, "FriendlySmokeHeads", name);
    assert_eq!(head.matches("FriendlySmokeHeadBasis(Episodes,asof)").count(), 1);
    head.replacen("FriendlySmokeHeadBasis(Episodes,asof)", input, 1)
}
async fn newer_revision_by_other_rules(emulator: &Emulator, commands: &[String]) {
    let mut basis = matrix::copied(commands, "FriendlySmokeHeadBasis", "FriendlySmokeHeadRawRevisionBasis");
    let original = "let Rows=OriginalRows;";
    assert_eq!(basis.matches(original).count(), 1);
    // Keep the real eligibility/completeness proof. Only this synthetic census's rows gain a newer raw
    // revision, which only rules other than the configured ones analyzed.
    basis = basis.replacen(original,
        "let Rows=OriginalRows | mv-expand CulpritHeadRevision=dynamic([0,1]) to typeof(long) | extend Revision=Revision+todecimal(CulpritHeadRevision),RulesVersion=iff(CulpritHeadRevision == 1,\"not-the-configured-rules\",RulesVersion) | project-away CulpritHeadRevision;", 1);
    emulator.management(true, &basis);
    let head = head(commands, "FriendlySmokeHeadOtherRules", "FriendlySmokeHeadRawRevisionBasis(Episodes,asof)");
    emulator.management(true, &head);
    for (revision, expected) in [(1, 0), (2, 1)] {
        let call =
            format!("FriendlySmokeHeadOtherRules({EVERY_EPISODE},now()) | where Revision == todecimal({revision})");
        let why = "the newest state of an incident is shown, whichever rules analyzed it";
        assert_eq!(count(emulator, &call).await, expected, "revision {revision}: {why}");
    }
}
