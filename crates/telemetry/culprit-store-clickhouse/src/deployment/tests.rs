use super::{DeploymentAssets, TableLayout};
use crate::catalog::SchemaCatalog;

#[path = "../../../../../tests/support/telemetry_store/deployment.rs"]
mod shared;

#[test]
fn physical_storage_and_canonical_views_share_one_complete_contract() {
    let assets = DeploymentAssets::new().unwrap();
    let script = assets.script();
    assert_eq!(
        script.matches("CREATE TABLE IF NOT EXISTS").count(),
        SchemaCatalog::new().unwrap().schemas().count() + 1
    );
    assert!(script.contains("Nullable(String)"));
    assert!(!script.contains("HasDataset"));
    assert!(script.contains("DateTime64(9, 'UTC')"));
    assert!(script.contains("Decimal(38, 0)"));
    assert!(script.contains("ORDER BY (RangeId, BatchId, RowOrdinal)"));
    assert!(script.contains("PROJECTION ByResourceTime"));
    for name in [
        "CulpritPublishedV1",
        "CulpritActivityHeadsV1",
        "CulpritSnapshotHeadsV1",
        "CulpritQueryRuntimeV1Rows",
        "CulpritActivityV1Current",
    ] {
        assert!(script.contains(name), "{name}");
    }
    assert!(script.contains(&assets.schema_digest));
    assert!(script.contains("R.ManifestSha256!=M.PublishedManifest"));
    assert!(
        script.contains("GROUP BY RangeId,BatchId,RowOrdinal HAVING count()>1"),
        "two copies of a row are compared"
    );
    assert!(script.contains("QUALIFY FoundRows=any(M.ExpectedRows) AND sum(InvalidRows+"));
    assert!(script.contains("JSONExtractBool(Coverage,'complete_scope')"));
    assert!(script.contains("JSONExtractBool(SourceDescription,'observation','data','coverage','complete_scope')"));
    assert!(script.contains(
        "JSONExtractString(SourceDescription,'observation','data','coverage','state') IN ('collected','empty')"
    ));
    assert!(!script.contains("JSONExtractBool(SourceDescription,'observation','data','complete_scope')"));
    assert!(!script.contains("$TABLE"));
    assert!(!script.contains("$ARGS"));
    assert!(!script.contains("DROP TABLE"));
    assert!(
        DeploymentAssets::with_layout(TableLayout::Replicated)
            .unwrap()
            .script()
            .contains("ENGINE = ReplicatedMergeTree")
    );
}

/// An operator runs these lines by hand. The collector sends nothing while a column is missing or has another type.
#[test]
fn the_guide_changes_the_tables_to_what_they_declare() {
    const TITLE: &str = "\n### Move a collector to 0.7.4\n";
    let guide = include_str!("../../../../../docs/collector.md");
    assert_eq!(guide.matches(TITLE).count(), 1, "two sections can contradict each other");
    let (_, section) = guide.split_once(TITLE).unwrap();
    let (section, _) = section.split_once("\n### ").unwrap();
    let catalog = SchemaCatalog::new().unwrap();
    let assets = DeploymentAssets::new().unwrap();
    let one_line = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let statements: Vec<_> = section.split("ALTER TABLE ").skip(1).collect();
    assert!(!statements.is_empty());
    for statement in statements {
        let (statement, _) = statement.split_once(';').unwrap();
        let (table, changes) = statement.split_once(char::is_whitespace).unwrap();
        let declared = catalog.tables().find(|schema| schema.table() == table).expect(table).columns();
        let created = format!("CREATE TABLE IF NOT EXISTS `{table}` (");
        let created = assets.commands.iter().find(|command| command.starts_with(&created)).expect(table);
        let created = one_line(&created.replace('`', ""));
        let changes = one_line(changes);
        // What the server writes again has to say nothing about the shape of the table.
        if ["UPDATE ", "MATERIALIZE PROJECTION "].iter().any(|again| changes.starts_with(again)) {
            assert!(
                changes.ends_with("SETTINGS mutations_sync=2"),
                "{changes} has to be done before the next statement"
            );
            continue;
        }
        let starts = ["ADD ", "MODIFY ", "DROP "];
        for change in changes.split(", ").fold(Vec::<String>::new(), |mut changes, part| {
            match changes.last_mut().filter(|_| starts.iter().all(|start| !part.starts_with(start))) {
                Some(change) => change.extend([", ", part]),
                None => changes.push(part.into()),
            }
            changes
        }) {
            let added = ["ADD COLUMN IF NOT EXISTS ", "MODIFY COLUMN ", "ADD PROJECTION IF NOT EXISTS "];
            if let Some(added) = added.iter().find_map(|added| change.strip_prefix(added)) {
                let kept = |end: &str| created.contains(&format!(" {added}{end}"));
                assert!(kept(",") || kept(" )"), "{table}: {added}");
            } else if let Some(name) = change.strip_prefix("DROP COLUMN IF EXISTS ") {
                assert!(declared.iter().all(|column| column.name != name), "{table}.{name} is in use");
            } else {
                assert_eq!(change, "DROP PROJECTION IF EXISTS ByResourceTime", "{table}");
            }
        }
    }
}
