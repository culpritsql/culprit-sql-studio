//! A synthetic file population with the same bound context on original and shared observations.
use crate::SnapshotDraft;
use culprit_model::{RedactionStamps, RedactionToken, SensitiveKind, resources::FileIo};
use std::collections::BTreeMap;

pub(crate) fn stamps(selected: &str, files: &[FileIo]) -> RedactionStamps {
    // Preserve the typed file tokens and intentionally unbound rows in these fixtures.
    let mut entries = BTreeMap::new();
    for file in files {
        if let Some(token) = &file.name_token {
            entries.insert((SensitiveKind::FilePath, file.name.clone()), token.clone());
        }
    }
    let mut next = 0u64;
    let mut issue = |kind: SensitiveKind, raw: &str| {
        entries.entry((kind, raw.to_owned())).or_insert_with(|| {
            next += 1;
            RedactionToken::parse(&format!("redacted-{next:064x}")).unwrap()
        });
    };
    issue(SensitiveKind::DatabaseName, selected);
    for file in files {
        file.visit_sensitive(&mut issue);
    }
    RedactionStamps::from_entries(entries)
}

pub(crate) fn bind(snapshot: &mut SnapshotDraft) {
    let files = &snapshot.pressure.as_ref().unwrap().files;
    snapshot.redaction_stamps = Some(stamps(&snapshot.server.database, files));
}
