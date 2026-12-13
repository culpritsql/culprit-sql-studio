use culprit_core::{ChangeEvent, IndexStat, SnapshotDraft as Snapshot};
use culprit_model::events::{EventAction, EventKind};
use culprit_model::reports::drift::{DriftItem, DriftKind, DriftPresence};

use super::{names, snapshot};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Same,
    Redefined,
    Renamed,
    Disabled,
}

fn index_fixture(engine: &str) -> Snapshot {
    let mut snapshot = snapshot(&format!("{engine}-demo.json"));
    snapshot.indexes.truncate(1);
    let index = &mut snapshot.indexes[0];
    index.name = "ix_review".into();
    index.kind = "btree".into();
    index.columns = names(&["bucket", "amount"]);
    index.include.clear();
    index.filter = None;
    index.definition = None;
    index.is_unique = false;
    index.is_primary_key = false;
    index.is_clustered = false;
    index.is_disabled = false;
    index.opclasses = None;
    index.docdb = None;
    snapshot
}

fn assert_index_change(
    case: &str,
    base: &Snapshot,
    before: impl FnOnce(&mut IndexStat),
    after: impl FnOnce(&mut IndexStat),
    expected: Change,
) {
    let mut a = base.clone();
    let mut b = a.clone();
    a.taken_at = "2026-10-12T10:00:00Z".into();
    b.taken_at = "2026-10-12T12:00:00Z".into();
    before(&mut a.indexes[0]);
    after(&mut b.indexes[0]);

    let (drift, history) = index_changes(&a, &b);
    let (presence, action) = match expected {
        Change::Same => (None, None),
        Change::Redefined => (Some(DriftPresence::Different), Some(EventAction::Changed)),
        Change::Renamed => (Some(DriftPresence::Renamed), Some(EventAction::Changed)),
        Change::Disabled => (Some(DriftPresence::Different), Some(EventAction::Dropped)),
    };
    assert_eq!(
        drift.iter().map(|item| item.presence).collect::<Vec<_>>(),
        presence.into_iter().collect::<Vec<_>>(),
        "{case}"
    );
    assert_eq!(history.len(), usize::from(action.is_some()), "{case}: {history:?}");
    if let Some(event) = history.first() {
        assert_eq!(event.action, action, "{case}");
        assert_eq!(event.minor, expected == Change::Renamed, "{case}");
    }
}

fn index_changes(before: &Snapshot, after: &Snapshot) -> (Vec<DriftItem>, Vec<ChangeEvent>) {
    let drift = {
        let previous: &culprit_core::Report = &{
            let snapshot = before.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let current: &culprit_core::Report = &{
            let snapshot = after.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let previous_roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&previous.snapshot.server.engine)).unwrap();
        let current_roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&current.snapshot.server.engine)).unwrap();
        let previous_owner = previous_roster.require(&previous.snapshot.server.engine).unwrap();
        let current_owner = current_roster.require(&current.snapshot.server.engine).unwrap();
        culprit_core::analysis::drift_in(
            previous,
            current,
            culprit_model::engine_access::EngineAccess::admitted(previous_owner),
            culprit_model::engine_access::EngineAccess::admitted(current_owner),
        )
    };
    let history = {
        let snapshot: &culprit_core::SnapshotDraft = after;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::history_diff::diff_in(
            Some(before),
            snapshot,
            vec![],
            culprit_model::engine_access::EngineAccess::admitted(owner),
        )
    };
    (
        drift.items.into_iter().filter(|item| item.kind == DriftKind::Index).collect(),
        history.into_iter().filter(|event| event.kind == EventKind::Index).collect(),
    )
}

#[test]
fn schema_views_agree_on_index_definition_fields() {
    use Change::*;
    type Edit = fn(&mut IndexStat);

    let pg = index_fixture("postgres");
    let sqlite = index_fixture("sqlite");
    let sql_server = index_fixture("mssql");
    let cases: &[(&str, &Snapshot, Edit, Edit, Change)] = &[
        ("key column", &pg, |_| {}, |i| i.columns[0] = "tag".into(), Redefined),
        ("key order", &pg, |_| {}, |i| i.columns.reverse(), Redefined),
        ("key direction", &pg, |_| {}, |i| i.columns[0] = "bucket DESC".into(), Redefined),
        ("operator class", &pg, |_| {}, |i| i.opclasses = Some(names(&["text_pattern_ops", ""])), Redefined),
        ("include added", &sql_server, |_| {}, |i| i.include = names(&["tag", "enabled"]), Redefined),
        (
            "include order",
            &sql_server,
            |i| i.include = names(&["tag", "enabled"]),
            |i| i.include = names(&["enabled", "tag"]),
            Same,
        ),
        ("uniqueness", &pg, |_| {}, |i| i.is_unique = true, Redefined),
        ("access method", &pg, |_| {}, |i| i.kind = "brin".into(), Redefined),
        ("rename", &pg, |_| {}, |i| i.name = "ix_renamed".into(), Renamed),
        ("disable", &sql_server, |_| {}, |i| i.is_disabled = true, Disabled),
        ("all default operator classes", &pg, |_| {}, |i| i.opclasses = Some(names(&["", ""])), Same),
        (
            "primary versus unique",
            &pg,
            |i| i.is_unique = true,
            |i| {
                i.is_unique = true;
                i.is_primary_key = true;
            },
            Same,
        ),
        (
            "expression literal case",
            &sqlite,
            |i| i.columns = names(&["(bucket || 'A')"]),
            |i| i.columns = names(&["(bucket || 'a')"]),
            Same,
        ),
        ("catalog key name case", &pg, |i| i.columns = names(&["Region"]), |i| i.columns = names(&["region"]), Same),
    ];
    for &(label, base, before, after, change) in cases {
        assert_index_change(label, base, before, after, change);
    }
}

#[test]
fn schema_views_agree_on_partial_index_predicate_spelling() {
    use Change::*;

    let sqlite = index_fixture("sqlite");
    for (before, after, change) in [
        ("amount > 1", "amount > 2", Redefined),
        ("amount>1", "amount > 1", Same),
        ("amount IS NOT NULL", "AMOUNT is not null", Same),
        ("amount > 1", "(amount > 1)", Same),
        ("amount > 1", "((amount > 1))", Same),
        ("amount>1", "amount /* comment */ > -- comment\n 1", Same),
        ("(bucket = 1 OR amount > 1) AND enabled = 1", "bucket = 1 OR (amount > 1 AND enabled = 1)", Redefined),
        ("tag = 'A'", "tag = 'a'", Redefined),
        ("tag = 'North West'", "tag = 'NorthWest'", Redefined),
        ("\"Tag\" = 'A'", "\"tag\" = 'A'", Redefined),
        ("(amount > 1) AND enabled = 1", "amount > 1 AND enabled = 1", Redefined),
    ] {
        let set = |index: &mut IndexStat, predicate: &str| {
            index.filter = Some(predicate.into());
            index.definition = Some(format!("CREATE INDEX ix_review ON t (bucket, amount) WHERE {predicate}"));
        };
        assert_index_change(before, &sqlite, |i| set(i, before), |i| set(i, after), change);
    }
    assert_index_change(
        "unfiltered versus partial",
        &sqlite,
        |_| {},
        |i| i.filter = Some("amount > 1".into()),
        Redefined,
    );
    assert_index_change(
        "SQL Server predicate can bind two columns that differ only by case",
        &index_fixture("mssql"),
        |i| i.filter = Some("Tag = 1 AND [Enabled] = 1".into()),
        |i| i.filter = Some("tag = 1 AND [Enabled] = 1".into()),
        Redefined,
    );
}

#[test]
fn schema_views_compare_optional_evidence_when_both_sides_have_it() {
    use Change::*;
    let mut yugabyte = snapshot("yugabyte-demo.json");
    let hash_index =
        yugabyte.indexes.iter().find(|i| i.docdb.as_ref().is_some_and(|d| !d.hash_columns.is_empty())).unwrap();
    yugabyte.indexes = vec![hash_index.clone()];
    assert_index_change("storage reading lost", &yugabyte, |_| {}, |i| i.docdb = None, Same);
    assert_index_change("storage reading gained", &yugabyte, |i| i.docdb = None, |_| {}, Same);
    assert_index_change(
        "known hash to range",
        &yugabyte,
        |_| {},
        |i| {
            i.docdb.as_mut().unwrap().hash_columns.clear();
            i.definition = i.definition.as_ref().map(|d| d.replace(" HASH", " ASC"));
        },
        Redefined,
    );
}

#[test]
fn missing_sharding_on_another_index_cannot_hide_a_known_redefinition() {
    let mut before = snapshot("yugabyte-demo.json");
    let mut known =
        before.indexes.iter().find(|i| i.docdb.as_ref().is_some_and(|d| !d.hash_columns.is_empty())).unwrap().clone();
    known.name = "ix_known".into();
    known.is_primary_key = false;
    known.is_clustered = false;
    known.definition = Some("CREATE UNIQUE INDEX ix_known ON public.customers USING lsm (id HASH)".into());
    let mut unknown = known.clone();
    unknown.name = "ix_unknown".into();
    unknown.docdb = None;
    unknown.definition = Some("CREATE UNIQUE INDEX ix_unknown ON public.customers USING lsm (id HASH)".into());
    before.indexes = vec![known, unknown];
    before.taken_at = "2026-10-12T10:00:00Z".into();
    let mut after = before.clone();
    after.taken_at = "2026-10-12T12:00:00Z".into();
    after.indexes[0].docdb.as_mut().unwrap().hash_columns.clear();
    after.indexes[0].definition = Some("CREATE UNIQUE INDEX ix_known ON public.customers USING lsm (id ASC)".into());

    let (drift, history) = index_changes(&before, &after);
    let [item] = drift.as_slice() else { panic!("{drift:?}") };
    assert_eq!(item.presence, DriftPresence::Different);
    assert_eq!(item.subject, "public.customers.ix_known");
    let [event] = history.as_slice() else { panic!("{history:?}") };
    assert_eq!(event.object.as_deref(), Some("ix_known"));
    assert_eq!(event.action, Some(EventAction::Changed));
    assert!(!event.minor);

    before.indexes.remove(0);
    after.indexes.remove(0);
    after.indexes[0].name = "ix_unobserved".into();
    let (drift, history) = index_changes(&before, &after);
    assert_eq!(drift.len(), 2);
    assert!(drift.iter().any(|item| item.presence == DriftPresence::OnlyA));
    assert!(drift.iter().any(|item| item.presence == DriftPresence::OnlyB));
    assert_eq!(history.len(), 2);
    assert!(history.iter().any(|event| event.action == Some(EventAction::Created)));
    assert!(history.iter().any(|event| event.action == Some(EventAction::Dropped)));
}

#[test]
fn redacted_predicates_keep_each_views_legacy_display_comparison() {
    let mut before = index_fixture("sqlite");
    // Shared history compares only a stamped file and database. Two unstamped
    // placeholders must not establish a match.
    let identity = before.database_identity();
    let culprit_model::DatabaseLocation::File { path } = identity.location else { panic!("expected a file") };
    before.redaction_stamps = Some(culprit_model::RedactionStamps::from_entries(
        [
            ((culprit_model::SensitiveKind::FilePath, path.clone()), crate::check_analysis::fixture_file_token(&path)),
            (
                (culprit_model::SensitiveKind::DatabaseName, identity.database.clone()),
                crate::check_analysis::fixture_file_token(&identity.database),
            ),
        ]
        .into(),
    ));
    before.taken_at = "2026-10-12T10:00:00Z".into();
    let mut after = before.clone();
    after.taken_at = "2026-10-12T12:00:00Z".into();
    before.indexes[0].filter = Some("amount>1".into());
    after.indexes[0].filter = Some(" (( AMOUNT > 1 )) ".into());
    let roster = culprit_portable_roster::builtin_subset(&[before.server.engine.clone()]).unwrap();
    let [shared_before, shared_after] = [&before, &after].map(|snapshot| {
        let admitted = culprit_core::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
        culprit_core::redact::redact_snapshot_in(&admitted).unwrap()
    });
    assert!(shared_before.same_database(&shared_after));
    let (drift, history) = index_changes(&shared_before, &shared_after);
    assert!(drift.is_empty(), "{drift:?}");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].action, Some(EventAction::Changed));

    before.indexes[0].filter = Some("amount > 1".into());
    after.indexes[0].filter = Some("amount < 1".into());
    let mut shared_after = {
        let snapshot: &culprit_core::SnapshotDraft = &after;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        culprit_core::redact::redact_snapshot_in(&culprit_core::ResolvedSnapshot::resolve(snapshot, &roster).unwrap())
            .unwrap()
    };
    assert_eq!(shared_after.indexes[0].filter.as_deref(), Some("amount < ?"));
    let (drift, history) = index_changes(&before, &shared_after);
    assert_eq!(drift.len(), 1);
    assert_eq!(drift[0].presence, DriftPresence::Different);
    assert!(history.is_empty(), "{history:?}");

    // Replay the masked index with the scan's native identity to exercise admitted history.
    shared_after.server = before.server.clone();
    shared_after.identity = before.identity.clone();
    let (drift, history) = index_changes(&before, &shared_after);
    assert_eq!(drift.len(), 1);
    assert_eq!(drift[0].presence, DriftPresence::Different);
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].action, Some(EventAction::Changed));
}
