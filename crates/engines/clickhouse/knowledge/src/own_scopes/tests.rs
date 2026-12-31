use super::*;
use crate::evidence::{CLICKHOUSE_OPERATIONAL_SOURCE, ClickHouseRequestIdentity};
use culprit_check_kit::own_conditions::OwnConditions;
use culprit_model::{DatabaseIdentity, SourceContinuity, StateSourceCoverage};
use culprit_protocol::{
    CollectionTarget, SourcePartition,
    own_rows::test_support::{SavedRead, SavedRow},
};

type Read = SavedRead<()>;

/// What one recorded request did.
fn investigation(query_id: &str) -> ClickHouseInvestigation {
    let mut target = DatabaseIdentity::server(crate::ID, "demo", "db.example.test", 8443, Some("node".into()));
    target.incarnation = Some("demo-1".into());
    let request = ClickHouseRequestIdentity {
        node: "node".into(),
        database: "demo".into(),
        query_id: query_id.into(),
        started_us: 1_000_000,
        ended_us: 2_000_000,
    };
    ClickHouseInvestigation { target, request, mentioned: None, table: None, earlier_request: None }
}

fn scope(focus: ClickHouseInvestigation) -> ClickhouseFact {
    ClickhouseFact::ClickHouseInvestigationScope { focus: Box::new(focus) }
}

fn saved() -> Read {
    SavedRead {
        target: investigation("one").target.into(),
        partition: SourcePartition::Target,
        source: CLICKHOUSE_OPERATIONAL_SOURCE.into(),
        snapshot: StateSnapshotDescription {
            dataset: DatasetFields::Operational,
            observed_from: "2026-01-02T03:04:00Z".into(),
            observed_until: "2026-01-02T03:05:00Z".into(),
            records: 0,
            sources: vec![StateSourceCoverage::observed(CLICKHOUSE_OPERATIONAL_SOURCE.into(), 0, true)],
        },
        continuity: SourceContinuity::Unverified,
        bare: false,
    }
}

#[test]
fn a_capture_answers_only_the_question_about_its_own_request() {
    let own = scope(investigation("one"));
    let answers = |read: &Read, selected: Selected<'_, (), ClickhouseFact>| {
        ScopeProof::<_, _, ()>::matches_selection_scope(
            &own,
            read,
            &read.snapshot,
            &CollectionSubject::Database,
            selected,
        )
    };
    assert!(answers(&saved(), Selected::Target(&own)));
    assert!(!answers(&saved(), Selected::Target(&scope(investigation("another")))));
    assert!(!answers(&saved(), Selected::Everything), "a read of the whole database has no scope");
    type Change = fn(&mut Read);
    let others: [(&str, Change); 5] = [
        ("another host", |read| {
            read.target =
                DatabaseIdentity::server(crate::ID, "demo", "other.example.test", 8443, Some("node".into())).into();
        }),
        ("another source", |read| read.source = "system.settings".into()),
        ("the settings", |read| read.snapshot.dataset = DatasetFields::Settings),
        ("one member of a cluster", |read| {
            read.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
        }),
        ("a clock that runs backwards", |read| read.snapshot.observed_until = "2026-01-02T03:03:00Z".into()),
    ];
    for (name, change) in others {
        let mut read = saved();
        change(&mut read);
        assert!(!answers(&read, Selected::Target(&own)), "{name}");
    }
}

/// Core asks each of these alone too, before it has the request.
#[test]
fn a_scope_that_isnt_valid_covers_nothing() {
    let covers = |scope: &ClickhouseFact, read: &Read| scope.snapshot_scope_covers_request(&read.snapshot);
    let own = scope(investigation("one"));
    assert!(covers(&own, &saved()));
    let mut backwards = saved();
    backwards.snapshot.observed_until = "2026-01-02T03:03:00Z".into();
    assert!(!covers(&own, &backwards));
    let mut settings = saved();
    settings.snapshot.dataset = DatasetFields::Settings;
    assert!(!covers(&own, &settings));
    let mut unknown = investigation("one");
    unknown.target.incarnation = None;
    let unknown = scope(unknown);
    assert!(!covers(&unknown, &saved()), "nobody knows which database this was");
    let consistent = |read: &Read| ScopeProof::<_, _, ()>::scope_partition_is_consistent(&own, read, &read.snapshot);
    assert!(consistent(&saved()));
    assert!(!consistent(&settings));
    let accepts = |scope: &ClickhouseFact, subject, dataset: DatasetFields<()>| {
        SelectionTarget::<(), ()>::is_valid_snapshot_selection(scope, &subject, dataset)
    };
    assert!(accepts(&own, CollectionSubject::Database, DatasetFields::Operational));
    assert!(!accepts(&own, CollectionSubject::Database, DatasetFields::Settings));
    assert!(!accepts(&unknown, CollectionSubject::Database, DatasetFields::Operational));
}

#[test]
fn only_the_operational_read_of_one_request_has_a_recipe() {
    let recipe = |fact: &ClickhouseFact, dataset: DatasetFields<()>| {
        SelectionTarget::<(), ()>::selection_recipe_kind(fact, dataset)
    };
    let own = scope(investigation("one"));
    assert_eq!(recipe(&own, DatasetFields::Operational), Some(RecordedExecutionRecipe));
    assert_eq!(recipe(&own, DatasetFields::Settings), None);
    let work = ClickhouseFact::CurrentRequestWork(Box::new(crate::evidence::request_work()));
    assert_eq!(recipe(&work, DatasetFields::Operational), None, "a running request isn't recorded yet");
}

#[test]
fn a_recorded_request_is_looked_up_only_in_the_database_where_it_ran() {
    let selects = |fact: &ClickhouseFact, target: DatabaseIdentity| {
        OwnConditions::<Read, SavedRow>::selects_execution(fact, &CollectionTarget::Database(target))
    };
    let focus = investigation("one");
    let own = scope(focus.clone());
    assert!(selects(&own, focus.target.clone()));
    // The same name after the database was created again: its log is another one.
    let created_again = DatabaseIdentity { incarnation: Some("demo-2".into()), ..focus.target.clone() };
    assert!(!selects(&own, created_again));
    let unknown = ClickHouseInvestigation { target: DatabaseIdentity { incarnation: None, ..focus.target }, ..focus };
    assert!(!selects(&scope(unknown.clone()), unknown.target), "nobody knows which database it ran in");
    let work = ClickhouseFact::CurrentRequestWork(Box::new(crate::evidence::request_work()));
    assert!(!selects(&work, investigation("one").target), "a running request isn't recorded yet");
}

#[test]
fn a_publication_names_the_followed_request_only_by_its_key() {
    let own = scope(investigation("one"));
    let read = saved();
    let shown = |read| PublishedScope::<DatasetFields<()>, ()>::published_scope(&own, read).unwrap();
    let context = shown(ScopedRead::Snapshot(&read.snapshot)).unwrap().to_string();
    assert!(context.contains(&investigation("one").key().unwrap()), "{context}");
    assert!(!context.contains("db.example.test") && !context.contains("demo-1"), "{context}");
    let work = ClickhouseFact::CurrentRequestWork(Box::new(crate::evidence::request_work()));
    let unscoped = PublishedScope::<_, ()>::published_scope(&work, ScopedRead::Snapshot(&read.snapshot));
    assert!(unscoped.unwrap().is_none(), "a row isn't the scope of a read");
}
