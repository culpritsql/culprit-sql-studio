//! A question about one table, plan or page is asked only of the dataset that can answer it.
use super::{Fact, page_waits, rows, scopes};
use crate::{
    activity::MssqlActivityPoint,
    dataset::MssqlDataset,
    facts::pages::PageSelection,
    focused_recipe::{MssqlFocusedRecipeKind, diagnostic::MssqlDiagnosticFocus},
    request_work::page_waits::capture::{ActivityRequestSelector, AskedRequests},
};
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{
    CollectionSubject,
    DatasetFields::{self, Native},
    SourcePartition,
    collection_selection::SelectionTarget,
    own_focus::QuestionRead,
};

const OPERATIONAL: DatasetFields<MssqlDataset> = DatasetFields::Operational;

/// The requests of an earlier read whose tasks are looked up now.
fn tasks(change: impl FnOnce(&mut culprit_protocol::NativeReadContext, &mut AskedRequests)) -> Fact {
    let (focus, mut original_context, _) = page_waits::writer();
    let candidate = &focus.candidates[0];
    let mut original_requests = AskedRequests {
        named: vec![ActivityRequestSelector {
            key: candidate.key.clone(),
            statement_identity: candidate.statement_identity.clone(),
        }],
        left_out: 0,
    };
    change(&mut original_context, &mut original_requests);
    Fact::PageWaitTasksSelection {
        activity: focus.waiter.participant.parent.capture_ref(),
        original_context: Box::new(original_context),
        original_requests,
    }
}

fn selections() -> Vec<(Fact, MssqlFocusedRecipeKind, MssqlDataset)> {
    use MssqlFocusedRecipeKind as Kind;
    vec![
        (Fact::TableMemorySelection(Box::new(rows::table())), Kind::TableMemory, MssqlDataset::TableMemory),
        (
            Fact::ColumnstoreRowgroupsSelection(Box::new(rows::columnstore())),
            Kind::ColumnstoreRowgroups,
            MssqlDataset::ColumnstoreRowgroups,
        ),
        (
            Fact::FullTextPopulationsSelection(Box::new(scopes::full_text_target())),
            Kind::FullTextPopulations,
            MssqlDataset::FullTextPopulations,
        ),
        (
            Fact::CacheEntryMemorySelection(Box::new(scopes::cache_entries())),
            Kind::CacheEntryMemory,
            MssqlDataset::CacheEntryMemory,
        ),
        (tasks(|_, _| {}), Kind::PageWaitTasks, MssqlDataset::PageWaitTargets),
        (
            Fact::PageWaitWritersSelection(Box::new(page_waits::writer().0)),
            Kind::PageWaitWriters,
            MssqlDataset::PageWaitWriters,
        ),
        (
            Fact::PageTaskHoldersSelection(Box::new(page_waits::holder().0)),
            Kind::PageTaskHolders,
            MssqlDataset::PageTaskHolders,
        ),
    ]
}

#[test]
fn a_selection_is_asked_only_of_its_own_dataset() {
    let shared = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("namespace"),
            native: NativeIdentity::new("instance"),
        },
    };
    let selections = selections();
    for (selection, kind, own) in &selections {
        for (.., dataset) in &selections {
            let expected = (dataset == own).then_some(*kind);
            assert_eq!(selection.selection_recipe_kind(Native(*dataset)), expected, "{selection:?}");
            let valid = selection.is_valid_snapshot_selection(&CollectionSubject::Database, Native(*dataset));
            assert_eq!(valid, dataset == own, "{selection:?}");
        }
        assert_eq!(selection.selection_recipe_kind(OPERATIONAL), None);
        assert!(!selection.is_valid_snapshot_selection(&shared, Native(*own)), "one database answers: {selection:?}");
    }
    let sample = Fact::MssqlStatementGrants(Box::new(rows::grants()));
    assert_eq!(sample.selection_recipe_kind(Native(MssqlDataset::StatementGrants)), None);
}

/// A follow-up starts from rows that were read before, so those rows have to be proven first.
#[test]
fn a_page_follow_up_needs_the_read_it_started_from() {
    for (selection, kind, dataset) in selections() {
        use MssqlFocusedRecipeKind as Kind;
        let page = matches!(kind, Kind::PageWaitTasks | Kind::PageWaitWriters | Kind::PageTaskHolders);
        let target: &dyn SelectionTarget<MssqlDataset, MssqlActivityPoint, Recipe = Kind> = &selection;
        assert_eq!(target.selection_requires_authenticated_parent(), page, "{kind:?}");
        let participant = matches!(kind, Kind::PageWaitWriters | Kind::PageTaskHolders);
        assert_eq!(target.selection_activity_focus().is_some(), participant, "{kind:?}");
        assert_eq!(MssqlDiagnosticFocus::of_target(&selection, Native(dataset)).is_some(), participant, "{kind:?}");
        assert!(MssqlDiagnosticFocus::of_target(&selection, OPERATIONAL).is_none());
        let target = selection.page_target(dataset);
        assert_eq!(target.is_some(), page, "{kind:?}");
        if let Some(target) = target {
            let named = match target {
                PageSelection::Paired { .. } => Kind::PageWaitTasks,
                PageSelection::Writers(_) => Kind::PageWaitWriters,
                PageSelection::Holders(_) => Kind::PageTaskHolders,
                PageSelection::Population | PageSelection::Focused { .. } => unreachable!(),
            };
            assert_eq!(named, kind);
        }
    }
}

#[test]
fn a_selection_needs_a_target_that_exists() {
    let valid =
        |selection: Fact, dataset| selection.is_valid_snapshot_selection(&CollectionSubject::Database, Native(dataset));
    let mut table = rows::table();
    table.object_id = i32::MAX as u32;
    assert!(valid(Fact::TableMemorySelection(Box::new(table.clone())), MssqlDataset::TableMemory));
    table.object_id += 1;
    assert!(!valid(Fact::TableMemorySelection(Box::new(table)), MssqlDataset::TableMemory));
    let mut index = rows::columnstore();
    index.table.object_id = 0;
    assert!(!valid(Fact::ColumnstoreRowgroupsSelection(Box::new(index)), MssqlDataset::ColumnstoreRowgroups));
    let mut text = scopes::full_text_target();
    text.table.object_id = 0;
    assert!(!valid(Fact::FullTextPopulationsSelection(Box::new(text)), MssqlDataset::FullTextPopulations));
    let mut entries = scopes::cache_entries();
    entries.statements.clear();
    assert!(!valid(Fact::CacheEntryMemorySelection(Box::new(entries)), MssqlDataset::CacheEntryMemory));
    let (mut writers, ..) = page_waits::writer();
    writers.candidates.clear();
    assert!(!valid(Fact::PageWaitWritersSelection(Box::new(writers)), MssqlDataset::PageWaitWriters));
    let (mut holders, ..) = page_waits::holder();
    holders.original_observed_until.clear();
    assert!(!valid(Fact::PageTaskHoldersSelection(Box::new(holders)), MssqlDataset::PageTaskHolders));
}

/// The tasks belong to requests of one local database, whose state was read with them.
#[test]
fn the_tasks_of_earlier_requests_are_read_where_the_requests_ran() {
    let valid = |selection: Fact| {
        selection.is_valid_snapshot_selection(&CollectionSubject::Database, Native(MssqlDataset::PageWaitTargets))
    };
    assert!(valid(tasks(|_, _| {})));
    assert!(!valid(tasks(|context, _| context.database_writable = None)));
    assert!(!valid(tasks(|context, _| context.partition = SourcePartition::Target)));
    assert!(!valid(tasks(|_, requests| requests.named.push(requests.named[0].clone()))), "the same request twice");
    assert!(!valid(tasks(|_, requests| requests.left_out = 1)), "a short list has room for that one");
    assert!(!valid(tasks(|context, _| {
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &context.partition else { unreachable!() };
        context.target = culprit_protocol::CollectionTarget::Shared(member.clone());
    })));
    assert!(!valid(tasks(|context, _| {
        let other = culprit_model::EngineId::from_static("postgres");
        context.target = culprit_model::DatabaseIdentity::server(other, "shop", "example.invalid", 5432, None).into();
    })));
}

/// Only the page read has a question about the whole database.
#[test]
fn only_the_page_read_asks_about_every_page_wait() {
    type Selection<'a> = PageSelection<'a, crate::activity::MssqlActivityPoint>;
    assert!(matches!(
        Selection::population_target(MssqlDataset::PageWaitTargets, None),
        Some(PageSelection::Population)
    ));
    for dataset in [MssqlDataset::PageWaitWriters, MssqlDataset::PageTaskHolders, MssqlDataset::TaskSpace] {
        assert!(Selection::population_target(dataset, None).is_none(), "{dataset:?}");
    }
    assert!(Selection::Population.population(&CollectionSubject::Database).is_ok());
    let (focus, ..) = page_waits::writer();
    assert!(PageSelection::Writers(&focus).population(&CollectionSubject::Database).is_err(), "it asks about one page");
}
