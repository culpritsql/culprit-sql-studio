//! What a read was about: its dataset, its database and the rows its header may claim.
use super::{Fact, Header, header, page_waits, rows};
use crate::{
    activity::{MssqlActivityPoint, blocking::statements::BlockingStatements},
    authority::fixture,
    dataset::MssqlDataset,
    plan_cache::memory::CacheEntryMemoryFocus,
    reads::Target,
    request_work::{asked_texts::AskedTexts, memory::focused::ActivityRequestMemoryFocusResult},
    test_support::{activity::ActivitySource, origin::Origin},
};
use culprit_model::NativeIdentity;
use culprit_mssql_portable::reports::{
    focus::{FocusSourceState, RequestMemoryMembership},
    full_text::{MssqlFullTextPopulationMetadata, MssqlFullTextPopulationTarget},
    table_memory::MssqlTableMemoryMetadata,
};
use culprit_protocol::{
    ActivityWaitClass, CollectionSubject, CollectionTarget,
    DatasetFields::{self, Native},
    NativeReadContext, SourcePartition,
    activity::{ActivityRequestFocus, AskedChain, SnapshotSelectionFocus},
};

/// A new scope needs a rule for its rows. Without one, the archive would refuse every row of that read.
#[test]
fn every_scope_says_which_rows_it_holds() {
    let facts = include_str!("../../facts.rs");
    let variants = facts.split_once("pub enum MssqlFact").unwrap().1.split_once("\n        }\n").unwrap().0;
    let name = |line: &str| {
        let line = line.strip_prefix("            ")?;
        let end = line.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(line.len());
        line.starts_with(|c: char| c.is_ascii_uppercase()).then(|| line[..end].to_owned())
    };
    let (before, headers) = variants.split_once("// Source-observation header scopes").unwrap();
    let (headers, after) = headers.split_once("// Snapshot selection targets").unwrap();
    let elsewhere = before.lines().chain(after.lines()).filter_map(name).filter(|name| name.ends_with("Scope"));
    let scopes: std::collections::BTreeSet<String> = headers.lines().filter_map(name).chain(elsewhere).collect();
    assert!(scopes.len() > 15 && scopes.contains("FocusedRequestMemoryScope"), "{scopes:?}");

    let rules = include_str!("../selection/operational.rs");
    let rules = rules.split_once("pub fn accepts_scoped_operational_row").unwrap().1.split_once("\n    }\n").unwrap().0;
    let unruled: Vec<_> = scopes
        .iter()
        .filter(|scope| !rules.contains(&format!("Self::{scope} ")) && !rules.contains(&format!("Self::{scope}(")))
        .collect();
    assert!(unruled.is_empty(), "say in accepts_scoped_operational_row which rows these scopes hold: {unruled:?}");
}

const TIMES: (&str, &str) = ("2026-10-01T12:00:00Z", "2026-10-01T12:00:05Z");

fn table_memory(writable: bool) -> Fact {
    Fact::TableMemoryScope {
        target: Box::new(rows::table()),
        metadata: Box::new(MssqlTableMemoryMetadata {
            observed_at: "2026-10-01T12:00:01Z".into(),
            schema: "dbo".into(),
            name: "orders".into(),
            memory_optimized: Some(true),
            xtp_supported: Some(true),
            dmv_permission: Some(true),
            metadata_visible: Some(true),
            layout_available: true,
        }),
        database_writable: writable,
    }
}

fn columnstore(index_type: u8) -> Fact {
    Fact::ColumnstoreRowgroupsScope { target: Box::new(rows::columnstore()), index_type, database_writable: false }
}

pub(super) fn full_text_target() -> MssqlFullTextPopulationTarget {
    MssqlFullTextPopulationTarget {
        table: rows::table(),
        table_modified_without_offset: "2020-01-01T00:00:00.000".into(),
        catalog_id: 5,
        unique_index_id: 1,
    }
}

fn full_text(observed_at: &str) -> Fact {
    Fact::FullTextPopulationsScope {
        target: Box::new(full_text_target()),
        metadata: Box::new(MssqlFullTextPopulationMetadata {
            observed_at: observed_at.into(),
            schema: Some("dbo".into()),
            table: Some("orders".into()),
        }),
        database_writable: true,
    }
}

fn database() -> Box<NativeIdentity> {
    Box::new(fixture::local().1.identity)
}

fn counters(native_database: Box<NativeIdentity>) -> Fact {
    Fact::DatabasePerformanceCountersScope { native_database, database_writable: true }
}

fn suspect_pages(native_database: Box<NativeIdentity>) -> Fact {
    Fact::SuspectPagesScope { native_database, database_writable: true }
}

pub(super) fn cache_entries() -> CacheEntryMemoryFocus {
    CacheEntryMemoryFocus { context: fixture::local().0, statements: vec![rows::grants().context] }
}

fn page_population(writable: Option<bool>) -> Fact {
    Fact::PageWaitTargetsScope { database_writable: writable, original_activity: None }
}

/// Each scope with the header its own read would leave.
fn scopes() -> Vec<(Fact, Header)> {
    use crate::{operations, read_sources::resources};
    let read = |dataset, source: &str, records| header(Native(dataset), TIMES, source, records);
    let (writer, context, _) = page_waits::writer();
    let writer_times = (context.observed_from.as_str(), context.observed_until.as_str());
    let writers = header(Native(MssqlDataset::PageWaitWriters), writer_times, page_waits::SOURCE, 1);
    let (holder, context, _) = page_waits::holder();
    let holder_times = (context.observed_from.as_str(), context.observed_until.as_str());
    let holders = header(Native(MssqlDataset::PageTaskHolders), holder_times, page_waits::SOURCE, 1);
    vec![
        (table_memory(true), read(MssqlDataset::TableMemory, operations::table_memory::MSSQL_TABLE_MEMORY_SOURCE, 1)),
        (columnstore(5), read(MssqlDataset::ColumnstoreRowgroups, crate::columnstore_rowgroups::SOURCE, 3)),
        (
            full_text("2026-10-01T12:00:01Z"),
            read(
                MssqlDataset::FullTextPopulations,
                operations::full_text_populations::MSSQL_FULL_TEXT_POPULATIONS_SOURCE,
                2,
            ),
        ),
        (counters(database()), read(MssqlDataset::DatabasePerformanceCounters, resources::PERFORMANCE_COUNTERS.id, 1)),
        (suspect_pages(database()), read(MssqlDataset::SuspectPages, crate::suspect_pages::SOURCE, 1)),
        (
            Fact::CacheEntryMemoryScope { focus: Box::new(cache_entries()) },
            read(MssqlDataset::CacheEntryMemory, "cache entry memory", 1),
        ),
        (page_population(Some(true)), read(MssqlDataset::PageWaitTargets, page_waits::SOURCE, 1)),
        (Fact::PageWaitWritersScope { focus: Box::new(writer), database_writable: Some(true) }, writers),
        (Fact::PageTaskHoldersScope { focus: Box::new(holder), database_writable: Some(true) }, holders),
    ]
}

/// The scope decides which dataset it is. A header that names another one is refused.
#[test]
fn a_header_is_taken_only_for_the_scope_it_names() {
    let scopes = scopes();
    for (index, (scope, own)) in scopes.iter().enumerate() {
        assert_eq!(scope.snapshot_dataset().as_ref(), Some(&own.dataset));
        for (other, (_, header)) in scopes.iter().enumerate() {
            assert_eq!(scope.snapshot_scope_covers_request(header), index == other, "{scope:?} {header:?}");
        }
        let mut backwards = own.clone();
        std::mem::swap(&mut backwards.observed_from, &mut backwards.observed_until);
        assert!(!scope.snapshot_scope_covers_request(&backwards), "{scope:?}");
    }
    let sample = Fact::Queue(rows::queue(crate::operations::queues::QueueKind::WorkerTasks));
    assert_eq!(sample.snapshot_dataset::<MssqlDataset>(), None);
}

/// Each of these scopes is about one read, and says how many rows that read can return.
#[test]
fn a_header_claims_no_more_than_its_read_returns() {
    for (scope, own) in scopes() {
        let covers = |change: &dyn Fn(&mut Header)| {
            let mut header = own.clone();
            change(&mut header);
            scope.snapshot_scope_covers_request(&header)
        };
        let rows = |records: u32| {
            covers(&|header| {
                header.records = records;
                header.sources[0].records = records;
            })
        };
        let another = covers(&|header| header.sources[0].source = "another read".into());
        let twice = covers(&|header| {
            let mut second = header.sources[0].clone();
            second.source = "another read".into();
            second.records = 0;
            header.sources.push(second);
        });
        match own.dataset {
            Native(MssqlDataset::TableMemory) => assert!(rows(0) && !rows(2) && !another && !twice),
            Native(MssqlDataset::ColumnstoreRowgroups | MssqlDataset::FullTextPopulations) => {
                assert!(rows(0) && rows(4) && !rows(1_000_000) && !another && !twice)
            }
            Native(MssqlDataset::DatabasePerformanceCounters) => assert!(rows(0) && !rows(2) && !another && !twice),
            Native(MssqlDataset::SuspectPages) => assert!(rows(0) && !rows(2) && !another && !twice),
            Native(MssqlDataset::PageTaskHolders) => assert!(!rows(0) && !rows(2) && !twice),
            Native(MssqlDataset::PageWaitWriters) => assert!(!rows(0) && !rows(2)),
            _ => {}
        }
    }
}

#[test]
fn a_scope_needs_a_target_that_exists() {
    let accepts = |change: fn(&mut Fact)| {
        let own = scopes();
        own.into_iter()
            .map(|(mut scope, header)| {
                change(&mut scope);
                scope.snapshot_scope_covers_request(&header)
            })
            .collect::<Vec<_>>()
    };
    let count = |change| accepts(change).into_iter().filter(|accepted| *accepted).count();
    let all = count(|_| {});
    assert_eq!(all, scopes().len());
    let refused: [fn(&mut Fact); 9] = [
        |scope| {
            if let Fact::TableMemoryScope { target, .. } = scope {
                target.object_id = 0;
            }
        },
        |scope| {
            if let Fact::TableMemoryScope { metadata, .. } = scope {
                metadata.observed_at.clear();
            }
        },
        |scope| {
            if let Fact::ColumnstoreRowgroupsScope { target, .. } = scope {
                target.table.object_id = 0;
            }
        },
        |scope| {
            if let Fact::ColumnstoreRowgroupsScope { index_type, .. } = scope {
                *index_type = 1;
            }
        },
        |scope| {
            if let Fact::FullTextPopulationsScope { target, .. } = scope {
                target.table.object_id = 0;
            }
        },
        |scope| {
            if let Fact::FullTextPopulationsScope { metadata, .. } = scope {
                metadata.observed_at = "2026-10-01T12:00:06Z".into();
            }
        },
        |scope| {
            if let Fact::DatabasePerformanceCountersScope { native_database, .. } = scope {
                **native_database = NativeIdentity::new("7");
            }
        },
        |scope| {
            if let Fact::SuspectPagesScope { native_database, .. } = scope {
                **native_database = NativeIdentity::new("7");
            }
        },
        |scope| {
            if let Fact::CacheEntryMemoryScope { focus } = scope {
                focus.statements.clear();
            }
        },
    ];
    for (index, change) in refused.into_iter().enumerate() {
        assert_eq!(count(change), all - 1, "change {index}");
    }
    let read = header(Native(MssqlDataset::ColumnstoreRowgroups), TIMES, crate::columnstore_rowgroups::SOURCE, 1);
    assert!(columnstore(6).snapshot_scope_covers_request(&read), "a nonclustered one");
}

/// The writer and the holder of a page are looked up for one request, in a database that is as writable as it was.
#[test]
fn a_page_follow_up_belongs_to_the_request_it_started_from() {
    for (mut scope, mut own) in scopes() {
        let (Fact::PageWaitWritersScope { database_writable, .. }
        | Fact::PageTaskHoldersScope { database_writable, .. }) = &mut scope
        else {
            continue;
        };
        *database_writable = Some(false);
        assert!(!scope.snapshot_scope_covers_request(&own), "{scope:?}");
        if let Fact::PageWaitWritersScope { database_writable, .. }
        | Fact::PageTaskHoldersScope { database_writable, .. } = &mut scope
        {
            *database_writable = None;
        }
        assert!(!scope.snapshot_scope_covers_request(&own), "not read");
        if let Fact::PageTaskHoldersScope { database_writable, .. } = &mut scope {
            *database_writable = Some(true);
            own.observed_from = "2026-11-13T09:00:00Z".into();
            assert!(!scope.snapshot_scope_covers_request(&own), "before the page was seen");
        }
    }
}

#[test]
fn a_scope_says_whether_its_database_takes_writes() {
    assert_eq!(table_memory(true).scope_database_writable(), Some(true));
    assert_eq!(table_memory(false).scope_database_writable(), Some(false));
    assert_eq!(columnstore(5).scope_database_writable(), Some(false));
    assert_eq!(page_population(None).scope_database_writable(), None);
    assert_eq!(page_population(Some(false)).scope_database_writable(), Some(false));
    let entries = Fact::CacheEntryMemoryScope { focus: Box::new(cache_entries()) };
    assert_eq!(entries.scope_database_writable(), None);
    assert_eq!(entries.investigation_database_writable(false), Some(Some(true)));
    assert_eq!(page_population(Some(true)).investigation_database_writable(false), None);
}

/// A focused scope is found again by the object it was asked about.
#[test]
fn a_focused_scope_carries_the_key_of_its_subject() {
    let key = |scope: &Fact| scope.scope_focus_key().unwrap();
    assert_eq!(key(&table_memory(true)), Some(rows::table().key().unwrap()));
    assert_eq!(key(&columnstore(5)), Some(rows::columnstore().key().unwrap()));
    assert_eq!(key(&full_text("2026-10-01T12:00:01Z")), Some(full_text_target().key().unwrap()));
    let entries = cache_entries();
    let entry_key = entries.key().unwrap();
    assert_eq!(key(&Fact::CacheEntryMemoryScope { focus: Box::new(entries) }), Some(entry_key));
    let (focus, ..) = page_waits::writer();
    let (focus_key, participant) = (focus.key().unwrap(), focus.waiter.participant.clone());
    let writers = Fact::PageWaitWritersScope { focus: Box::new(focus), database_writable: Some(true) };
    assert_eq!(key(&writers), Some(focus_key));
    assert_eq!(writers.scope_activity_focus(), Some(&participant));
    assert_eq!(key(&page_population(Some(true))), None, "a question about the whole database");
    assert!(page_population(Some(true)).scope_activity_focus().is_none());
    assert_eq!(key(&counters(database())), None);
}

/// A scope that belongs to a chosen object can't answer the question about the whole database.
#[test]
fn only_an_unfocused_scope_answers_an_unselected_read() {
    for (scope, own) in scopes() {
        let unfocused = matches!(
            own.dataset,
            Native(
                MssqlDataset::DatabasePerformanceCounters | MssqlDataset::SuspectPages | MssqlDataset::PageWaitTargets
            )
        );
        assert_eq!(scope.matches_source_selection(None), unfocused, "{scope:?}");
        assert!(!scope.matches_source_selection(Some(own.sources[0].source.as_str())), "{scope:?}");
    }
    let paired = Fact::PageWaitTargetsScope {
        database_writable: Some(true),
        original_activity: Some(page_waits::writer().0.waiter.participant.parent.capture_ref()),
    };
    assert!(!paired.matches_source_selection(None), "the tasks of requests that were already chosen");
}

/// Counters and samples are no part of the database's structure.
#[test]
fn a_sample_defines_nothing_in_the_catalog() {
    for rows::Row { fact, .. } in rows::all() {
        assert_eq!(fact.retained_catalog_dataset::<MssqlDataset>(), None::<DatasetFields<MssqlDataset>>, "{fact:?}");
        assert!(!fact.is_valid_definition() && fact.definition_key().is_err(), "{fact:?}");
    }
}

/// The later read of one request's memory grant, which found the request without one.
fn request_memory(focus: &ActivityRequestFocus<MssqlActivityPoint>) -> (Fact, Header) {
    let (from, until) = ("2026-11-13T10:01:00Z", "2026-11-13T10:01:01Z");
    let scope = Fact::FocusedRequestMemoryScope {
        result: Box::new(ActivityRequestMemoryFocusResult {
            focus: focus.clone(),
            observed_from: from.into(),
            observed_until: until.into(),
            source: FocusSourceState::Matched,
            membership: RequestMemoryMembership::NotObserved,
            subject: None,
            resource: None,
            peers: 0,
            others: None,
        }),
    };
    let own = header(scope.snapshot_dataset().unwrap(), (from, until), "request memory", 0);
    assert!(scope.snapshot_scope_covers_request(&own));
    (scope, own)
}

/// Another process of the server, or another request, can have a grant that says nothing about this one.
#[test]
fn a_memory_read_of_one_request_counts_only_for_it_and_where_it_ran() {
    let (writer, context, _) = page_waits::writer();
    let mut focus = writer.waiter.participant;
    focus.original.wait.as_mut().unwrap().class = Some(ActivityWaitClass::ExecutionGrant);
    let (scope, own) = request_memory(&focus);
    let here = ActivitySource::read(&context, &context.observed_until, 0);
    let mut restarted = context.clone();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut restarted.partition else { unreachable!() };
    *epoch = Some("another-epoch".into());
    let restarted = ActivitySource::read(&restarted, &context.observed_until, 0);
    assert!(scope.focused_partition_is_consistent(&here, &own));
    assert!(!scope.focused_partition_is_consistent(&restarted, &own));

    let selected = |source: &ActivitySource, focus: &ActivityRequestFocus<MssqlActivityPoint>| {
        let focus = SnapshotSelectionFocus::Request(Box::new(focus.clone()));
        scope.matches_focused_selection(source, &CollectionSubject::Database, &focus, None)
    };
    assert!(selected(&here, &focus) && !selected(&restarted, &focus));
    let mut earlier = focus.clone();
    earlier.original_observed_at = "2026-11-13T09:59:58Z".into();
    assert!(earlier.is_valid() && !selected(&here, &earlier), "the same request at another moment");
}

/// Who else had a part in the lock wait of this request. Nobody did.
fn blocking_statements(
    focus: &ActivityRequestFocus<MssqlActivityPoint>,
    context: &NativeReadContext,
) -> (Fact, Header) {
    let texts = AskedTexts { answers: Vec::new(), missing: Vec::new() };
    let result = BlockingStatements::bind(focus.clone(), &AskedChain::default(), context, texts).unwrap();
    let times = (result.observed_from.as_str(), result.observed_until.as_str());
    let mut own = header(Native(MssqlDataset::BlockingStatements), times, "blocking", 0);
    own.sources = vec![result.coverage()];
    (Fact::BlockingStatementsScope { result: Box::new(result) }, own)
}

/// A server runs the sessions of all its databases, and a poll of one database saw only its own.
#[test]
fn an_answer_about_a_request_of_a_database_is_none_about_its_server() {
    let (writer, context, _) = page_waits::writer();
    let mut waits_for_memory = writer.waiter.participant;
    let mut waits_for_a_lock = waits_for_memory.clone();
    waits_for_memory.original.wait.as_mut().unwrap().class = Some(ActivityWaitClass::ExecutionGrant);
    waits_for_a_lock.original.waiting_on_lock = Some(true);
    let resource = context.partition.member().unwrap().clone();
    let server = NativeReadContext {
        target: CollectionTarget::Shared(resource.clone()),
        database_writable: None,
        ..context.clone()
    };
    let read = |context| ActivitySource::read(context, &context.observed_until, 0);
    let (here, on_the_server) = (read(&context), read(&server));
    let of_the_server = CollectionSubject::Shared { resource };
    for (focus, (scope, own)) in [
        (&waits_for_memory, request_memory(&waits_for_memory)),
        (&waits_for_a_lock, blocking_statements(&waits_for_a_lock, &context)),
    ] {
        assert!(scope.focused_partition_is_consistent(&here, &own), "{scope:?}");
        assert!(!scope.focused_partition_is_consistent(&on_the_server, &own), "{scope:?}");
        let original = Box::new(focus.clone());
        let question = match scope {
            Fact::BlockingStatementsScope { .. } => {
                SnapshotSelectionFocus::RequestAmongOthers { focus: original, others: AskedChain::default() }
            }
            _ => SnapshotSelectionFocus::Request(original),
        };
        let selected = |subject| scope.matches_focused_selection(&here, subject, &question, None);
        assert!(selected(&CollectionSubject::Database), "{scope:?}");
        assert!(!selected(&of_the_server), "{scope:?}");
    }
}

/// Only a database can be a copy that takes no writes.
#[test]
fn the_waiting_tasks_of_a_whole_server_come_without_the_role_of_a_database() {
    let of_a_database = fixture::local().0;
    let of_a_server = page_waits::holder_of_a_server().1;
    let own = header(Native(MssqlDataset::PageWaitTargets), TIMES, page_waits::SOURCE, 1);
    for (context, role, consistent) in [
        (&of_a_database, Some(true), true),
        (&of_a_database, Some(false), true),
        (&of_a_server, None, true),
        (&of_a_server, Some(true), false),
    ] {
        let source = ActivitySource::read(context, TIMES.0, 1);
        let scope = page_population(role);
        assert_eq!(scope.focused_partition_is_consistent(&source, &own), consistent, "{:?} {role:?}", context.target);
    }
}

#[test]
fn a_read_of_one_table_is_explained_only_when_its_source_and_its_server_are_known() {
    let source = crate::operations::table_memory::MSSQL_TABLE_MEMORY_SOURCE;
    let (scope, own) = (table_memory(true), header(Native(MssqlDataset::TableMemory), TIMES, source, 1));
    let explained = |source, partition: Option<SourcePartition>| {
        let mut context = fixture::local().0;
        context.partition = partition.unwrap_or(context.partition);
        scope.selected_read(&own, &Origin { source, context }).is_ok()
    };
    assert!(explained(source, None));
    assert!(!explained("another read", None));
    assert!(!explained(source, Some(SourcePartition::Target)), "a route to some server");
    let sample = Fact::Queue(rows::queue(crate::operations::queues::QueueKind::WorkerTasks));
    let origin = Origin { source, context: fixture::local().0 };
    assert!(sample.selected_read(&own, &origin).is_err());
}
