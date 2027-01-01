use super::*;

#[tokio::test]
async fn only_the_index_inventory_includes_partitioned_tables_before_version_14() {
    for version in [130_000, 140_000] {
        for which in [PageRead::Tables, PageRead::Indexes] {
            let mut reader = Reader::default();
            let request = PageRequest { budget: CATALOG, ..request(which) };
            let (_, names, mut page) = request.describe(&mut reader, metadata(version), None).await.unwrap();
            let expects_partitions = version >= 140_000 || which == PageRead::Indexes;
            assert_eq!(names.sql.contains("'p'"), expects_partitions);
            let one = Tables::numbered(1);
            assert!(page.decode(&one.answer(&names, 1), true).unwrap().is_empty());
            let details = page.next_statement(TOOK).unwrap();
            assert_eq!(page.decode(&one.answer(&details, 1), true).unwrap().len(), 1);
        }
    }
}

#[tokio::test]
async fn approved_definition_rows_must_have_been_seen_during_this_read() {
    let meta = metadata(180_000);
    let mut reader =
        Reader { replies: [Ok(vec![member_at("192.0.2.8", "2020-01-02T00:00:01Z")])].into(), ..Default::default() };
    let acquisition = native::local_context::Context::observe(&mut reader, &meta).await.unwrap();
    assert!(acquisition.is_some());
    let mut page = PageObservation {
        request: request(PageRead::StatementDefinitions),
        metadata: meta,
        instance: None,
        memory_access: native::memory::Access::Unsupported,
        acquisition,
        rows_read: 0,
        list: None,
        sequences: None,
        statements: None,
        unread_texts: None,
    };
    let definition = |observed| {
        fields(&[
            ("dbid", Some("16384")),
            ("userid", Some("10")),
            ("queryid", Some("-42")),
            ("toplevel", Some("false")),
            ("query", Some("select 1")),
            ("source_text_bytes", Some("8")),
            ("observed_at", Some(observed)),
            ("stats_since", Some("2020-01-01T12:00:00Z")),
        ])
    };
    assert_eq!(page.decode(&[definition("2020-01-02T00:00:02Z")], true).unwrap().len(), 1);
    let stale = definition("2020-01-01T23:59:59Z");
    assert!(page.decode(std::slice::from_ref(&stale), true).is_err());
    page.acquisition = None;
    assert_eq!(page.decode(&[stale], true).unwrap().len(), 1);
}

/// The memory of a whole server, whose answer at the end comes from this address.
async fn reread(
    version: u32,
    can_read: [bool; 2],
    rows: usize,
    at_the_end: &str,
) -> SnapshotRecheck<PostgresSettingsContext> {
    let meta = metadata(version);
    let member = member_at("192.0.2.8", &meta.at);
    let resource = crate::instance::decode_instance(&member).unwrap().identity;
    let access = |allowed| fields(&[("can_read", Some(if allowed { "t" } else { "f" }))]);
    let after = member_at(at_the_end, &meta.at);
    let replies = [member, access(can_read[0]), after, access(can_read[1])].map(|row| Ok(vec![row]));
    let mut reader = Reader { replies: replies.into(), ..Default::default() };
    let request = PageRequest {
        subject: CollectionSubject::Shared { resource },
        budget: CollectionBudget { max_snapshot_rows: 1, ..CollectionBudget::default() },
        ..request(PageRead::InstanceOperational)
    };
    let (_, _, mut page) = request.describe(&mut reader, meta.clone(), None).await.unwrap();
    page.rows_read = rows;
    let rechecked = page.recheck(&mut reader, meta).await.unwrap();
    assert!(reader.replies.is_empty());
    rechecked
}

async fn memory_coverage(version: u32, can_read: [bool; 2], rows: usize) -> SnapshotScope {
    let scopes = reread(version, can_read, rows, "192.0.2.8").await.scopes;
    scopes.into_iter().find(|scope| scope.source() == native::memory::SOURCE_NAME).unwrap()
}

/// One address can lead to another server in the middle of a read, for example after a failover. Its rows are then about two
/// servers, and nobody may take them for one.
#[tokio::test]
async fn a_read_of_the_whole_server_notices_that_another_one_answers_at_its_end() {
    for (at_the_end, unchanged) in [("192.0.2.8", true), ("192.0.2.9", false)] {
        assert_eq!(reread(180_000, [true, true], 1, at_the_end).await.unchanged, unchanged, "{at_the_end}");
    }
}

/// Nobody polls a whole server by itself. A new start ends what lived in the old process, and a reader of the server's log
/// needs it too.
#[tokio::test]
async fn a_read_of_the_whole_server_says_once_when_it_was_started() {
    let scopes = reread(180_000, [true, true], 1, "192.0.2.8").await.scopes;
    let started = scopes.iter().filter_map(|scope| match scope {
        SnapshotScope::Available { server_started_at, .. } => server_started_at.clone(),
        _ => None,
    });
    let at = UtcInstant::parse(&metadata(180_000).started_at).unwrap();
    assert_eq!(started.collect::<Vec<_>>(), [Box::new(at)]);
}

#[tokio::test]
async fn memory_coverage_distinguishes_a_cut_page_from_losing_permission_after_the_read() {
    for (permission, rows, expected_complete) in [(true, 1, true), (true, 2, false), (false, 1, false)] {
        let scope = memory_coverage(180_000, [true, permission], rows).await;
        assert_eq!(scope.is_whole(), expected_complete);
        let SnapshotScope::Available { failure, .. } = scope else {
            panic!("the page was readable when collection began")
        };
        assert_eq!(failure.map(|reason| reason.code()), (!permission).then_some(ErrorCode::PermissionDenied));
    }
}

/// `pg_read_all_stats` has these since 15. On an older server an administrator would grant what the login has already, and
/// see no change.
#[tokio::test]
async fn a_login_that_may_not_see_the_shared_memory_reads_what_its_version_needs() {
    let two = "SELECT ON pg_catalog.pg_shmem_allocations + EXECUTE ON FUNCTION pg_catalog.pg_get_shmem_allocations()";
    for (version, right) in
        [(130_000, two), (140_025, two), (150_000, "pg_read_all_stats"), (180_000, "pg_read_all_stats")]
    {
        let named = SourceFailure::missing(&[right]);
        let SnapshotScope::Unavailable { failure, .. } = memory_coverage(version, [false, false], 1).await else {
            panic!("{version}: nothing was read")
        };
        assert_eq!(failure, named, "{version}");
        let SnapshotScope::Available { failure, .. } = memory_coverage(version, [true, false], 1).await else {
            panic!("{version}: the page was readable when collection began")
        };
        assert_eq!(failure, Some(named), "{version}");
        // A scan says the same.
        let refused = crate::memory::permission_error(version);
        let refusal = refused.diagnostic().and_then(|said| said.refusal.as_ref()).unwrap();
        assert_eq!(refusal.labels(), ("missing-right", right.to_owned()), "{version}");
    }
    let guide = include_str!("../../../../../../../../docs/providers/postgres.md");
    for grant in two.split(" + ") {
        assert!(guide.contains(&format!("GRANT {grant} TO culprit_reader;")), "{grant}");
    }
}
