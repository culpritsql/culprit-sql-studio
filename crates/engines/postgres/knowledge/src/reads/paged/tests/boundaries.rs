use super::*;

#[tokio::test]
async fn only_the_index_inventory_includes_partitioned_tables_before_version_14() {
    for version in [130_000, 140_000] {
        for recipe in [Recipe::Tables, Recipe::Indexes] {
            let mut reader = Reader::default();
            let request = PageRequest { budget: CATALOG_LIMIT, ..request(recipe) };
            let (_, names, mut page) = request.describe(&mut reader, metadata(version), None).await.unwrap();
            let expects_partitions = version >= 140_000 || recipe == Recipe::Indexes;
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
        request: request(Recipe::Definitions),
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

async fn memory_coverage(can_still_read: bool, rows: usize) -> SnapshotScope {
    let meta = metadata(180_000);
    let member = member_at("192.0.2.8", &meta.at);
    let resource = crate::instance::decode_instance(&member).unwrap().identity;
    let access = |allowed| fields(&[("can_read", Some(if allowed { "t" } else { "f" }))]);
    let replies = [member.clone(), access(true), member, access(can_still_read)].map(|row| Ok(vec![row]));
    let mut reader = Reader { replies: replies.into(), ..Default::default() };
    let request = PageRequest {
        subject: CollectionSubject::Shared { resource },
        budget: CollectionBudget { max_snapshot_rows: 1, ..CollectionBudget::default() },
        ..request(Recipe::InstanceOperational)
    };
    let (_, _, mut page) = request.describe(&mut reader, meta.clone(), None).await.unwrap();
    page.rows_read = rows;
    let rechecked = page.recheck(&mut reader, meta).await.unwrap();
    assert!(reader.replies.is_empty());
    rechecked.scopes.into_iter().find(|scope| scope.source() == native::memory::SOURCE_NAME).unwrap()
}

#[tokio::test]
async fn memory_coverage_distinguishes_a_cut_page_from_losing_permission_after_the_read() {
    for (permission, rows, expected_complete) in [(true, 1, true), (true, 2, false), (false, 1, false)] {
        let SnapshotScope::Available { complete, failure, .. } = memory_coverage(permission, rows).await else {
            panic!("the page was readable when collection began")
        };
        assert_eq!(complete, expected_complete);
        assert_eq!(failure.map(|reason| reason.code()), (!permission).then_some(ErrorCode::PermissionDenied));
    }
}
