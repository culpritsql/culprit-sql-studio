use super::*;
use culprit_evidence::analytical::evidence::{CountedWindow, PublishedResourceQuery};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::plan::digest;
use culprit_protocol::{
    PublishedResourceCursor, PublishedResourcePosition, PublishedResourceRequest, PublishedResourceWindow,
};
fn request() -> PublishedResourceQuery {
    PublishedResourceQuery {
        selection: PublishedResourceRequest {
            as_of: "2026-11-22T12:00:00Z".into(),
            window: Some(PublishedResourceWindow {
                from: "2020-01-01T00:00:00Z".into(),
                until: "2026-11-22T12:00:00Z".into(),
            }),
            after: None,
            page_rows: 2,
        },
        recovery_store_id: digest(b"actual authenticated recovery namespace"),
        database: None,
        servers: vec![],
        clock: culprit_evidence::analytical::evidence::PublishedResourceClock::Acquisition,
        content: culprit_evidence::analytical::evidence::PublishedResourceContent::All,
        rules: culprit_evidence::analytical::test_support::reader_rules(),
    }
}
#[tokio::test]
async fn published_resource_search_uses_existing_table_parameterized_namespace_window_and_paid_lookahead() {
    let query = Arc::new(Queries::default());
    let store = Arc::new(AdxReadStore::new(query.clone()).unwrap());
    let contract =
        Contract::new("pipeline".into(), "shard".into(), store.destination().into(), store.catalog().digest().into())
            .unwrap();
    let reader = EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(Arc::new(Blobs::default()))));
    let mut request = request();
    request.selection.after = Some(PublishedResourceCursor {
        selection_key: request.key(&contract).unwrap(),
        position: PublishedResourcePosition {
            resource_id: digest(b"resource"),
            source_id: digest(b"source"),
            range_id: digest(b"range"),
        },
    });
    query.replies.lock().unwrap().push_back(Reply::Rows(vec![]));
    let page = reader.resource_candidates(&contract, &request, budget()).await.unwrap();
    assert!(page.candidates.is_empty() && page.next.is_none());
    assert_eq!(page.metrics.queries, 1);
    assert_eq!(page.metrics.selected_rows, 0);
    {
        let requests = query.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].row_limit, 3);
        assert!(requests[0].text.contains("strcmp(ResourceId, pAfterResource) > 0"));
        assert!(requests[0].text.contains(
            "ResourceId == pAfterResource and SourceId == pAfterSource and strcmp(RangeId, pAfterRange) > 0"
        ));
        assert_eq!(requests[0].byte_limit, budget().page_bytes as usize);
        assert!(
            requests[0].text.contains("CulpritPublishedRangesV1")
                && requests[0].text.contains("RecoveryStoreId")
                && requests[0].text.contains("ResourceKind")
        );
        assert!(!requests[0].text.contains(&request.recovery_store_id) && !requests[0].text.contains("2026-11-22"));
        assert!(
            requests[0].parameters.contains_key("pContract")
                && requests[0].parameters.contains_key("pRecovery")
                && requests[0].parameters.contains_key("pAsOf")
        );
        assert!(requests[0].text.contains("CollectedFrom") && requests[0].text.contains("CollectedUntil"));
    }
    request.recovery_store_id = digest(b"different namespace");
    assert!(reader.resource_candidates(&contract, &request, budget()).await.is_err());
    assert_eq!(query.requests.lock().unwrap().len(), 1, "foreign cursor refuses before store dispatch");
}
#[tokio::test]
async fn genuine_publication_projection_roundtrips_through_the_existing_physical_decoder() {
    let (source, records) = crate::capture_fixtures::informational::informational_query_evidence();
    let fixture = Fixture::new(source.clone(), records).await;
    let mut request = request();
    request.selection.window = None;
    request.recovery_store_id = fixture.range.store_id().into();
    fixture.query.replies.lock().unwrap().push_back(Reply::Rows(vec![fixture.publication.clone()]));
    let page =
        fixture.reader().resource_candidates(&fixture.range.manifest().contract, &request, budget()).await.unwrap();
    assert_eq!(page.candidates.len(), 1);
    assert!(
        culprit_evidence::analytical::evidence::matches_resource_hint(&page.candidates[0], &fixture.range).unwrap()
    );
    assert_eq!(page.candidates[0].position.resource_id, source.target.telemetry_id().unwrap());
    assert_eq!(
        page.candidates[0].database,
        Some(culprit_protocol::IncidentDatabaseSelector::from_route(source.target.database().unwrap()).unwrap())
    );
    assert_eq!(page.candidates[0].position.source_id, source.captured_range().unwrap().scope_id);
    assert_eq!(page.metrics.recovery_objects, 0, "candidate discovery does not read native bodies");
    assert!(page.next.is_none());
}

#[tokio::test]
async fn selected_native_window_uses_the_same_publication_owner_and_preserves_late_unknown_and_context_candidates() {
    let query = Arc::new(Queries::default());
    let store = Arc::new(AdxReadStore::new(query.clone()).unwrap());
    let contract =
        Contract::new("pipeline".into(), "shard".into(), store.destination().into(), store.catalog().digest().into())
            .unwrap();
    let reader = EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(Arc::new(Blobs::default()))));
    let mut request = request();
    let database = culprit_protocol::IncidentDatabaseSelector::from_key(&digest(b"selected database route")).unwrap();
    request.database = Some(database.clone());
    request.clock = culprit_evidence::analytical::evidence::PublishedResourceClock::NativeWindowCandidates;
    query.replies.lock().unwrap().push_back(Reply::Rows(vec![]));
    let page = reader.resource_candidates(&contract, &request, EvidenceReadBudget::default()).await.unwrap();
    assert_eq!(page.metrics.queries, 1);
    let calls = query.requests.lock().unwrap();
    let [call] = calls.as_slice() else { panic!() };
    assert_eq!(call.row_limit, 3);
    assert!(!call.text.contains(database.key()), "route remains a bound value, not interpolated SQL/KQL");
    assert_eq!(call.parameters["pDatabase"], json!(database.key()));
    assert!(call.text.contains("DatabaseSelector in (pDatabase)"));
    assert!(call.text.contains("isnull(IntervalFrom) or isnull(IntervalUntil)"));
    assert!(call.text.contains("IntervalFrom <= pUntil and IntervalUntil >= pFrom"));
    assert!(!call.text.contains("where CollectedFrom < pUntil"));
}

/// A database can have thousands of analyses in a week, and one warning is in many of them.
#[tokio::test]
async fn early_warnings_are_looked_up_where_they_were_found_last_and_only_if_they_still_stand() {
    use culprit_evidence::analytical::{
        evidence::{PublishedResourceClock, PublishedResourceContent},
        ranked_answers::JUDGED_LAST_FIRST,
    };
    let query = Arc::new(Queries::default());
    let store = Arc::new(AdxReadStore::new(query.clone()).unwrap());
    let contract =
        Contract::new("pipeline".into(), "shard".into(), store.destination().into(), store.catalog().digest().into())
            .unwrap();
    let reader = EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(Arc::new(Blobs::default()))));
    let mut request = request();
    request.content = PublishedResourceContent::EarlyWarnings;
    let budget = EvidenceReadBudget::default();
    assert!(reader.resource_candidates(&contract, &request, budget).await.is_err(), "of one database");
    let database = culprit_protocol::IncidentDatabaseSelector::from_key(&digest(b"selected database route")).unwrap();
    request.database = Some(database.clone());
    request.clock = PublishedResourceClock::NativeWindowCandidates;
    query.replies.lock().unwrap().push_back(Reply::Rows(vec![]));
    reader.resource_candidates(&contract, &request, budget).await.unwrap();
    let calls = query.requests.lock().unwrap();
    let [call] = calls.as_slice() else { panic!() };
    assert!(!call.text.contains(database.key()) && !call.text.contains("derived-diagnosis"));
    for part in [
        "let Standing=",
        "| where RangeId in (Standing)",
        "isnotempty(tostring(parse_json(Outlook).kind))",
        "OriginalObservedUntil >= LastJudgedAt",
        "ConclusiveChecks",
        JUDGED_LAST_FIRST,
    ] {
        assert!(call.text.contains(part), "{part}\n{}", call.text);
    }
}

#[tokio::test]
async fn window_headers_use_the_existing_kusto_query_with_bound_observation_kind() {
    use culprit_evidence::analytical::evidence::PublishedResourceContent;
    let found = "tolong(parse_json(SourceDescription).observation.data.snapshot.records) > 0";
    let left_out = "tolong(parse_json(SourceDescription).observation.data.snapshot.sources[0].unread_log.without_zone) > 0 \
                    or tolong(parse_json(SourceDescription).observation.data.snapshot.sources[0].unread_log.unreadable) > 0 \
                    or isnotnull(parse_json(SourceDescription).observation.data.snapshot.sources[0].unread_log.skipped)\n";
    for (content, expected, conditions) in [
        (PublishedResourceContent::DerivedDiagnosis, "derived-diagnosis", &[][..]),
        (PublishedResourceContent::QueryHistory, "query-history", &[]),
        (PublishedResourceContent::LoggedFailures, "file-feed", &[]),
        (PublishedResourceContent::FoundFailures, "file-feed", &[found]),
        (PublishedResourceContent::MissingEntries, "file-feed", &[left_out]),
    ] {
        let query = Arc::new(Queries::default());
        let store = Arc::new(AdxReadStore::new(query.clone()).unwrap());
        let contract = Contract::new(
            "pipeline".into(),
            "shard".into(),
            store.destination().into(),
            store.catalog().digest().into(),
        )
        .unwrap();
        let reader = EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(Arc::new(Blobs::default()))));
        let mut request = request();
        request.content = content;
        query.replies.lock().unwrap().push_back(Reply::Rows(vec![]));
        let page = reader.resource_candidates(&contract, &request, budget()).await.unwrap();
        assert_eq!(page.metrics.queries, 1);
        let calls = query.requests.lock().unwrap();
        assert!(calls[0].text.contains("tostring(parse_json(SourceDescription).observation.kind) == pObservation"));
        assert!(!calls[0].text.contains(expected));
        let has = |condition: &&&str| calls[0].text.contains(**condition);
        assert_eq!([found, left_out].iter().filter(has).copied().collect::<Vec<_>>(), conditions);
        assert_eq!(calls[0].parameters["pObservation"], json!(expected));
        assert_eq!(calls[0].row_limit, request.selection.page_rows as usize + 1);
    }
}
#[tokio::test]
async fn fleet_ranking_decodes_the_physical_json_string_without_changing_the_verified_column() {
    let query = Arc::new(Queries::default());
    let store = Arc::new(AdxReadStore::new(query.clone()).unwrap());
    let contract =
        Contract::new("pipeline".into(), "shard".into(), store.destination().into(), store.catalog().digest().into())
            .unwrap();
    let reader = EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(Arc::new(Blobs::default()))));
    let mut request = FleetResourceQuery {
        content: PublishedResourceContent::All,
        name: None,
        selection: culprit_protocol::WarehouseFleetRequest::default(),
        recovery_store_id: request().recovery_store_id,
        rules: culprit_evidence::analytical::test_support::reader_rules(),
    };
    request.selection.after = Some(culprit_protocol::WarehouseFleetCursor {
        selection_key: request.key(&contract).unwrap(),
        resource_id: digest(b"previous database"),
    });
    query.replies.lock().unwrap().push_back(Reply::Rows(vec![]));
    let page = reader.fleet_candidates(&contract, &request, budget()).await.unwrap();
    assert_eq!(page.metrics.queries, 1);
    let calls = query.requests.lock().unwrap();
    assert!(calls[0].text.contains("SourceDescription has '\"kind\":\"derived-diagnosis\"'"));
    assert!(calls[0].text.contains("strcmp(ResourceId, pAfterResource) > 0"));
    let source = calls[0].columns.iter().find(|column| column.column_name == "SourceDescription").unwrap();
    assert_eq!(source.column_type, "string");
}

#[tokio::test]
async fn actual_derived_publication_headers_survive_the_same_decoder_while_raw_hints_are_left_out() {
    let (source, output) = crate::capture_fixtures::derived_diagnoses::empty_derived_diagnosis_output(true);
    let fixture = Fixture::new(source, output.into_records().collect()).await;
    let mut request = request();
    request.selection.window = None;
    request.recovery_store_id = fixture.range.store_id().into();
    request.content = culprit_evidence::analytical::evidence::PublishedResourceContent::DerivedDiagnosis;
    fixture.query.replies.lock().unwrap().push_back(Reply::Rows(vec![fixture.publication.clone()]));
    let page =
        fixture.reader().resource_candidates(&fixture.range.manifest().contract, &request, budget()).await.unwrap();
    assert_eq!(page.candidates.len(), 1);
    assert!(
        culprit_evidence::analytical::evidence::matches_resource_hint(&page.candidates[0], &fixture.range).unwrap()
    );
    let (source, rows) = crate::capture_fixtures::informational::informational_query_evidence();
    let raw = Fixture::new(source, rows).await;
    request.recovery_store_id = raw.range.store_id().into();
    raw.query.replies.lock().unwrap().push_back(Reply::Rows(vec![raw.publication.clone()]));
    let page = raw.reader().resource_candidates(&raw.range.manifest().contract, &request, budget()).await.unwrap();
    assert!(page.candidates.is_empty(), "a read of the server is no analysis");
    assert_eq!(page.damaged.told().unwrap().rows, 1);
}

#[tokio::test]
async fn how_much_of_a_window_has_arrived_is_one_query_with_every_value_as_a_parameter() {
    let query = Arc::new(Queries::default());
    let store = Arc::new(AdxReadStore::new(query.clone()).unwrap());
    let contract =
        Contract::new("pipeline".into(), "shard".into(), store.destination().into(), store.catalog().digest().into())
            .unwrap();
    let reader = EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(Arc::new(Blobs::default()))));
    let mut request = request();
    assert!(reader.window_arrival(&contract, &request, budget()).await.is_err(), "one database only");
    let database = culprit_protocol::IncidentDatabaseSelector::from_key(&digest(b"database")).unwrap();
    request.database = Some(database);
    let hour = serde_json::json!(["2026-11-22T10:00:00Z", "2026-11-22T11:00:00Z", "2026-11-22T11:05:20Z"]).to_string();
    let answer = serde_json::json!([3, 7, "2026-11-22T11:58:00Z", serde_json::json!([hour]).to_string()]);
    let answer = answer.as_array().unwrap().clone();
    query.replies.lock().unwrap().push_back(Reply::Rows(vec![answer]));
    let (arrival, metrics) = reader.window_arrival(&contract, &request, budget()).await.unwrap();
    assert_eq!((arrival.unanalyzed_intervals, arrival.captures, metrics.queries), (3, 7, 1));
    assert_eq!(arrival.history[0].until.as_str(), "2026-11-22T11:00:00Z");
    let requests = query.requests.lock().unwrap();
    let [sent] = requests.as_slice() else { panic!("one query") };
    assert_eq!(sent.row_limit, 1);
    assert_eq!(sent.text.matches("CulpritPublishedRangesV1").count(), 1, "every part reads the bounded publications");
    for bound in ["CollectedUntil <= pAsOf", "CollectedUntil >= pFrom\n", "CollectedUntil >= pFrom-7d"] {
        assert_eq!(sent.text.matches(bound).count(), 1, "{bound}");
    }
    assert!(!sent.text.contains(&request.recovery_store_id) && !sent.text.contains("2026-11-22"));
}

#[tokio::test]
async fn what_else_a_window_has_is_one_query_with_every_value_as_a_parameter() {
    let query = Arc::new(Queries::default());
    let store = Arc::new(AdxReadStore::new(query.clone()).unwrap());
    let contract =
        Contract::new("pipeline".into(), "shard".into(), store.destination().into(), store.catalog().digest().into())
            .unwrap();
    let reader = EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(Arc::new(Blobs::default()))));
    let moment = culprit_model::UtcInstant::parse("2026-11-22T11:05:20Z").unwrap();
    let mut asked =
        culprit_evidence::analytical::evidence::WindowPartsQuery { window: request(), catalogs_as_of: vec![moment] };
    assert!(reader.window_parts(&contract, &asked, budget()).await.is_err(), "one database only");
    asked.window.database = Some(culprit_protocol::IncidentDatabaseSelector::from_key(&digest(b"database")).unwrap());
    let nobody_said_when = {
        let mut asked = asked.clone();
        asked.catalogs_as_of.clear();
        asked
    };
    assert!(reader.window_parts(&contract, &nobody_said_when, budget()).await.is_err());
    let ranges = [digest(b"a catalog"), digest(b"the newest poll")];
    query
        .replies
        .lock()
        .unwrap()
        .push_back(Reply::Rows(ranges.iter().map(|range| vec![serde_json::json!(range)]).collect()));
    let parts = reader.window_parts(&contract, &asked, budget()).await.unwrap();
    assert_eq!((parts.range_ids.as_slice(), parts.has_more, parts.metrics.queries), (ranges.as_slice(), false, 1));
    let requests = query.requests.lock().unwrap();
    let [sent] = requests.as_slice() else { panic!("one query") };
    assert_eq!(sent.row_limit, culprit_protocol::MAX_COLLECTED_WINDOW_INPUTS + 1);
    assert_eq!(sent.text.matches("CulpritPublishedRangesV1").count(), 1, "every part reads the bounded publications");
    for bound in ["CollectedUntil <= pAsOf", "CollectedUntil >= pFrom ", "Dataset in (\"tables\","] {
        assert_eq!(sent.text.matches(bound).count(), 1, "{bound}");
    }
    assert!(!sent.text.contains(&asked.window.recovery_store_id) && !sent.text.contains("2026-11-22"));
}

#[tokio::test]
async fn a_window_asks_once_for_its_analyses_with_every_value_as_a_parameter() {
    let query = Arc::new(Queries::default());
    let store = Arc::new(AdxReadStore::new(query.clone()).unwrap());
    let contract =
        Contract::new("pipeline".into(), "shard".into(), store.destination().into(), store.catalog().digest().into())
            .unwrap();
    let reader = EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(Arc::new(Blobs::default()))));
    let mut request = request();
    request.content = culprit_evidence::analytical::evidence::PublishedResourceContent::DerivedDiagnosis;
    assert!(reader.window_analyses(&contract, &request, budget()).await.is_err(), "one database only");
    let server = digest(b"server");
    let [database, on] = [digest(b"database"), server.clone()]
        .map(|key| culprit_protocol::IncidentDatabaseSelector::from_key(&key).unwrap());
    (request.database, request.servers) = (Some(database), vec![on]);
    request.selection.page_rows = 1;
    let last = digest(b"last range");
    request.selection.after = Some(PublishedResourceCursor {
        selection_key: request.key(&contract).unwrap(),
        position: PublishedResourcePosition {
            resource_id: last.clone(),
            source_id: last.clone(),
            range_id: last.clone(),
        },
    });
    let held = json!([json!(["incident", "a case", "2026-11-21T10:00:00Z", "2026-11-21T10:05:00Z", "3"]).to_string()]);
    let row = |range: &[u8], until: u32, held: String| {
        vec![json!(digest(range)), json!(2), json!(9), json!(4), json!(1), json!(until), json!(held)]
    };
    let rows = vec![row(b"worst", 1, held.to_string()), row(b"next", 2, "[]".into())];
    query.replies.lock().unwrap().push_back(Reply::Rows(rows));
    let page = reader.window_analyses(&contract, &request, budget()).await.unwrap();
    assert_eq!((page.metrics.queries, page.charged_candidate_rows, page.has_more), (1, 2, true));
    assert_eq!(page.counted, CountedWindow { cases: 2, analyses: 9, own: 4, unread: 1 });
    let [listed] = page.listed.as_slice() else { panic!("one page") };
    assert_eq!((listed.range_id.clone(), listed.cases_until), (digest(b"worst"), 1));
    assert_eq!((listed.cases[0].case_id.as_str(), listed.cases[0].readings), ("a case", 3));
    let requests = query.requests.lock().unwrap();
    let [sent] = requests.as_slice() else { panic!("one query") };
    assert_eq!(sent.row_limit, 2);
    assert_eq!(sent.parameters["pAfterRange"], json!(last));
    assert_eq!(sent.parameters["pServer1"], json!(server));
    assert!(!sent.text.contains('$'), "every part of the text is filled in");
    for value in [&last, &server, &request.recovery_store_id, "2026-11-22"] {
        assert!(!sent.text.contains(value));
    }
}

#[tokio::test]
async fn a_database_is_looked_up_by_the_name_in_its_newest_analysis() {
    let query = Arc::new(Queries::default());
    let store = Arc::new(AdxReadStore::new(query.clone()).unwrap());
    let contract =
        Contract::new("pipeline".into(), "shard".into(), store.destination().into(), store.catalog().digest().into())
            .unwrap();
    let reader = EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(Arc::new(Blobs::default()))));
    let name = String::from("the name's own quotes \" stay a value");
    let request = culprit_evidence::analytical::evidence::FleetResourceQuery {
        selection: culprit_protocol::WarehouseFleetRequest::default(),
        recovery_store_id: request().recovery_store_id,
        content: PublishedResourceContent::All,
        name: Some(name.clone()),
        rules: culprit_evidence::analytical::test_support::reader_rules(),
    };
    query.replies.lock().unwrap().push_back(Reply::Rows(vec![]));
    let page = reader.fleet_candidates(&contract, &request, budget()).await.unwrap();
    assert!(page.candidates.is_empty() && page.next.is_none());
    let requests = query.requests.lock().unwrap();
    let [sent] = requests.as_slice() else { panic!("one query, however many publications there are") };
    assert_eq!(sent.parameters["pName"], json!(name));
    assert!(!sent.text.contains(&name));
    for label in ["connection_alias", "database_name", "derived-diagnosis"] {
        assert!(sent.text.contains(label), "{label}");
    }
}
