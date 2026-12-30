use super::*;
use crate::read::Parameter;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_mssql_knowledge::query_store::reads::history::fixture::{authority, native_platform};
use culprit_mssql_knowledge::query_store::{
    definitions::StoredDefinition, history::HistoryMetadata, reads::history::read_bodies,
};
use culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row;
use culprit_protocol::query_definitions::hydration::{
    BodyKind, BodyRequest, BodyVersion, DefinitionBody, DefinitionLookup, HistoryDefinitions,
};
use std::sync::Arc;

const HOST: &str = "fixture.invalid";
const SQL: &str = "SELECT N'private' FROM dbo.orders";
const XML: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT 'private'"/></Statements></Batch></BatchSequence></ShowPlanXML>"#;

#[derive(Default)]
struct Index(Vec<(BodyVersion, DefinitionBody)>);

#[async_trait::async_trait]
impl DefinitionLookup for Index {
    async fn lookup(&self, versions: &[BodyVersion]) -> Result<Vec<Option<DefinitionBody>>> {
        Ok(versions
            .iter()
            .map(|version| self.0.iter().find(|(key, _)| key == version).map(|(_, body)| body.clone()))
            .collect())
    }
}

fn query() -> Rec {
    let source = culprit_mssql_knowledge::query_store::reads::fixture::definition_row(SQL);
    Rec::new(source.columns().map(|(key, value)| (key, value.clone())).chain([("query_text_id", Val::Int(2))]))
}

fn plan(compiles: i64) -> Rec {
    plan_revision(compiles, "AB")
}

fn plan_revision(compiles: i64, digest_byte: &str) -> Rec {
    let source = replace(
        &plan_definition(),
        &[("source_bytes", Val::Int((XML.encode_utf16().count() * 2) as i64)), ("payload", Val::Text(XML.into()))],
    );
    Rec::new(source.columns().map(|(key, value)| (key, value.clone())).chain([
        ("count_compiles", Val::Int(compiles)),
        ("plan_content_digest", Val::Text(digest_byte.repeat(32))),
        ("plan_last_compile_at", Val::Text("2020-01-01T06:10:00Z".into())),
    ]))
}

async fn counters(index: &HistoryDefinitions, query: Rec, plan: Rec) -> (HistoryMetadata, Vec<HistoryRow>) {
    let mut replies = description(3, true);
    for rows in [
        vec![identified_runtime(7, 1000)],
        vec![identified_wait(7, 4)],
        vec![replace(&query, &[("payload", Val::Null)])],
        vec![replace(&plan, &[("payload", Val::Null)])],
    ] {
        replies.extend([Ok(vec![instance_pressure_row()]), Ok(rows)]);
    }
    replies.extend(closing(3, true));
    let selection = HistorySelection::new("2020-01-01T06:00:00Z", "2020-01-01T07:00:00Z", CollectionBudget::default())
        .unwrap()
        .with_definitions(index.clone());
    let mut reader = HistoryReader::with_io(FakeRead::new(replies), selection, HOST.into(), 1433);
    let header = reader.observe().await.unwrap();
    let rows = drain(&mut reader).await;
    assert_eq!(rows.len(), 4);
    assert!(matches!(rows[0], HistoryRow::Fragment { measurement: QueryStoreFragment::QueryRuntime(_), .. }));
    assert!(matches!(rows[1], HistoryRow::Fragment { measurement: QueryStoreFragment::QueryWaits(_), .. }));
    let projections =
        reader.read.session().calls.iter().filter(|call| call.sql.contains(" AS payload")).collect::<Vec<_>>();
    assert_eq!(projections.len(), 2);
    for call in projections {
        assert!(matches!(call.parameters.last(), Some(Parameter::Integer(0))));
    }
    reader.recheck().await.unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    (header, rows)
}

fn payloads(rows: &[HistoryRow]) -> (&DefinitionPayload, &DefinitionPayload) {
    let HistoryRow::Definition(StoredDefinition::Query(q)) = &rows[2] else { panic!() };
    let HistoryRow::Definition(StoredDefinition::Plan(p)) = &rows[3] else { panic!() };
    (&q.sql, &p.plan)
}

fn body_session(row: Rec) -> FakeRead {
    let mut replies = description(3, true);
    replies.truncate(4);
    replies.push(Ok(vec![row]));
    replies.extend([
        Ok(vec![native_platform(3)]),
        Ok(vec![crate::instance::test_support::epoch(100)]),
        Ok(vec![replace(&authority(3), &[("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))])]),
    ]);
    FakeRead::new(replies)
}

fn request(header: &HistoryMetadata, version: BodyVersion) -> BodyRequest {
    BodyRequest {
        owner: header.owner.clone(),
        interval: header.interval.clone(),
        versions: vec![version],
        budget: CollectionBudget::default(),
    }
}

#[tokio::test]
async fn metadata_only_counters_then_redacted_bodies_then_verified_reuse() {
    let index = HistoryDefinitions::new(Arc::new(Index::default()));
    let (header, cold) = counters(&index, query(), plan(1)).await;
    let pending = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    assert_eq!(payloads(&cold), (&pending, &pending));
    let missing = index.take_missing().unwrap();
    assert_eq!(missing.len(), 2);
    let mut cached = Index::default();
    for miss in missing {
        assert!(miss.priority);
        let source = if miss.version.kind == BodyKind::Query { query() } else { plan(1) };
        let request = request(&header, miss.version);
        let mut session = body_session(source);
        let result = read_bodies(&mut session, HOST, 1433, &request).await.unwrap();
        request.validate_results(&result).unwrap();
        let body = result.into_iter().next().unwrap().observed.unwrap().body;
        assert!(!serde_json::to_string(&body).unwrap().contains("private"));
        cached.0.push((request.versions[0].clone(), body));
    }
    // Until it arrives, a capture says that the server was asked for the plan in vain.
    let slow = cached.0.iter().find(|(version, _)| version.kind == BodyKind::Plan).unwrap().0.digest.clone();
    let reasons = [(slow, PayloadUnavailable::NotInTime)].into();
    let resting = HistoryDefinitions::new(Arc::new(Index::default())).explained_by(reasons);
    let (_, rows) = counters(&resting, query(), plan(1)).await;
    let not_in_time = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotInTime };
    assert_eq!(payloads(&rows), (&pending, &not_in_time));
    assert_eq!(resting.take_missing().unwrap().len(), 2, "both are still missing");
    let warm = HistoryDefinitions::new(Arc::new(cached));
    let (_, rows) = counters(&warm, query(), plan(1)).await;
    let (sql, xml) = payloads(&rows);
    assert!(sql.is_available() && xml.is_available());
    assert!(warm.take_missing().unwrap().is_empty());

    let (_, recompiled) = counters(&warm, query(), plan(2)).await;
    assert_eq!(payloads(&recompiled), (sql, xml));
    assert!(warm.take_missing().unwrap().is_empty());

    let (_, changed) = counters(&warm, query(), plan_revision(1, "CD")).await;
    assert_eq!(payloads(&changed), (sql, &pending));
    let changed = warm.take_missing().unwrap();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].version.kind, BodyKind::Plan);
    let restricted = |row: Rec| replace(&row, &[("restricted", Val::Bool(true))]);
    let (_, denied) = counters(&warm, restricted(query()), restricted(plan(1))).await;
    let unavailable = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    assert_eq!(payloads(&denied), (&unavailable, &unavailable));
    assert!(warm.take_missing().unwrap().is_empty());
}

/// Nobody asks the server again for the text of something that it no longer has.
#[tokio::test]
async fn a_scheduled_read_names_what_was_removed_and_asks_for_no_body_of_it() {
    let index = HistoryDefinitions::new(Arc::new(Index::default()));
    let (_, rows) = counters(&index, removed(&query()), removed(&plan(1))).await;
    let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    assert_eq!(payloads(&rows), (&missing, &missing));
    assert!(index.take_missing().unwrap().is_empty());
}

#[tokio::test]
async fn changed_xml_needs_a_fresh_header_and_restricted_or_reassigned_bodies_never_enter_the_cache() {
    let index = HistoryDefinitions::new(Arc::new(Index::default()));
    let (header, _) = counters(&index, query(), plan(1)).await;
    let version = index.take_missing().unwrap().pop().unwrap().version;
    let request = request(&header, version);
    let updated = read_bodies(&mut body_session(plan_revision(2, "CD")), HOST, 1433, &request).await.unwrap();
    request.validate_results(&updated).unwrap();
    let observed = updated[0].observed.as_ref().unwrap();
    assert_ne!(observed.version, request.versions[0]);
    let refreshed = HistoryDefinitions::new(Arc::new(Index(vec![(observed.version.clone(), observed.body.clone())])));
    let (_, old) = counters(&refreshed, query(), plan(1)).await;
    assert!(matches!(payloads(&old).1, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }));
    let (_, fresh) = counters(&refreshed, query(), plan_revision(3, "CD")).await;
    assert!(matches!(payloads(&fresh).1, DefinitionPayload::Available { .. }));
    for invalid in [Val::Null, Val::Text("x".repeat(64)), Val::Text("a".repeat(63))] {
        let row = replace(&plan(1), &[("plan_content_digest", invalid)]);
        assert!(read_bodies(&mut body_session(row), HOST, 1433, &request).await.is_err());
    }
    for row in [
        replace(&plan(1), &[("encrypted", Val::Bool(true))]),
        replace(&plan(1), &[("restricted", Val::Bool(true))]),
        replace(&plan(1), &[("query_id", Val::Int(1001))]),
    ] {
        let result = read_bodies(&mut body_session(row), HOST, 1433, &request).await.unwrap();
        assert!(result[0].observed.is_none());
    }
    let mut session = body_session(plan(1));
    let mut changed = request;
    changed.owner.database_writable = changed.owner.database_writable.map(|value| !value);
    let Err(error) = read_bodies(&mut session, HOST, 1433, &changed).await else { panic!() };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(session.calls.len(), 4);
}

const ONE_MIB: i64 = 1024 * 1024;

fn plan_row(id: i64, size: i64, content: Val) -> Rec {
    replace(
        &plan(1),
        &[
            ("definition_plan_id", Val::Int(id)),
            ("id", Val::Int(id)),
            ("source_bytes", Val::Int(size)),
            ("plan_content_digest", content),
            ("payload", Val::Null),
        ],
    )
}

// The first 33 large plans need a second header read. A small plan, a
// restricted plan and an oversized plan must be excluded from that read.
async fn large_headers(index: &HistoryDefinitions, pressure: Rec) -> HistoryReader<FakeRead> {
    let mut replies = description_with_last_plan(3, true, 36);
    let runtime = (1..=36)
        .map(|id| {
            replace(&identified_runtime(7, 1000), &[("plan_id", Val::Int(id)), ("definition_plan_id", Val::Int(id))])
        })
        .collect();
    let mut headers: Vec<_> = (1..=33).map(|id| plan_row(id, ONE_MIB, Val::Null)).collect();
    headers.push(plan_row(34, 1024, Val::Text("CD".repeat(32))));
    headers.push(replace(&plan_row(35, ONE_MIB, Val::Null), &[("restricted", Val::Bool(true))]));
    headers.push(plan_row(36, 3 * ONE_MIB, Val::Null));
    for rows in [runtime, vec![], vec![replace(&query(), &[("payload", Val::Null)])], headers] {
        replies.extend([Ok(vec![instance_pressure_row()]), Ok(rows)]);
    }
    let fresh = |id| plan_row(id, ONE_MIB, Val::Text("AB".repeat(32)));
    replies.extend([Ok(vec![pressure]), Ok((1..=24).map(fresh).collect())]);
    let mut last: Vec<_> = (25..=33).map(fresh).collect();
    // Permission disappears between the broad read and the smaller admission.
    last[0] = replace(&last[0], &[("restricted", Val::Bool(true)), ("plan_content_digest", Val::Null)]);
    replies.extend([Ok(vec![instance_pressure_row()]), Ok(last)]);
    replies.extend(closing(3, true));
    let selection = HistorySelection::new("2020-01-01T06:00:00Z", "2020-01-01T07:00:00Z", CollectionBudget::default())
        .unwrap()
        .with_definitions(index.clone());
    let mut reader = HistoryReader::with_io(FakeRead::new(replies), selection, HOST.into(), 1433);
    reader.observe().await.unwrap();
    for stream in [TelemetryStream::QueryRuntime, TelemetryStream::QueryWaits, TelemetryStream::QueryDefinitions] {
        assert!(matches!(reader.read_page(stream, None).await.unwrap(), HistoryPage::Page { next_cursor: None, .. }));
    }
    reader
}

#[tokio::test]
async fn only_large_eligible_headers_are_rechecked_and_the_new_permission_controls_the_body() {
    let index = HistoryDefinitions::new(Arc::new(Index::default()));
    let mut reader = large_headers(&index, instance_pressure_row()).await;
    let HistoryPage::Page { records, next_cursor: None } =
        reader.read_page(TelemetryStream::PlanDefinitions, None).await.unwrap()
    else {
        panic!("one complete header page")
    };
    assert_eq!(records.len(), 36);
    let HistoryRow::Definition(StoredDefinition::Plan(plan)) = &records[24] else { panic!() };
    assert_eq!(plan.plan, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted });
    let missing = index.take_missing().unwrap();
    let plans = missing
        .iter()
        .filter(|row| row.version.kind == BodyKind::Plan)
        .map(|row| row.version.native_id.parse::<i64>().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(plans, (1..=34).filter(|id| *id != 25).collect());
    reader.recheck().await.unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn pressure_before_a_large_header_recheck_withholds_the_entire_page() {
    let index = HistoryDefinitions::new(Arc::new(Index::default()));
    let busy = replace(&instance_pressure_row(), &[("worker_queue", Val::Int(100))]);
    let mut reader = large_headers(&index, busy).await;
    let Err(error) = reader.read_page(TelemetryStream::PlanDefinitions, None).await else {
        panic!("pressure must stop this page")
    };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Pressure);
    assert_eq!(
        reader.read.session().calls.iter().filter(|call| call.sql.contains(" AS plan_content_digest")).count(),
        1
    );
    assert!(index.take_missing().unwrap().iter().all(|row| row.version.kind != BodyKind::Plan));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn large_plans_keep_their_content_identity_across_recompiles_but_never_across_xml_changes() {
    let index = HistoryDefinitions::new(Arc::new(Index::default()));
    let version =
        |compiles, content| replace(&plan_revision(compiles, content), &[("source_bytes", Val::Int(256 * 1024))]);
    counters(&index, query(), version(1, "AB")).await;
    let original = index.take_missing().unwrap().pop().unwrap().version;
    counters(&index, query(), version(2, "AB")).await;
    assert_eq!(original, index.take_missing().unwrap().pop().unwrap().version);
    counters(&index, query(), version(2, "CD")).await;
    let changed = index.take_missing().unwrap().pop().unwrap().version;
    assert_eq!(original.kind, BodyKind::Plan);
    assert_eq!(original.identity, changed.identity);
    assert_ne!(original.digest, changed.digest);
}

#[tokio::test]
async fn pressure_between_statements_blocks_the_next_dispatch_and_withholds_partial_success() {
    let index = HistoryDefinitions::new(Arc::new(Index::default()));
    let (header, _) = counters(&index, query(), plan(1)).await;
    let mut version = index.take_missing().unwrap().pop().unwrap().version;
    version.source_bytes = 700 * 1024;
    let mut request = request(&header, version.clone());
    request.versions.push(BodyVersion { native_id: "5".into(), ..version });
    assert_eq!(request.statements().count(), 2);

    let mut replies = description(3, true);
    replies.truncate(4);
    let busy = replace(&instance_pressure_row(), &[("worker_queue", Val::Int(100))]);
    replies.extend([Ok(vec![plan(1)]), Ok(vec![busy])]);
    let mut session = FakeRead::new(replies);
    let Err(error) = read_bodies(&mut session, HOST, 1433, &request).await else {
        panic!("pressure must stop this page")
    };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Pressure);
    assert_eq!(session.calls.iter().filter(|call| call.sql.contains(" AS payload")).count(), 1);
}

#[tokio::test]
async fn a_background_read_of_query_store_names_the_right_that_the_server_refused_it_for() {
    use culprit_mssql_knowledge::{query_store::reads::history::fixture, rights::QUERY_STORE};
    let refused = || {
        let mut replies = description(3, true);
        replies.truncate(2);
        replies.push(Err(ReadError::Source(crate::conn::server_error(229, "private object".into()))));
        crate::read::scripted::provider(HOST, 1433, Some(1), replies).unwrap().0
    };
    let index = HistoryDefinitions::new(Arc::new(Index::default()));
    let (header, _) = counters(&index, query(), plan(1)).await;
    let bodies = request(&header, index.take_missing().unwrap().remove(0).version);
    let named = Some(culprit_model::error::SourceRefusal::missing_right(QUERY_STORE.named));
    for error in [
        refused().telemetry_intervals(&fixture::request(), None).await.unwrap_err(),
        refused().telemetry_definitions(&bodies, None).await.map(drop).unwrap_err(),
    ] {
        assert_eq!(error.diagnostic().unwrap().refusal, named);
    }
}
