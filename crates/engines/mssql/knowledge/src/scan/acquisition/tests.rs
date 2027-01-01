//! What a scan records about each source, whatever the login may read.
use super::*;
use crate::{
    capture_recipes::CaptureRead,
    catalog::reads::settings::fixture::{identity, options},
    query_store::reads::reader::Reader,
    row::{NativeRow, Val, replace},
    session::{
        ReadResult, SqlServerSession,
        scripted::{FakeRead, refusal},
    },
    sql_parameter::SqlParameter,
};
use culprit_model::{CaptureIdentity, ErrorCode, SourceState};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use std::collections::BTreeMap;

/// A server that answers each statement with a refusal. So a scan records every source that it asks.
struct Refusing;

#[derive(Default)]
struct RefusedRead(u32);

#[async_trait::async_trait]
impl SqlServerSession for RefusedRead {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> Engine {
        FakeRead::new(Vec::new()).engine()
    }
    async fn query(&mut self, sql: &str, _: Vec<SqlParameter>, _: usize) -> ReadResult<Vec<NativeRow>> {
        self.0 += 1;
        if sql == crate::catalog::visibility::DATABASE_METADATA {
            // A refusal would mark the whole catalog as unread, asked or not.
            return Ok(vec![NativeRow::of(&[("metadata_visibility", Val::Int(1))])]);
        }
        Err(refusal(ErrorCode::QueryFailed, 208))
    }
    fn queries(&self) -> u32 {
        self.0
    }
    fn connection_generation(&self) -> Option<u64> {
        Some(1)
    }
    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}

impl ScanSessions for Refusing {
    type Session = RefusedRead;
    fn open(&self, _: CollectionBudget) -> RefusedRead {
        RefusedRead::default()
    }
    fn declared(&self, _: &CaptureRead, _: &CollectionBudget) -> Result<(RefusedRead, CollectionBudget)> {
        Ok((RefusedRead::default(), CollectionBudget::default()))
    }
    fn endpoint(&self) -> (&str, u16) {
        ("db.example", 1433)
    }
    fn observation_identity(&self) -> Result<CaptureIdentity> {
        Ok(CaptureIdentity { observation_id: "scan".into(), revision: None })
    }
    fn resource_history(&self) -> RefusedRead {
        RefusedRead::default()
    }
    fn resource_counters(&self) -> RefusedRead {
        RefusedRead::default()
    }
    fn operations(&self) -> RefusedRead {
        RefusedRead::default()
    }
    fn query_store(&self) -> Reader<RefusedRead> {
        Reader::new(RefusedRead::default())
    }
}

type Recorded = BTreeMap<String, (SourceState, Option<String>)>;

/// What a scan of this edition records, by whether the login may read the server's state.
async fn recorded(edition: i64, server_state: Val) -> Recorded {
    let row = replace(
        &identity(Some("16"), "16.0", edition),
        &[("can_view_database_state", server_state.clone()), ("can_view_server_state", server_state)],
    );
    let mut native = FakeRead::new(vec![Ok(vec![row]), Ok(vec![]), Ok(vec![options()])]);
    let probe = probe::reads::run(&mut native).await.unwrap();
    let options = SnapshotOptions::default();
    let engine = FakeRead::new(Vec::new()).engine();
    let request = ScanRequest::start("orders", Environment::default(), engine, &options, false).unwrap();
    let scan = request.bind(&Refusing, probe);
    let (workloads, schema) = (scan.workloads().await.unwrap(), scan.schema().await.unwrap());
    let (server, resources) = (scan.server().await.unwrap(), scan.resources().await.unwrap());
    let checked = scan.checked_reads().await;
    let read = scan.finish(workloads, schema, server, resources, checked).await.unwrap();
    let mut coverage = read.workloads.requested.coverage;
    coverage.merge(read.originals.storage.coverage);
    read.followup_coverage.into_iter().for_each(|part| coverage.merge(part));
    let sources = coverage.outcomes().into_iter().chain(read.base.sources);
    sources.map(|read| (read.source.to_string(), (read.state, read.reason.map(|why| why.to_string())))).collect()
}

/// Without an outcome, a check takes a source for complete, and a problem that nobody could see for solved.
#[tokio::test]
async fn a_login_without_server_state_records_every_source_that_it_cannot_ask() {
    for edition in [3, 5] {
        let asked = recorded(edition, Val::Int(1)).await;
        for (right, why) in [
            (Val::Int(0), ", which this login lacks."),
            (
                Val::Null,
                "SQL Server could not establish the effective VIEW DATABASE STATE / VIEW SERVER STATE permission.",
            ),
        ] {
            let found = recorded(edition, right).await;
            let names = |all: &Recorded, others: &Recorded| {
                all.keys().filter(|name| !others.contains_key(*name)).cloned().collect::<Vec<_>>()
            };
            assert_eq!(names(&asked, &found), [""; 0], "edition {edition} says nothing about them");
            assert_eq!(names(&found, &asked), [""; 0], "edition {edition} never asks them");
            for source in [sources::FILE_LATENCY, sources::MISSING_INDEXES] {
                let (state, reason) = &found[source.name];
                assert_eq!(*state, SourceState::Unavailable);
                assert!(reason.as_ref().unwrap().ends_with(why), "{reason:?}");
            }
        }
    }
}

/// Edition 6 is Azure Synapse. Nobody has checked which of these views it has.
#[tokio::test]
async fn a_server_of_another_kind_is_not_asked_who_waits_to_compile_and_the_scan_says_why() {
    for (edition, expected) in [
        (3, SourceState::Unavailable),
        (5, SourceState::Unavailable),
        (8, SourceState::Unavailable),
        (6, SourceState::NotApplicable),
    ] {
        let (state, reason) = recorded(edition, Val::Int(1)).await.remove(sources::COMPILATION_GATEWAYS.name).unwrap();
        assert_eq!(state, expected, "edition {edition}");
        let says_it_was_not_asked = reason.unwrap().ends_with("or it doesn't say which one it is.");
        assert_eq!(says_it_was_not_asked, expected == SourceState::NotApplicable, "edition {edition}");
    }
}
