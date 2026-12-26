//! What a question to SQL Server can begin with. Each says whether the database was writable, so a question is refused
//! when the database has changed its role since.
use super::{
    CollectionDescription, MssqlPrerequisite, NativeDataset, SourceContinuity, SourceObservation, SourcePartition,
    SourceReadExecutionScope, SourceReadPrerequisite, SourceReadQuestion, StateSnapshotDescription,
    StateSourceCoverage, original,
};
use crate::telemetry::native_read_context::tests::read_context;
use culprit_model::{NativeActivityIdentity, NativeQueryIdentity, time::TelemetryInterval};
use culprit_mssql::dataset::LocalResourceRead;
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};
use culprit_protocol::{
    DatasetFields, IntervalRecording, QueryHistoryDescription, QueryHistoryPopulationBinding, QueryIdGeneration,
};

type Dataset = DatasetFields<MssqlDataset>;

enum Start {
    Poll,
    QueryHistory,
    Snapshot(Dataset),
}

/// A new question doesn't compile before it says here what it can begin with.
fn starts(question: MssqlQuestion) -> &'static [Start] {
    use Start::{Poll, QueryHistory, Snapshot};
    match question {
        MssqlQuestion::CompilationHistory => &[Poll, QueryHistory],
        MssqlQuestion::TemporarySpaceContributors => &[Snapshot(Dataset::Cleanup)],
        MssqlQuestion::WorkerStarvation => &[Poll, Snapshot(Dataset::Operational)],
        MssqlQuestion::StatementDefinitions => &[Poll, Snapshot(Dataset::Native(MssqlDataset::CachedRuntime))],
        MssqlQuestion::HyperscaleLogComponents
        | MssqlQuestion::RelationalInputContext
        | MssqlQuestion::CurrentExecutionProfile
        | MssqlQuestion::OutputGrantRetention => &[Poll],
    }
}

fn query_ids() -> QueryIdGeneration {
    QueryIdGeneration::Known { id: "state-of-the-database".into() }
}

fn source(start: &Start) -> CollectionDescription {
    let context = read_context();
    let (partition, observation) = match start {
        Start::Poll => return original().source,
        Start::QueryHistory => (
            SourcePartition::Target,
            SourceObservation::QueryHistory(QueryHistoryDescription {
                interval: TelemetryInterval {
                    native_id: "11".into(),
                    from: "2020-01-01T10:00:00Z".into(),
                    until: "2020-01-01T11:00:00Z".into(),
                },
                recording: IntervalRecording::Throughout,
                query_ids: query_ids(),
                acquisition_owner: Some(Box::new(context.clone())),
                population_catalog: None,
                population_binding: QueryHistoryPopulationBinding::Unknown,
                waits: None,
                dimensions: Default::default(),
                native_properties: Default::default(),
            }),
        ),
        Start::Snapshot(dataset) => {
            let snapshot = StateSnapshotDescription {
                dataset: dataset.map_native(NativeDataset::Mssql),
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::observed("first-evidence".into(), 1, true)],
            };
            let writable = LocalResourceRead::for_dataset(*dataset).and(context.database_writable);
            (context.partition.clone(), SourceObservation::snapshot_with_role(snapshot, writable))
        }
    };
    CollectionDescription {
        target: context.target,
        partition,
        source: "first-evidence".into(),
        continuity: SourceContinuity::Unverified,
        observation,
    }
}

/// The questions that can begin with something else than a poll.
fn prerequisite(question: MssqlQuestion) -> Option<MssqlPrerequisite> {
    let native = |id: &str| NativeActivityIdentity { id: id.into(), generation: "2020-01-01T10:00:00.003".into() };
    Some(match question {
        MssqlQuestion::CompilationHistory => MssqlPrerequisite::ObservedQueryHistoryFailure {
            query: NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() },
            query_ids: query_ids(),
        },
        MssqlQuestion::TemporarySpaceContributors => {
            MssqlPrerequisite::ObservedCleanupBoundary { session: native("57"), transaction: native("1001") }
        }
        MssqlQuestion::WorkerStarvation => MssqlPrerequisite::ObservedWorkerQueue,
        MssqlQuestion::StatementDefinitions => MssqlPrerequisite::ObservedStatements { statements: vec![] },
        _ => return None,
    })
}

#[test]
fn every_question_is_refused_when_the_capture_that_it_begins_with_says_another_role() {
    for question in MssqlQuestion::ALL {
        let Some(prerequisite) = prerequisite(*question) else {
            assert!(matches!(starts(*question), [Start::Poll]), "{question:?}");
            continue;
        };
        let prerequisite = SourceReadPrerequisite::Mssql(prerequisite);
        for start in starts(*question).iter().filter(|start| !matches!(start, Start::Poll)) {
            let first = prerequisite.original_context(&source(start)).unwrap();
            let asked_of = |writable| {
                let mut now = read_context();
                now.database_writable = Some(writable);
                let scope = SourceReadExecutionScope::from_context(SourceReadQuestion::Mssql(*question), &now);
                scope.unwrap().matches_original_context(&first)
            };
            assert!(asked_of(true), "{question:?}");
            assert!(!asked_of(false), "{question:?}");
        }
    }
}
