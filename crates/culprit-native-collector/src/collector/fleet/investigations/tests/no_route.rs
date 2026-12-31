//! A question that no saved connection can ask says so, wherever its incident was recorded.

use super::super::Investigations;
use super::{
    recorded::original_incident,
    runtime::Runtime,
    source_reads::{group_members, node_work, query_history, temporary, workers},
    support::{Harness, WITHOUT_RECIPES, assert_no_lost_change, boxed},
};
use crate::collector::outbox::pass;
use culprit_clickhouse_knowledge::own_conditions::ClickhouseConditionFamily;
use culprit_core::telemetry::*;
use culprit_model::SharedResourceKind;
use culprit_mssql::dataset::IncidentFamily;
use culprit_mysql_knowledge::incidents::MysqlIncidentFamily;
use culprit_postgres_knowledge::incident_history::PostgresIncidentFamily;
use culprit_protocol::{CollectionTarget, collector_fleet::DiagnosticAnalysisIssue};
use culprit_yugabyte_knowledge::diagnostic_incident::YugabyteIncidentFamily;
use std::time::Duration;

const MINUTE: Duration = Duration::from_secs(60);

/// A place whose incidents ask something. Each one has its own way back to the connection that can ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// What the poll of a database sees.
    Poll,
    /// The hours of a query history.
    Hours,
    /// Any other read of a database.
    DatabaseRead,
    /// What such a read says about the whole database. Only the read itself names the server that answered.
    WholeDatabase,
    /// The log of the queries that ended.
    EndedQueries,
    Server,
    Node,
    Pool,
    /// The members of a group, as one server lists them. Nobody plans the operational read of such a server.
    Group,
}

impl Place {
    fn next(self) -> Option<Self> {
        Some(match self {
            Self::Poll => Self::Hours,
            Self::Hours => Self::DatabaseRead,
            Self::DatabaseRead => Self::WholeDatabase,
            Self::WholeDatabase => Self::EndedQueries,
            Self::EndedQueries => Self::Server,
            Self::Server => Self::Node,
            Self::Node => Self::Pool,
            Self::Pool => Self::Group,
            Self::Group => return None,
        })
    }

    /// None if nobody asks anything about what is found there. A new kind of incident doesn't compile until it is here.
    fn of(scope: &DiagnosticScope) -> Option<Self> {
        let asks = match &scope.population {
            DiagnosticPopulation::Activity { .. } => Self::Poll,
            DiagnosticPopulation::QueryHistory { .. } => Self::Hours,
            // The server only keeps the sums, so there is nothing more to ask it about that hour.
            DiagnosticPopulation::CountedHistory { .. } => return None,
            DiagnosticPopulation::Source { source, .. } => match source {
                DiagnosticSourceKind::Engine(EngineConditionSource::Mssql(family)) => match family {
                    IncidentFamily::WorkerQueues | IncidentFamily::Cleanup | IncidentFamily::TaskSpace => {
                        Self::DatabaseRead
                    }
                    IncidentFamily::MemoryFailures | IncidentFamily::DamagedPages => return None,
                },
                DiagnosticSourceKind::Engine(EngineConditionSource::Clickhouse(family)) => match family {
                    ClickhouseConditionFamily::Operational => Self::EndedQueries,
                },
                DiagnosticSourceKind::Provider(ProviderIncidentSource::Mysql(family)) => match family {
                    MysqlIncidentFamily::Group => return Some(Self::Group),
                    MysqlIncidentFamily::Channels => Self::DatabaseRead,
                    MysqlIncidentFamily::Allocators
                    | MysqlIncidentFamily::Digests
                    | MysqlIncidentFamily::GlobalStatus
                    | MysqlIncidentFamily::ThreadPool
                    | MysqlIncidentFamily::Galera => return None,
                },
                DiagnosticSourceKind::Provider(ProviderIncidentSource::Yugabyte(family)) => match family {
                    YugabyteIncidentFamily::Operational => Self::WholeDatabase,
                },
                DiagnosticSourceKind::Provider(ProviderIncidentSource::Postgres(family)) => match family {
                    PostgresIncidentFamily::Database => Self::WholeDatabase,
                    PostgresIncidentFamily::Sequences
                    | PostgresIncidentFamily::Cleanup
                    | PostgresIncidentFamily::Archiver
                    | PostgresIncidentFamily::Slots
                    | PostgresIncidentFamily::TimescaleJobs => return None,
                },
                DiagnosticSourceKind::Provider(ProviderIncidentSource::Mssql(_))
                | DiagnosticSourceKind::NativeFailures
                | DiagnosticSourceKind::QueryHistory
                | DiagnosticSourceKind::Deadlocks
                | DiagnosticSourceKind::StatementCounters => return None,
            },
        };
        match &scope.target {
            CollectionTarget::Database(_) => Some(asks),
            CollectionTarget::Shared(owner) => match owner.kind {
                SharedResourceKind::Instance => Some(Self::Server),
                SharedResourceKind::Node => Some(Self::Node),
                SharedResourceKind::Pool => Some(Self::Pool),
                SharedResourceKind::Cluster => None,
            },
            CollectionTarget::ConfiguredConnection(_) => None,
        }
    }

    /// An incident from there whose question can be asked at once.
    async fn incident(self) -> Runtime {
        let shared = |kind| boxed(move || async move { Runtime::from_fixture(workers::shared_by(kind).await).await });
        match self {
            Self::Poll => boxed(Runtime::new).await,
            Self::Hours => {
                boxed(|| async { Runtime::from_captured_fixture(query_history::fixture().await).await }).await
            }
            Self::DatabaseRead => {
                boxed(|| async { Runtime::from_fixture(temporary::fixture(true, true).await).await }).await
            }
            Self::WholeDatabase => boxed(|| async { Runtime::from_fixture(node_work::fixture().await).await }).await,
            Self::EndedQueries => boxed(|| async { original_incident().await.0 }).await,
            Self::Server => shared(SharedResourceKind::Instance).await,
            Self::Node => shared(SharedResourceKind::Node).await,
            Self::Pool => shared(SharedResourceKind::Pool).await,
            Self::Group => boxed(|| async { Runtime::from_fixture(group_members::fixture().await).await }).await,
        }
    }
}

impl Runtime {
    /// Every poll fails from now on. They come once a minute.
    fn lose_every_route(&mut self) -> Investigations {
        let mut inventory = self.fixture.inventory.clone();
        for schedule in inventory.targets.iter_mut().flat_map(|target| &mut target.schedules) {
            schedule.every_seconds = 60;
        }
        std::mem::replace(&mut self.investigations, Investigations::new(&inventory, "one"))
    }

    /// The only incident from there that still has a question. The recorded query of ClickHouse comes beside a page
    /// wait.
    async fn only_owing(&self, place: Place) -> DiagnosticEpisode {
        assert_no_lost_change(&self.fixture.outbox);
        let page = self.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8).await.unwrap();
        let incidents = page.checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes);
        let is_wanted =
            |incident: &DiagnosticEpisode| incident.has_owed_question() && Place::of(&incident.scope) == Some(place);
        let [incident] = incidents.filter(is_wanted).collect::<Vec<_>>().try_into().unwrap();
        incident
    }
}

/// What it says about each question that has a reason.
fn reasons(incident: &DiagnosticEpisode) -> Vec<DiagnosticAnalysisIssue> {
    let followups = incident.source_reads.iter().filter_map(|stage| stage.state.issue());
    incident.issue.iter().chain(followups).cloned().collect()
}

#[tokio::test]
async fn a_question_without_a_connection_says_so_once_and_is_asked_when_one_is_back() {
    use DiagnosticAnalysisIssue::{NoRoute, Queued};
    for place in std::iter::successors(Some(Place::Poll), |place| place.next()) {
        let mut runtime = place.incident().await;
        let before = runtime.only_owing(place).await;
        let calls = runtime.native_calls();
        let known = runtime.lose_every_route();
        for minute in 0..=5 {
            if minute > 0 {
                pass(MINUTE).await;
            }
            assert!(!runtime.enroll().await, "{place:?}");
            let now = runtime.only_owing(place).await;
            if minute < 3 {
                assert_eq!(now, before, "{place:?}, minute {minute}");
            } else {
                let says = reasons(&now);
                assert!(!says.is_empty() && says.iter().all(|reason| *reason == NoRoute), "{place:?}: {says:?}");
                let said = now.revision.get() - before.revision.get();
                assert_eq!(said, says.len() as u64, "{place:?}, minute {minute}: each question says it once");
            }
        }
        assert_eq!(runtime.native_calls(), calls, "{place:?}");
        // The connection that recorded the incident is the one that leads back to it.
        runtime.investigations = known;
        assert!(runtime.enroll().await, "{place:?}");
        assert!(reasons(&runtime.only_owing(place).await).contains(&Queued), "{place:?}");
    }
}

/// What a connection said about the question tells more than its absence.
#[tokio::test]
async fn a_reason_that_lasts_stays_while_no_connection_leads_there() {
    use DiagnosticAnalysisIssue::CostUnqualified;
    let mut harness = Harness::new(1).await;
    harness.backend.recipe.admission = RecipeAdmission::Unqualified;
    let mut runtime = Runtime::from_fixture(harness).await;
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.only_issue().await, Some(CostUnqualified));
    runtime.lose_every_route();
    for _ in 0..5 {
        assert!(!runtime.enroll().await);
        assert_eq!(runtime.only_issue().await, Some(CostUnqualified));
        pass(MINUTE).await;
    }
}

/// The reason of an earlier connection was over, and then none was left. So the next one that leads there may say its
/// own.
#[tokio::test]
async fn whichever_connection_is_back_first_says_what_it_finds() {
    use DiagnosticAnalysisIssue::{CostUnqualified, NoRoute, Unsupported};
    let mut runtime = Runtime::new().await;
    runtime.fixture.backend.accept = false;
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.only_issue().await, Some(CostUnqualified));
    runtime.fixture.backend.accept = true;
    assert!(runtime.enroll().await);

    let binding = runtime.investigations.bindings.get("target").unwrap();
    let (source, revision) = (binding.source.clone(), binding.revision.clone());
    let targets = &mut runtime.fixture.inventory.targets;
    targets.push(FleetTarget { id: "other".into(), connection: WITHOUT_RECIPES.into(), ..targets[0].clone() });
    for target in runtime.investigations.targets.iter_mut() {
        target.schedules[0].every_seconds = 60;
    }
    runtime.investigations.targets.push(runtime.fixture.inventory.targets[1].clone());
    runtime.investigations.targets[1].schedules[0].every_seconds = 60;
    runtime.investigations.bindings.invalidate("target");
    for _ in 0..=3 {
        assert!(!runtime.enroll().await);
        pass(MINUTE).await;
    }
    assert_eq!(runtime.only_issue().await, Some(NoRoute));
    runtime.investigations.bindings.observe("other", &source, &revision).unwrap();
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.only_issue().await, Some(Unsupported));
}
