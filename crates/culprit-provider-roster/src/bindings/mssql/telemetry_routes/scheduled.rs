//! Every capture that the collector can schedule on SQL Server, opened as the collector opens it: through the
//! registration, its built-in profile and the guard that holds the approval. A source whose own guard refuses it on
//! every server collects nothing at all, and a test that opens the reader without a profile can't see that.

use super::*;
use crate::mssql::{activity_routes::replication, scripted::catalog::scheduled as catalog};
use culprit_core::telemetry::TelemetryCollection;
use culprit_model::{Result, SharedResourceKind, error_detail::CollectionStop};
use culprit_mssql_provider::{
    MssqlProvider,
    capture_recipes::{DECLARED, Reader},
    native_test_support::{pool_operational_fixture, scripted::recorded::Recorded},
};
use culprit_protocol::{RecipePurpose, SourceDomain, recipes::RecipeSubject};
use futures_util::FutureExt;
use state::{counters_and_processors as counters, fixtures, operational, settings_and_points as points};
use std::panic::AssertUnwindSafe;

/// An approved capture first looks at the load. The scripts of the ordinary captures don't answer that.
fn under_load(mut replies: Replies, position: usize, load: NativeRow) -> Replies {
    replies.insert(position, Ok(vec![load]));
    replies
}

/// One provider for each kind of server that answers the capture in its own way. Each binds another approval.
fn servers(id: &str, subject: RecipeSubject) -> Vec<MssqlProvider> {
    let replies = match id {
        "mssql.query-history" => {
            vec![query_history::empty_replies(), query_history::boxed::complete_replies(3, true, vec![], vec![])]
        }
        "mssql.resource-history" => vec![under_load(resources::database::replies(), 2, query_history::pressure())],
        "mssql.pool-resource-history" => {
            vec![under_load(resources::pool::replies(), 2, scripted::pool_pressure("2020-01-01T06:02:00Z"))]
        }
        "mssql.deadlock-history" => vec![events::quiet_replies(false)],
        "mssql.system-health-deadlocks" => vec![events::quiet_replies(true)],
        "mssql.settings" => vec![points::azure_settings_replies(), points::boxed_settings_replies()],
        "mssql.wait-counters" => vec![points::azure_wait_replies()],
        "mssql.pool-wait-counters" => vec![counters::pool_wait_replies()],
        "mssql.instance-wait-counters" => [3, 8].map(counters::instance_wait_replies).into(),
        "mssql.plan-cache-summary" => vec![points::plan_cache_replies()],
        "mssql.cleanup" => {
            vec![cleanup::azure_replies(true), cleanup::azure_replies(false), cleanup::cleanup_adr_replies(true)]
        }
        "mssql.operational" => {
            vec![points::azure_operational_replies(), operational::full_local_replies(3, true)]
        }
        "mssql.shared-operational" => vec![operational::shared_operational_replies(instance_metadata())],
        "mssql.pool-operational" => {
            return vec![pool_operational_fixture(22, SourceShutdown::Quiescent).unwrap().2];
        }
        "mssql.replication" => {
            vec![replication::without_replicas(5), under_load(replication::without_replicas(3), 3, instance_pressure())]
        }
        "mssql.activity" => {
            let nobody = |edition| {
                replace(
                    &activity_metadata_row(42),
                    &[
                        ("session_id", Val::Null),
                        ("edition", Val::Int(edition)),
                        ("major", Val::Int(if edition == 3 { 16 } else { 12 })),
                    ],
                )
            };
            let azure = [azure_platform(), database_context(5), nobody(5), database_context(5)];
            vec![azure.map(|row| Ok(vec![row])).into(), activity::script(3, vec![nobody(3)])]
        }
        id => {
            let read = DECLARED.iter().find(|read| read.id == id).unwrap();
            return match read.reader() {
                Reader::Catalog(read) => catalog::EDITIONS
                    .map(|edition| catalog::script(read, edition, vec![]).provider("fixture.invalid", 1433).unwrap().0)
                    .into(),
                _ => {
                    let servers = Recorded::of(read).into_iter().filter(|server| subject.accepts(&server.subject));
                    servers.map(|server| server.provider(None).0).collect()
                }
            };
        }
    };
    let provider = |replies| scripted::provider("fixture.invalid", 1433, Some(1), replies).unwrap().0;
    replies.into_iter().map(provider).collect()
}

fn subject_of(subject: RecipeSubject) -> CollectionSubject {
    match subject {
        RecipeSubject::Database => CollectionSubject::Database,
        RecipeSubject::Shared(SharedResourceKind::Pool) => fixtures::pool_subject(),
        RecipeSubject::Shared(_) => fixtures::instance_subject(),
    }
}

pub(super) fn request(recipe: &RecipeDescriptor, subject: CollectionSubject) -> CollectionRequest {
    let (from, until) = ("2020-01-01T06:00:00Z".to_owned(), "2020-01-01T06:01:00Z".to_owned());
    CollectionRequest {
        subject,
        selection: match recipe.selector.discoverable_collection().unwrap() {
            TelemetryCollection::QueryHistory => {
                CollectionSelection::QueryHistory { from, until: "2020-01-01T07:00:00Z".into() }
            }
            TelemetryCollection::ResourceHistory => CollectionSelection::ResourceHistory { from, until },
            TelemetryCollection::DeadlockHistory => CollectionSelection::DeadlockHistory { from, until, after: None },
            TelemetryCollection::Activity => CollectionSelection::plain_activity(),
            TelemetryCollection::Snapshot(dataset) => CollectionSelection::plain_snapshot(dataset),
            other => panic!("the collector doesn't schedule {other:?}"),
        },
        // What a collector without a budget of its own allows. The driver refuses each statement beyond it.
        budget: CollectionBudget::default().intersection(&recipe.budget),
    }
}

/// Describe, drain and complete one capture, as the collector does.
pub(super) async fn capture(
    source: &mut TelemetrySource,
    request: &CollectionRequest,
) -> Result<(CollectionDescription, Vec<TelemetryRecord>)> {
    let description = source.describe().await?;
    description.matches_request(request)?;
    let mut saved = Vec::new();
    for &stream in BuiltinCaptureFiles::source_streams(request) {
        let mut cursor = None;
        loop {
            match source.read_page(stream, cursor.as_deref()).await? {
                CollectionRead::Page { next_cursor, records } => {
                    saved.extend(records);
                    cursor = next_cursor;
                }
                CollectionRead::Stopped(reason) => return Err(reason.error()),
            }
            if cursor.is_none() {
                break;
            }
        }
    }
    let completed = description.completed(source.finish().await?)?;
    completed.map(|completed| (completed, saved)).ok_or_else(|| CollectionStop::SourceChanged.error())
}

#[tokio::test]
async fn every_capture_that_the_collector_can_schedule_passes_its_own_guard() {
    let (mut covered, mut wrong) = (0, Vec::new());
    for recipe in &crate::mssql::declaration().recipes {
        let RecipeAdmission::BuiltinSafety(_) = &recipe.admission else { continue };
        if recipe.purpose != RecipePurpose::Baseline {
            continue;
        }
        for &subject in &recipe.subjects {
            covered += 1;
            let request = request(recipe, subject_of(subject));
            let profile = builtin_admission(&request, || true);
            let servers = servers(&recipe.id, subject);
            if servers.is_empty() {
                wrong.push(format!("{} has no server here that answers it", recipe.id));
            }
            for (position, server) in servers.into_iter().enumerate() {
                let mut source = super::scheduled_source(&MssqlBinding::bind(server), &request, &profile).unwrap();
                // The panic's own message says what the script lacks.
                let captured = AssertUnwindSafe(capture(source.as_mut(), &request)).catch_unwind().await;
                match captured {
                    Ok(Ok(_)) => assert_eq!(source.close().await, SourceShutdown::Quiescent, "{}", recipe.id),
                    Ok(Err(error)) => wrong.push(format!("{} / {subject:?} / {position}: {error:?}", recipe.id)),
                    Err(_) => wrong.push(format!("{} / {subject:?} / {position} asked for more", recipe.id)),
                }
            }
        }
    }
    let scheduled = DECLARED.iter().filter(|read| read.builtin_safety && read.purpose == RecipePurpose::Baseline);
    assert_eq!(covered, scheduled.map(|read| read.subjects.len()).sum::<usize>());
    assert!(wrong.is_empty(), "{} of them don't:\n{}", wrong.len(), wrong.join("\n"));
}
