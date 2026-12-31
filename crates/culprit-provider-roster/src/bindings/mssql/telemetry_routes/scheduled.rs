//! Every capture that the collector can schedule on SQL Server, opened as the collector opens it: through the
//! registration, its built-in profile and the guard that holds the approval. A source whose own guard refuses it on
//! every server collects nothing at all, and a test that opens the reader without a profile can't see that.

use super::*;
use culprit_core::telemetry::TelemetryCollection;
use culprit_model::{Result, SharedResourceKind, error::SourceRefusal, error_detail::CollectionStop};
use culprit_mssql::platform::ENGINE_EDITION_AZURE_SQL_DATABASE;
use culprit_mssql_provider::{
    MssqlProvider,
    capture_recipes::{CaptureRead, DECLARED, releases},
    native_test_support::scripted::recorded::{self, Recorded},
};
use culprit_protocol::{RecipePurpose, SourceDomain, recipes::RecipeSubject};
use futures_util::FutureExt;
use state::fixtures;
use std::panic::AssertUnwindSafe;

/// The built-in approval covers every release that Microsoft maintains. On an older one a person has to ask.
pub(super) fn is_approved(server: &Recorded) -> bool {
    releases::is_approved(server.product.release())
}

/// One provider for each kind of server that answers the capture in its own way. Each binds another approval.
fn servers(id: &str, subject: RecipeSubject) -> Vec<MssqlProvider> {
    let read = DECLARED.iter().find(|read| read.id == id).unwrap();
    let servers = Recorded::of(read).into_iter().filter(|server| subject.accepts(&server.subject));
    servers.filter(is_approved).map(|server| recorded::provider(&server, None).0).collect()
}

fn subject_of(subject: RecipeSubject) -> CollectionSubject {
    match subject {
        RecipeSubject::Database | RecipeSubject::DatabaseWhenAsked => CollectionSubject::Database,
        RecipeSubject::Shared(SharedResourceKind::Pool) => fixtures::pool_subject(),
        RecipeSubject::Shared(_) => fixtures::instance_subject(),
    }
}

pub(super) fn request(recipe: &RecipeDescriptor, subject: CollectionSubject) -> CollectionRequest {
    // They are recorded, and nobody asks a server for later events or samples than it has.
    let (from, until) = ("2020-01-01T05:59:00Z".to_owned(), "2020-01-01T06:00:00Z".to_owned());
    CollectionRequest {
        subject,
        selection: match recipe.selector.discoverable_collection().unwrap() {
            TelemetryCollection::QueryHistory => {
                CollectionSelection::QueryHistory { from: "2020-01-01T05:00:00Z".into(), until }
            }
            TelemetryCollection::ResourceHistory => CollectionSelection::ResourceHistory { from, until },
            TelemetryCollection::DeadlockHistory => CollectionSelection::DeadlockHistory { from, until, after: None },
            TelemetryCollection::Activity => CollectionSelection::plain_activity(),
            TelemetryCollection::Snapshot(dataset) => match &recipe.selector {
                RecipeSelector::Source { source, .. } => CollectionSelection::source_snapshot(dataset, &**source),
                _ => CollectionSelection::plain_snapshot(dataset),
            },
            other => panic!("the collector doesn't schedule {other:?}"),
        },
        // What a collector without a budget of its own allows. The driver refuses each statement beyond it.
        budget: CollectionBudget::default().intersection(&recipe.budget),
    }
}

/// Describe, drain and complete one capture, as the collector does.
pub(in crate::bindings::mssql) async fn capture(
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
        if !recipe.purpose.serves(RecipePurpose::Baseline) {
            continue;
        }
        for &subject in &recipe.subjects {
            let request = request(recipe, subject_of(subject));
            if !recipe.is_scheduled_for(&request.subject) {
                continue;
            }
            covered += 1;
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
    let scheduled = DECLARED.iter().filter(|read| read.builtin_safety && read.purpose.serves(RecipePurpose::Baseline));
    let subjects = scheduled.flat_map(|read| read.subjects).filter(|one| **one != RecipeSubject::DatabaseWhenAsked);
    assert_eq!(covered, subjects.count());
    assert!(wrong.is_empty(), "{} of them don't:\n{}", wrong.len(), wrong.join("\n"));
}

/// No address says what kind of server answers there. So a read that only one product has asks the server first, and any
/// other one gets no other statement. That also goes for a read of Azure SQL Database that a collector may schedule and
/// nobody does yet, because a person can ask any server for it.
#[tokio::test]
async fn a_read_that_the_server_doesnt_have_ends_after_the_question_for_its_edition() {
    let declaration = crate::mssql::declaration();
    let is_scheduled = |read: &&CaptureRead| read.builtin_safety && read.purpose.serves(RecipePurpose::Baseline);
    let of_a_database = |read: &&CaptureRead| read.subjects.contains(&RecipeSubject::Database);
    // Without a list a read answers everywhere.
    let not_everywhere = DECLARED.iter().filter(of_a_database).filter(|r| r.builtin_safety && !r.editions.is_empty());
    let mut said = std::collections::BTreeMap::new();
    for read in not_everywhere {
        let id = read.id;
        let recipe = declaration.recipes.iter().find(|recipe| recipe.id == id).unwrap();
        let is_scheduled = is_scheduled(&read);
        let is_only_on_azure = read.editions == [ENGINE_EDITION_AZURE_SQL_DATABASE];
        if !is_scheduled && (!is_only_on_azure || recipe.selector.discoverable_collection().is_none()) {
            continue;
        }
        let request = request(recipe, CollectionSubject::Database);
        for edition in [2, 3, 4, 5, 8].into_iter().filter(|edition| !read.editions.contains(edition)) {
            let own = NativeRow::of(&[("edition", Val::Int(edition))]);
            // An address that looks like Azure's proves nothing either.
            let (provider, trace) =
                scripted::provider("shop.database.windows.net", 1433, Some(1), vec![Ok(vec![own])]).unwrap();
            let binding = MssqlBinding::bind(provider);
            let source = if is_scheduled {
                super::scheduled_source(&binding, &request, &builtin_admission(&request, || true))
            } else {
                binding.telemetry_source(TelemetryRequest::Ordinary(&request))
            };
            let mut source = source.unwrap();
            let error = source.describe().await.err().unwrap();
            assert!(error.diagnostic().is_some_and(|d| d.is_not_offered()), "{id} on {edition}: {error:?}");
            said.insert(id, error.message.clone());
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
            assert_eq!(trace.calls().len(), 1, "{id} on {edition}");
        }
    }
    // These two ask for something that every server has. So it isn't enough to say that this one lacks it.
    let elsewhere = [
        (
            "mssql.plan-cache-summary",
            "This server has a plan cache, but Culprit doesn't collect its history from this kind of server yet. A scan \
             shows what is in the plan cache now.",
        ),
        (
            "mssql.wait-counters",
            "This server counts waits only for all of its databases together, so this database has no history of its own \
             waits. Add the whole server as a target of the collector to get the history of the server's waits.",
        ),
    ];
    for (id, words) in &said {
        let general = SourceRefusal::NOT_OFFERED.message().render();
        let expected = elsewhere.iter().find(|(read, _)| read == id).map_or(general.as_str(), |(_, words)| *words);
        assert_eq!(words, expected, "{id}");
    }
    assert!(elsewhere.iter().all(|(id, _)| said.contains_key(id)), "{said:?}");
    assert!(
        said.contains_key("mssql.database-native-failures") && said.contains_key("mssql.suspect-pages"),
        "{said:?}"
    );
}
