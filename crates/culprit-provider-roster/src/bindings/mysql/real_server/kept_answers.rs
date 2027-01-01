//! The collector keeps what a real server answers to every read in pages. A schedule sends a read after its approval, and
//! a person can send it without one.
use super::*;
use crate::{
    mysql::{SourceProfileAdmission, recipe_catalog},
    replay::captured,
};
use culprit_mysql_knowledge::{
    read_request::ReadKind,
    reads::{
        Flavor,
        capture::{profile::check_release, recipes::DECLARED},
    },
};
use culprit_protocol::CollectionBudget;
use support::Queryable;

/// The approval that every installation has for the read.
fn approval(request: &CollectionRequest) -> SourceProfileAdmission {
    let recipe = recipe_catalog().into_iter().find(|recipe| recipe.selector.matches(request)).unwrap();
    let RecipeAdmission::BuiltinSafety(policy) = recipe.admission else { panic!("{} has no approval", recipe.id) };
    let route = culprit_model::plan::digest(b"kept-answers");
    SourceProfileAdmission::for_builtin(route, *policy, None, request.budget.clone(), || true).unwrap()
}

#[tokio::test]
#[ignore = "requires an owned server"]
async fn the_collector_keeps_the_answer_to_every_read_in_pages() {
    let fixture = OwnedServer::open();
    let version: String = fixture.control().await.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let provider: Arc<dyn Provider> = Arc::from(crate::mysql::real_server::provider(&fixture.specification).unwrap());
    let mut captures = OwnedCaptures::new().unwrap();
    let mut lost = vec![];
    for declared in DECLARED {
        let ReadKind::Snapshot(kind) = declared.kind else { continue };
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(kind.dataset()),
            budget: declared.bounded(&CollectionBudget::default()),
        };
        let covered = check_release(declared.approved, Flavor::of_version(&version), &version).is_ok();
        for approval in [None, covered.then(|| approval(&request))].into_iter().take(1 + usize::from(covered)) {
            let label = format!("{} on {version}, approved: {}", declared.id, approval.is_some());
            let open = |request: &CollectionRequest| {
                let read = match &approval {
                    Some(profile) => TelemetryRequest::Profiled { request, profile },
                    None => TelemetryRequest::Ordinary(request),
                };
                provider.as_telemetry().expect("the installed reader").telemetry_source(read)
            };
            if let Err(error) = captured(&mut captures, "kept-answer", request.clone(), open).await {
                lost.push(format!("{label}: {error}"));
            }
        }
    }
    assert!(lost.is_empty(), "the collector has nothing of {lost:#?}");
}
