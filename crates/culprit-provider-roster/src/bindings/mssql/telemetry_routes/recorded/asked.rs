//! What a case asks a recorded server. Most questions are about a request that a poll saw, so their recordings begin with
//! that poll.
use super::*;
use crate::bindings::mssql::native_captures::{
    OwnedCaptures,
    questions::{compiled_queries, question, this_server},
};
use culprit_mssql::{
    capture_recipes::Selects,
    dataset::MssqlDataset,
    query_store::{identity::query_identity, reads::fixture::compilation_row},
};
use culprit_protocol::DatasetFields;

/// What a collector without a budget of its own asks this read.
pub(super) async fn request(read: &CaptureRead, server: &Recorded) -> CollectionRequest {
    let request = request_if_any(read, server).await;
    request.unwrap_or_else(|error| {
        panic!("{} on {:?}: the recording leads to no question: {error:?}", read.id, server.product)
    })
}

/// The same for a server of which a case may not get as far as this question.
pub(super) async fn request_if_any(read: &CaptureRead, server: &Recorded) -> culprit_model::Result<CollectionRequest> {
    let recipe = crate::mssql::declaration().recipes.into_iter().find(|recipe| recipe.id == read.id).unwrap();
    let subject = server.subject.clone();
    let mut request = match (read.selects, read.reader()) {
        (_, Reader::Declared(name)) => name.visit(Question { recipe: &recipe, subject }),
        (
            Selects::Question(_)
            | Selects::Focused(_)
            | Selects::Blocking
            | Selects::CurrentRequestWork
            | Selects::Dataset(DatasetFields::ReadableSecondaryRecovery),
            _,
        ) => asked_after_a_poll(&recipe, server).await?,
        // Somebody can also ask for the plans of all statements.
        (Selects::Dataset(DatasetFields::RetainedPlans), _) if server.has_a_poll() => {
            asked_after_a_poll(&recipe, server).await?
        }
        (Selects::Dataset(DatasetFields::Native(MssqlDataset::QueryCompilation)), _) if server.has_a_poll() => {
            let mut case = OwnedCaptures::new(provider(server, None).0).unwrap();
            let query = query_identity(&compilation_row()).unwrap();
            let selection = compiled_queries(&mut case, query, server.query_ids()).await.unwrap();
            CollectionRequest { subject, selection, budget: CollectionBudget::default().intersection(&recipe.budget) }
        }
        _ => scheduled::request(&recipe, subject),
    };
    request.budget.page_rows = server.page_rows().unwrap_or(request.budget.page_rows);
    Ok(request)
}

struct Question<'a> {
    recipe: &'a RecipeDescriptor,
    subject: CollectionSubject,
}

impl ReadVisitor for Question<'_> {
    type Output = CollectionRequest;

    fn point<R: PointRead>(self) -> CollectionRequest {
        scheduled::request(self.recipe, self.subject)
    }

    fn paged<R: PagedRead>(self) -> CollectionRequest {
        scheduled::request(self.recipe, self.subject)
    }

    fn selected<R: SelectedRead>(self) -> CollectionRequest {
        CollectionRequest {
            subject: self.subject,
            selection: crate::mssql::selections::about::<R>(R::recorded_target()),
            budget: CollectionBudget::default().intersection(&self.recipe.budget),
        }
    }
}

async fn asked_after_a_poll(recipe: &RecipeDescriptor, server: &Recorded) -> culprit_model::Result<CollectionRequest> {
    let connected = || provider(server, None).0;
    let whole = match &server.subject {
        CollectionSubject::Shared { .. } => Some(this_server(connected).await?),
        _ => None,
    };
    let mut case = OwnedCaptures::new(connected()).unwrap();
    let (subject, selection) = question(&mut case, recipe, whole.as_ref(), &Value::Null).await?;
    Ok(CollectionRequest { subject, selection, budget: CollectionBudget::default().intersection(&recipe.budget) })
}
