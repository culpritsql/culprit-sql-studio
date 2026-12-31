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
    question_of(read, server, None).await.unwrap_or_else(|error| {
        panic!("{} on {:?}: the recording leads to no question: {error:?}", read.id, server.product)
    })
}

/// Whether the question is about something that an earlier poll saw.
pub(super) fn asks_about_a_poll(read: &CaptureRead, server: &Recorded) -> bool {
    match read.selects {
        Selects::Question(_)
        | Selects::Focused(_)
        | Selects::Blocking
        | Selects::CurrentRequestWork
        | Selects::Dataset(DatasetFields::ReadableSecondaryRecovery) => !matches!(read.reader(), Reader::Declared(_)),
        // Somebody can also ask for the plans of all statements, and for everything that was compiled.
        Selects::Dataset(DatasetFields::RetainedPlans | DatasetFields::Native(MssqlDataset::QueryCompilation)) => {
            server.has_a_poll()
        }
        _ => false,
    }
}

/// The same from a collector whose login lacks a right. An error if its poll then leads to no question.
pub(super) async fn question_of(
    read: &CaptureRead,
    server: &Recorded,
    lacks: Option<&Lacks>,
) -> culprit_model::Result<CollectionRequest> {
    let recipe = crate::mssql::declaration().recipes.into_iter().find(|recipe| recipe.id == read.id).unwrap();
    let subject = server.subject.clone();
    let mut request = match (read.selects, read.reader()) {
        (_, Reader::Declared(name)) => name.visit(Question { recipe: &recipe, subject }),
        (Selects::Dataset(DatasetFields::Native(MssqlDataset::QueryCompilation)), _) if server.has_a_poll() => {
            let mut case = OwnedCaptures::new(provider(server, lacks).0).unwrap();
            let query = query_identity(&compilation_row()).unwrap();
            let selection = compiled_queries(&mut case, query, server.query_ids()).await?;
            CollectionRequest { subject, selection, budget: CollectionBudget::default().intersection(&recipe.budget) }
        }
        _ if asks_about_a_poll(read, server) => asked_after_a_poll(&recipe, server, lacks).await?,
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

async fn asked_after_a_poll(
    recipe: &RecipeDescriptor,
    server: &Recorded,
    lacks: Option<&Lacks>,
) -> culprit_model::Result<CollectionRequest> {
    let connected = || provider(server, lacks).0;
    let whole = match &server.subject {
        CollectionSubject::Shared { .. } => Some(this_server(connected).await?),
        _ => None,
    };
    let mut case = OwnedCaptures::new(connected()).unwrap();
    let (subject, selection) = question(&mut case, recipe, whole.as_ref(), server.polled, &Value::Null).await?;
    Ok(CollectionRequest { subject, selection, budget: CollectionBudget::default().intersection(&recipe.budget) })
}
