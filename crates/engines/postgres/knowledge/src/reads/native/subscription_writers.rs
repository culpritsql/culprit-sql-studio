//! Who else writes to the tables of a subscription that has stopped.
use crate::reads::{
    asked_server,
    declaration::{DeclaredRecipe, QuestionRead, SINCE_18, TELEMETRY, check_release},
    focused::ReadEndpoint,
    native::{
        self,
        local_context::{self, Context, SameConnection},
        metadata,
    },
};
#[cfg(any(test, feature = "native-test-support"))]
use crate::{family::scripted::Answers, fixtures::writer_rows};
use crate::{
    family::{declared::Recipe, rights::ALL_STATS},
    own_scans::DatabaseAnalysis,
    subscription_writers::{
        ROWS, SUBSCRIPTION_WRITERS_SOURCE, StoppedSubscription, SubscriptionWriters, SubscriptionWritersRead, query,
    },
};
use culprit_model::{Error, ErrorCode, Result, derived_diagnosis::EvidenceUse, message};
use culprit_protocol::{
    CollectionBudget, CollectionStop, LocalResourceReadScope, RecipePurpose, RetainedPointFamily,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    source_read::{ReadAuthority, ReadPolicy, ReadSource, SameAs},
    text_query::{ArrayParameter, QueryRead},
};

/// Its one statement, and what names the server before and after.
const LIMIT: CollectionBudget =
    CollectionBudget { max_queries: 8, max_snapshot_rows: ROWS as u32, page_rows: ROWS as u32, ..TELEMETRY };

/// Who else writes to the tables of a subscription that has stopped.
pub struct OtherWriters;

impl DeclaredRecipe for OtherWriters {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.subscription-writers"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::Measured(SINCE_18),
        on_standby: OnStandby::Answers,
        sources: &[SUBSCRIPTION_WRITERS_SOURCE],
        limit: LIMIT,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        writer_rows::recorded()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "sessions": [{ "client": { "application": "nightly-import" } }] })
    }
}

impl QuestionRead for OtherWriters {
    const POLICY: ReadPolicy = ReadPolicy {
        order: 13,
        authority: ReadAuthority::Local,
        needs_same: SameAs::Run,
        source: ReadSource::Fixed(SUBSCRIPTION_WRITERS_SOURCE),
        // The worker starts again and again, and the row in its way is still there after the errors.
        needs_live_episode: false,
        prompt: Some(|| message!("incident.pg_subscription.writers.title")),
        missing_right: Some(|| message!("incident.pg_subscription.writers.missing_right")),
        without_answer: |why| message!("incident.pg_subscription.writers.without_answer", why = why),
    };
    const HISTORY: Option<RetainedPointFamily> = None;
    fn statements(_: &CollectionBudget, version: &u32) -> Result<Vec<String>> {
        check_release(Some(SINCE_18), *version)?;
        let mut statements = asked_server::context(*version)?;
        statements.push(query());
        Ok(statements)
    }
}

/// The question is about one subscription of the server that the incident is about.
pub struct SubscriptionSelection<'a> {
    pub execution: &'a LocalResourceReadScope,
    pub subscription: &'a StoppedSubscription,
}

pub async fn capture<R: QueryRead>(
    reader: &mut R,
    selection: SubscriptionSelection<'_>,
    endpoint: &ReadEndpoint,
) -> Result<SubscriptionWritersRead> {
    let ReadEndpoint { host, port, grammar, approved, .. } = endpoint;
    let SubscriptionSelection { execution, subscription } = selection;
    if !subscription.is_valid() {
        return Err(native::invalid());
    }
    let opening_generation = reader.connection_generation();
    let before = Box::new(Box::pin(metadata::activity(reader, host, *port)).await?);
    check_release(approved.clone()?, before.version)?;
    // An older server doesn't count what was in the way, so an approval of its own doesn't help.
    check_release(Some(SINCE_18), before.version)?;
    if !before.full_visibility {
        return Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
    }
    let generation = reader.connection_generation().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
    if opening_generation.is_some_and(|original| original != generation) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let mut held = SameConnection::new(reader, generation);
    let reader = &mut held;
    let owner = Box::pin(Context::observe(reader, &before)).await?;
    let owner = Box::new(owner.ok_or_else(|| CollectionStop::SourceUnavailable.error())?);
    if !execution.accepts_answer(&owner.read_context()?, None) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let asked = ArrayParameter::Text(vec![subscription.id.clone(), subscription.counted_at.clone()]);
    let rows = reader.query_array_rows(&query(), asked, ROWS).await?;
    let (writers, coverage) = SubscriptionWriters::decode(subscription.clone(), &rows, grammar)?;
    let completion = Box::pin(local_context::complete(reader, host, *port, &before, Some(&owner))).await?;
    if !completion.full_visibility {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(SubscriptionWritersRead { context: completion.context, writers, coverage })
}

#[cfg(test)]
mod tests;
