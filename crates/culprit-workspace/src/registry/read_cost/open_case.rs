//! A question about an open case. The script makes the trouble, and the reads that show it first run until the diagnosis
//! has opened a case and says what to ask about it, as the collector does.
use super::{Settings, Way, needs_another_release, refusal};
use culprit_collector_host::fleet::enrollment::preferred_period;
use culprit_core::telemetry::{
    BuiltinCaptureFiles, CollectionRequest, RecipeDescriptor, RecipeSelector, TelemetryCollection, TelemetrySource,
};
use culprit_model::{Result, Roster, error::SourceRefusal};
use culprit_native_collector::collector::{
    analytical::test_support::native_capture::{CaseQuestion, OwnedCaptures},
    capture::{CaptureAdmission, SourceFactory},
};
use culprit_protocol::{CollectionSubject, collector_fleet::ScheduledCollection, recipes::RecipeSubject};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

const CONNECTION: &str = "measured";

struct Opens<F>(F);

#[async_trait::async_trait]
impl<F> SourceFactory<BuiltinCaptureFiles> for Opens<F>
where
    F: Fn(&CollectionRequest) -> Result<Box<TelemetrySource>> + Send + Sync,
{
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
        Arc::<Roster>::new(culprit_portable_roster::builtin_roster())
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        (self.0)(request)
    }
}

/// A read that opens such a case, what the collector asks for with it, and how often.
struct Poll<'a> {
    recipe: &'a RecipeDescriptor,
    request: CollectionRequest,
    every: Duration,
}

impl<'a> Poll<'a> {
    fn of(recipe: &'a RecipeDescriptor, subject: &CollectionSubject, settings: &Settings) -> Option<Self> {
        let is_whole_server = |of: &RecipeSubject| matches!(of, RecipeSubject::Shared(_));
        let RecipeSelector::Collection(collection) = &recipe.selector else { return None };
        if !recipe.subjects.iter().any(|of| is_whole_server(of) == (*subject != CollectionSubject::Database)) {
            return None;
        }
        let scheduled = match *collection {
            TelemetryCollection::Activity => ScheduledCollection::Activity { policy: Default::default() },
            TelemetryCollection::Snapshot(dataset) => ScheduledCollection::Snapshot { dataset },
            _ => return None,
        };
        let budget = settings.budget.intersection(&recipe.budget);
        let every = Duration::from_secs(preferred_period(&scheduled, &budget).into());
        let request = CollectionRequest { subject: subject.clone(), selection: settings.selection(recipe)?, budget };
        Some(Self { recipe, request, every })
    }
}

/// What a case asks for with this read. `openers` are the reads that open such a case.
pub(super) async fn question<'a>(
    settings: &Settings,
    wanted: &RecipeDescriptor,
    openers: impl Iterator<Item = &'a RecipeDescriptor>,
    subject: &CollectionSubject,
    open: impl Fn(Way, &RecipeDescriptor, &CollectionRequest) -> Result<Box<TelemetrySource>> + Send + Sync,
) -> Result<CaseQuestion> {
    let polls: Vec<_> = openers.filter_map(|recipe| Poll::of(recipe, subject, settings)).collect();
    assert!(!polls.is_empty(), "no scheduled read opens a case that asks for {}", wanted.id);
    let (mut captures, mut seen) = (OwnedCaptures::new()?.also_without_accounts(), BTreeMap::new());
    for number in 0..settings.case_polls {
        if number > 0 {
            // The slowest one has to have its turn too.
            tokio::time::sleep(polls.iter().map(|poll| poll.every).max().unwrap_or_default()).await;
        }
        for Poll { recipe, request, .. } in &polls {
            let nobody_stops_it = CancellationToken::new();
            let mut way = Way::of(recipe);
            let captured = loop {
                let open = &open;
                let source = move |_: &_| Opens(move |request: &CollectionRequest| open(way, recipe, request));
                let read = captures.capture(CONNECTION, request.clone(), &nobody_stops_it, source);
                match Box::pin(read).await {
                    Err(error) if way == Way::Approved && needs_another_release(Some(&error)) => {
                        way = Way::WithoutApprovalForThisRelease;
                    }
                    // Another read opens the same case on a product that this server isn't.
                    Err(error) if matches!(refusal(Some(&error)), Some(SourceRefusal::NotOffered { .. })) => {
                        break None;
                    }
                    captured => break Some(captured?),
                }
            };
            let Some(captured) = captured else { continue };
            for incident in captures.open_incidents(CONNECTION, request.subject.clone()).await? {
                let asked = captured.questions(&incident)?;
                seen.insert(
                    incident.trigger().name(),
                    format!("{:?}", asked.iter().map(|one| &one.selector).collect::<Vec<_>>()),
                );
                if settings.incident.as_deref().is_some_and(|meant| meant != incident.trigger().name()) {
                    continue;
                }
                if let Some(question) = asked.into_iter().find(|question| question.selector == wanted.selector) {
                    return Ok(question);
                }
            }
        }
    }
    let polls: Vec<_> = polls.iter().map(|poll| poll.recipe.id.as_str()).collect();
    panic!(
        "no case asked for {} after {} looks with {polls:?}. The cases, and what they ask: {seen:?}",
        wanted.id, settings.case_polls
    );
}
