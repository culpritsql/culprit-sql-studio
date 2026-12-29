//! Private, versioned disk encoding. Keep the prepared snapshot once and lossless differences for the two retained
//! observations. Native plans, query text and unchanged catalogs are not repeated in the same file.

use culprit_core::{ChangeEvent, Report};
use culprit_model::{i18n::Message, message};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

type ReadResult<T> = std::result::Result<T, Message>;

const KEY: &str = "_culprit_store";
pub(super) const OWNER_KEY: &str = "_culprit_owner";
// Catalog arguments own observation text; imported native events retain their distinct provenance.
const STORAGE_VERSION: u32 = 7;

fn retained_snapshot(snapshot: &culprit_core::SnapshotDraft) -> serde_json::Result<Value> {
    let mut snapshot = snapshot.clone();
    snapshot.clear_observation_recorded_text();
    if let Some(workload) = &mut snapshot.workload {
        if let Some(label) = &mut workload.source_label {
            label.clear_rendered();
        }
        for query in &mut workload.queries {
            if let Some(plan) = &mut query.plan {
                plan.clear_recorded_text();
            }
            if let Some(history) = &mut query.plan_history {
                history.source.clear_rendered();
                history.note.clear_rendered();
                if let Some(plan) = &mut history.captured_plan {
                    plan.clear_recorded_text();
                }
            }
        }
    }
    for missing in &mut snapshot.server.missing {
        missing.reason.clear_rendered();
        if let Some(fix) = &mut missing.fix {
            fix.clear_rendered();
        }
        if let Some(detail) = missing.action.as_mut().and_then(|action| action.detail.as_mut()) {
            detail.clear_rendered();
        }
    }
    for note in &mut snapshot.notes {
        note.message.clear_rendered();
    }
    for source in &mut snapshot.sources {
        if let Some(reason) = &mut source.reason {
            reason.clear_rendered();
        }
    }
    for closed in snapshot.closed.iter_mut().flat_map(|closed| &mut closed.sources) {
        closed.reads.clear_rendered();
    }
    serde_json::to_value(snapshot)
}

#[derive(Serialize, Deserialize)]
struct Stored {
    version: u32,
    input: Difference,
    collected: Option<Difference>,
    recorded_changes: Vec<ChangeEvent>,
}

#[derive(Serialize, Deserialize)]
struct Difference {
    changes: Vec<Change>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(untagged)]
enum Step {
    Key(String),
    Index(usize),
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum Change {
    Set { path: Vec<Step>, value: Value },
    Remove { path: Vec<Step> },
    Resize { path: Vec<Step>, length: usize },
}

// Flat paths keep the encoding's JSON nesting bounded even for deeply nested execution plans.
fn difference(before: &Value, after: &Value) -> Difference {
    fn visit(before: &Value, after: &Value, path: &mut Vec<Step>, changes: &mut Vec<Change>) {
        if before == after {
            return;
        }
        match (before, after) {
            (Value::Object(before), Value::Object(after)) => {
                for (key, value) in after {
                    path.push(Step::Key(key.clone()));
                    match before.get(key) {
                        Some(old) => visit(old, value, path, changes),
                        None => changes.push(Change::Set { path: path.clone(), value: value.clone() }),
                    }
                    path.pop();
                }
                for key in before.keys().filter(|key| !after.contains_key(*key)) {
                    path.push(Step::Key(key.clone()));
                    changes.push(Change::Remove { path: path.clone() });
                    path.pop();
                }
            }
            (Value::Array(before), Value::Array(after)) => {
                if before.len() != after.len() {
                    changes.push(Change::Resize { path: path.clone(), length: after.len() });
                }
                for (i, value) in after.iter().enumerate() {
                    path.push(Step::Index(i));
                    match before.get(i) {
                        Some(old) => visit(old, value, path, changes),
                        None => changes.push(Change::Set { path: path.clone(), value: value.clone() }),
                    }
                    path.pop();
                }
            }
            _ => changes.push(Change::Set { path: path.clone(), value: after.clone() }),
        }
    }
    let mut changes = Vec::new();
    visit(before, after, &mut Vec::new(), &mut changes);
    Difference { changes }
}

fn target<'a>(mut value: &'a mut Value, path: &[Step]) -> Option<&'a mut Value> {
    for step in path {
        value = match step {
            Step::Key(key) => value.as_object_mut()?.get_mut(key)?,
            Step::Index(i) => value.as_array_mut()?.get_mut(*i)?,
        };
    }
    Some(value)
}

fn apply(value: &mut Value, diff: Difference) -> ReadResult<()> {
    let invalid = || message!("engine.reports.bad_evidence");
    // Each new slot emitted by difference() has a corresponding Set. All arrays share
    // this budget, even across a shrink, and their new slots must fit the report limit.
    const MAX_DIFF_GROWTH: usize = super::MAX_REPORT_BYTES as usize / std::mem::size_of::<Value>();
    let mut remaining_growth = diff.changes.len().min(MAX_DIFF_GROWTH);
    for change in diff.changes {
        match change {
            Change::Set { path, value: after } => {
                let Some((last, parent)) = path.split_last() else {
                    *value = after;
                    continue;
                };
                let parent = target(value, parent).ok_or_else(invalid)?;
                match last {
                    Step::Key(key) => {
                        parent.as_object_mut().ok_or_else(invalid)?.insert(key.clone(), after);
                    }
                    Step::Index(i) => *parent.as_array_mut().and_then(|a| a.get_mut(*i)).ok_or_else(invalid)? = after,
                }
            }
            Change::Remove { path } => {
                let Some((Step::Key(key), parent)) = path.split_last() else {
                    return Err(invalid());
                };
                target(value, parent).and_then(Value::as_object_mut).ok_or_else(invalid)?.remove(key);
            }
            Change::Resize { path, length } => {
                let array = target(value, &path).and_then(Value::as_array_mut).ok_or_else(invalid)?;
                let added = length.saturating_sub(array.len());
                remaining_growth = remaining_growth.checked_sub(added).ok_or_else(invalid)?;
                array.try_reserve(added).map_err(|_| invalid())?;
                array.resize(length, Value::Null);
            }
        }
    }
    Ok(())
}

pub(super) fn encode(report: &Report, owner: Option<&str>) -> serde_json::Result<Vec<u8>> {
    let mut value = serde_json::to_value(super::display(report))?;
    if let Some(owner) = owner {
        value[OWNER_KEY] = Value::String(owner.into());
    }
    value["snapshot"] = retained_snapshot(&report.snapshot)?;
    if let Some(e) = &report.evidence {
        let input = retained_snapshot(&e.input)?;
        let collected =
            e.collected.as_ref().map(|s| retained_snapshot(s).map(|s| difference(&input, &s))).transpose()?;
        let mut recorded_changes = e.recorded_changes.clone();
        for event in &mut recorded_changes {
            event.clear_rendered_text();
        }
        let retained = Stored {
            version: STORAGE_VERSION,
            input: difference(&value["snapshot"], &input),
            collected,
            recorded_changes,
        };
        value[KEY] = serde_json::to_value(retained)?;
    }
    serde_json::to_vec(&value)
}

fn expand(value: &mut Value) -> ReadResult<()> {
    let Some(stored) = value.as_object_mut().and_then(|o| o.remove(KEY)) else {
        return Ok(());
    };
    let stored: Stored = read_value(stored)?;
    if stored.version != STORAGE_VERSION {
        return Err(message!("engine.reports.bad_encoding"));
    }
    let mut input = value.get("snapshot").cloned().ok_or_else(|| message!("engine.reports.no_snapshot"))?;
    apply(&mut input, stored.input)?;
    let collected = if let Some(diff) = stored.collected {
        let mut collected = input.clone();
        apply(&mut collected, diff)?;
        collected
    } else {
        Value::Null
    };
    value["evidence"] =
        serde_json::json!({"input": input, "collected": collected, "recorded_changes": stored.recorded_changes});
    Ok(())
}

fn read_value<T: DeserializeOwned>(value: Value) -> ReadResult<T> {
    serde_json::from_value(value).map_err(|error| culprit_plans::json_parse_message(&error, None))
}

fn check_snapshot_format(snapshot: &Value) -> ReadResult<()> {
    let problem = snapshot
        .get("format")
        .and_then(Value::as_u64)
        .and_then(|format| u32::try_from(format).ok())
        .and_then(super::snapshot_format_problem);
    problem.map_or(Ok(()), Err)
}

/// History reads skip retained differences and the rest of the report. Borrow just the prepared
/// plan JSON so preflight sees the original bytes, including any repeated keys.
pub(super) fn preflight_history_plans(
    path: &std::path::Path,
    bytes: &[u8],
    roster: &culprit_model::Roster,
    comparison: Option<(&crate::PlanComparisonSource, Option<&culprit_model::EngineId>)>,
) -> culprit_model::error::Result<()> {
    use serde_json::value::RawValue;

    #[derive(Deserialize)]
    struct Retained<'a> {
        captured_plan_id: Option<String>,
        #[serde(borrow)]
        captured_plan: Option<&'a RawValue>,
    }

    #[derive(Deserialize)]
    struct Query<'a> {
        id: String,
        plan_id: Option<String>,
        #[serde(borrow)]
        plan: Option<&'a RawValue>,
        #[serde(borrow)]
        plan_history: Option<Retained<'a>>,
    }

    #[derive(Deserialize)]
    struct Workload<'a> {
        #[serde(borrow)]
        queries: Vec<Query<'a>>,
    }

    #[derive(Deserialize)]
    struct SnapshotOwner {
        engine: culprit_model::EngineId,
    }

    #[derive(Deserialize)]
    struct Snapshot<'a> {
        format: Option<u32>,
        id: String,
        server: SnapshotOwner,
        #[serde(borrow)]
        workload: Option<Workload<'a>>,
    }

    #[derive(Deserialize)]
    struct Report<'a> {
        #[serde(borrow)]
        snapshot: Snapshot<'a>,
    }

    // Use the reader's envelope selection and format errors. A malformed wrapper is
    // never retried as a bare snapshot or mistaken for a history with no plans.
    let snapshot = super::read_history_json(path, bytes, |report: Report<'_>| report.snapshot, serde_json::from_slice)?;
    if snapshot.format != Some(culprit_core::SNAPSHOT_FORMAT) {
        return Ok(());
    }
    if let Some((source, expected_owner)) = comparison {
        if snapshot.id != source.report_id || expected_owner.is_some_and(|owner| owner != &snapshot.server.engine) {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        // A missing selection wins before any of the report's plans are admitted.
        let query = snapshot
            .workload
            .as_ref()
            .and_then(|workload| {
                culprit_model::workload::select_query(&workload.queries, &source.query_id, |query| &query.id).unique()
            })
            .ok_or_else(|| crate::share::comparison_query_missing(source))?;
        let retained = query
            .plan_history
            .as_ref()
            .and_then(|history| history.captured_plan_id.as_deref().zip(history.captured_plan));
        if crate::share::select_comparison_plan(
            source.plan_id.as_deref(),
            query.plan,
            query.plan_id.as_deref(),
            retained,
        )
        .is_none()
        {
            return Err(crate::share::comparison_plan_missing(source));
        }
    }
    for query in snapshot.workload.into_iter().flat_map(|workload| workload.queries) {
        for plan in [query.plan, query.plan_history.and_then(|history| history.captured_plan)].into_iter().flatten() {
            culprit_portable_roster::BuiltinPlan::preflight_wire(plan.get().as_bytes(), roster, None)?;
        }
    }
    Ok(())
}

const QUERY_PLANS: [&str; 2] = ["/plan", "/plan_history/captured_plan"];

fn preflight_plans(snapshot: &Value, roster: Option<&culprit_model::Roster>) -> Result<(), SavedInputError> {
    use culprit_model::plan::{WireDepth, WireShape};

    for query in snapshot["workload"]["queries"].as_array().into_iter().flatten() {
        for plan in QUERY_PLANS.into_iter().filter_map(|path| query.pointer(path)).filter(|plan| !plan.is_null()) {
            let bytes = serde_json::to_vec(plan).map_err(|_| message!("engine.reports.bad_evidence"))?;
            let wire = WireShape::new(&bytes, WireDepth::Saved).map_err(SavedInputError::wire_shape)?;
            if let Some(roster) = roster {
                roster.require(wire.engine_id()).map_err(SavedInputError::Plan)?;
            }
        }
    }
    Ok(())
}

#[derive(Debug)]
pub(super) enum SavedInputError {
    Decode(culprit_model::i18n::Message),
    Plan(culprit_model::error::Error),
}

impl SavedInputError {
    fn wire_shape(error: culprit_model::error::Error) -> Self {
        use culprit_model::i18n::{borrow_catalog_key, catalog_key_text};

        let message = error.message_source();
        if let Message::Catalog { key, .. } = &message
            && matches!(
                catalog_key_text(borrow_catalog_key(key)),
                "plans.parse.io" | "plans.parse.syntax" | "plans.parse.data" | "plans.parse.end_of_input"
            )
        {
            Self::Decode(message)
        } else {
            Self::Plan(error)
        }
    }
}

impl From<culprit_model::i18n::Message> for SavedInputError {
    fn from(error: culprit_model::i18n::Message) -> Self {
        Self::Decode(error)
    }
}

#[derive(Deserialize)]
struct AcquisitionHeader<'a> {
    id: &'a str,
    taken_at: &'a str,
    #[serde(borrow)]
    server: ServerIdentity<'a>,
    identity: Option<culprit_model::identity::DatabaseIdentity>,
    native_workload_selector: Option<culprit_model::identity::NativeIdentity>,
    workload: Option<ObservedPopulation>,
}

#[derive(Deserialize)]
struct ServerIdentity<'a> {
    engine: culprit_model::EngineId,
    database: &'a str,
}

#[derive(Deserialize)]
struct ObservedPopulation {
    population: Option<culprit_model::identity::NativeIdentity>,
}

impl AcquisitionHeader<'_> {
    fn acquisition(&self) -> crate::analysis::Acquisition<'_> {
        crate::analysis::Acquisition {
            id: self.id,
            taken_at: self.taken_at,
            engine: &self.server.engine,
            database: self.server.database,
            identity: self.identity.as_ref(),
            requested_population: self.native_workload_selector.as_ref(),
            observed_population: self.workload.as_ref().and_then(|workload| workload.population.as_ref()),
        }
    }
}

fn acquisition_header(snapshot: &Value) -> ReadResult<AcquisitionHeader<'_>> {
    AcquisitionHeader::deserialize(snapshot).map_err(|error| culprit_plans::json_parse_message(&error, None))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplayPurpose {
    Analyze,
    Select,
    SelectRoute,
}

/// The collected data from the same opened report, held until a selection succeeds.
pub(crate) struct DeferredCollection(super::SavedDocument);

impl DeferredCollection {
    fn check(input: &Value, mut value: Value, copy: culprit_model::SavedCopy) -> Result<Self, SavedInputError> {
        check_snapshot_format(input)?;
        check_snapshot_format(&value)?;
        if !acquisition_header(input)?.acquisition().matches(&acquisition_header(&value)?.acquisition()) {
            return Err(SavedInputError::Plan(culprit_model::EngineRefusal::InvalidSource.into()));
        }
        preflight_plans(&value, None)?;
        check_collected_snapshot_shape(&mut value)?;
        Ok(Self(super::SavedDocument { value, copy }))
    }

    pub(super) fn admit(
        self,
        input: &culprit_core::SnapshotDraft,
        roster: &culprit_model::Roster,
    ) -> Result<Box<culprit_core::SnapshotDraft>, SavedInputError> {
        let super::SavedDocument { value, copy } = self.0;
        if !crate::analysis::Acquisition::from(input).matches(&acquisition_header(&value)?.acquisition()) {
            return Err(SavedInputError::Plan(culprit_model::EngineRefusal::InvalidSource.into()));
        }
        let collected = copy.read(|| read_snapshot(value, Some(roster)))?;
        let owner = roster.require(&input.server.engine).map_err(SavedInputError::Plan)?;
        culprit_core::ResolvedSnapshot::open(&collected, roster, owner).map_err(SavedInputError::Plan)?;
        Ok(collected)
    }
}

fn check_collected_snapshot_shape(snapshot: &mut Value) -> Result<(), SavedInputError> {
    // WireShape already checked the plan envelopes and nodes. Read the other snapshot fields with
    // the plan payloads set aside, so their native decoders run only if the collection is selected.
    let mut plans = Vec::new();
    if let Some(queries) = snapshot.pointer_mut("/workload/queries").and_then(Value::as_array_mut) {
        for (index, query) in queries.iter_mut().enumerate() {
            for path in QUERY_PLANS {
                if let Some(plan) = query.pointer_mut(path).filter(|plan| !plan.is_null()) {
                    plans.push((index, path, plan.take()));
                }
            }
        }
    }
    decode_snapshot(snapshot.clone())?;
    if let Some(queries) = snapshot.pointer_mut("/workload/queries").and_then(Value::as_array_mut) {
        for (index, path, plan) in plans {
            *queries[index].pointer_mut(path).expect("the plan slot was only cleared") = plan;
        }
    }
    Ok(())
}

fn refuse_mismatched_acquisition(
    snapshot: &Value,
    collected: Option<&Value>,
    roster: Option<&culprit_model::Roster>,
    purpose: ReplayPurpose,
) -> Result<bool, SavedInputError> {
    let Some(collected) = collected.filter(|value| value.is_object() && roster.is_some()) else {
        return Ok(false);
    };
    check_snapshot_format(snapshot)?;
    check_snapshot_format(collected)?;
    let snapshot = acquisition_header(snapshot)?;
    let collected = acquisition_header(collected)?;
    if snapshot.acquisition().matches(&collected.acquisition()) {
        return Ok(false);
    }
    if purpose == ReplayPurpose::Select {
        return Ok(true);
    }
    Err(SavedInputError::Plan(culprit_model::EngineRefusal::InvalidSource.into()))
}

pub(super) fn read_snapshot(
    snapshot: Value,
    roster: Option<&culprit_model::Roster>,
) -> Result<Box<culprit_core::SnapshotDraft>, SavedInputError> {
    check_snapshot_format(&snapshot)?;
    if roster.is_some() && !acquisition_header(&snapshot)?.acquisition().identity_matches() {
        return Err(SavedInputError::Plan(culprit_model::EngineRefusal::InvalidSource.into()));
    }
    preflight_plans(&snapshot, roster)?;
    if let Some(roster) = roster {
        return culprit_model::with_roster_advice_fragments(roster, None, || decode_snapshot(snapshot));
    }
    decode_snapshot(snapshot)
}

/// Takes the value itself: Core already contains the decoder for an owned document, and one for a borrowed document would
/// make the compiler repeat the whole native snapshot here.
fn decode_snapshot(snapshot: Value) -> Result<Box<culprit_core::SnapshotDraft>, SavedInputError> {
    // The remote derive reads the DTO. Pair validation stays separate from Serde so an invalid
    // identity or native association has the same typed refusal on every roster.
    let engine_tag = snapshot.pointer("/server/engine").and_then(Value::as_str).map(str::to_owned);
    let engine_tag = engine_tag.as_deref();
    let fragments = engine_tag.and_then(culprit_portable_roster::advice_fragments_for_read);
    let draft = culprit_model::with_optional_engine_advice_fragments(engine_tag, fragments, || {
        culprit_core::SnapshotDraft::deserialize(snapshot)
    })
    .map_err(|error| culprit_plans::json_parse_message(&error, None))?;
    culprit_core::Snapshot::try_from(draft.clone())
        .map_err(|_| SavedInputError::Plan(culprit_model::EngineRefusal::InvalidSource.into()))?;
    Ok(Box::new(draft))
}

fn check_evidence_format(evidence: &Value) -> ReadResult<()> {
    check_snapshot_format(&evidence["input"])?;
    check_snapshot_format(&evidence["collected"])
}

pub(super) fn decode(bytes: &[u8]) -> ReadResult<Report> {
    let mut value =
        crate::json::read_unique(bytes).map_err(|error| culprit_plans::json_parse_message(&error, Some(bytes)))?;
    expand(&mut value)?;
    if let Some(object) = value.as_object_mut() {
        object.remove(OWNER_KEY);
    }
    check_snapshot_format(&value["snapshot"])?;
    check_evidence_format(&value["evidence"])?;
    let mut report: Report = read_value(value)?;
    report.summary.render_recorded_messages();
    report.snapshot.render_recorded_messages();
    if let Some(evidence) = &mut report.evidence {
        evidence.input.render_recorded_messages();
        if let Some(collected) = &mut evidence.collected {
            collected.render_recorded_messages();
        }
        for event in &mut evidence.recorded_changes {
            event.refresh_language();
        }
    }
    share_native_text(&mut report);
    Ok(report)
}

/// Replay needs the retained input and collection, not typed copies of the prepared view or obsolete findings.
/// Move the prepared JSON into the input difference rather than cloning it into a third snapshot.
#[cfg(test)]
pub(super) fn analysis_input(
    value: Value,
    roster: Option<&culprit_model::Roster>,
    purpose: ReplayPurpose,
) -> Result<crate::analysis::Input, SavedInputError> {
    let document = super::SavedDocument { value, copy: culprit_model::SavedCopy::of(b"a test's own report") };
    replay_input(document, roster, purpose).map(|(input, _)| input)
}

pub(super) fn replay_input(
    super::SavedDocument { value, copy }: super::SavedDocument,
    roster: Option<&culprit_model::Roster>,
    purpose: ReplayPurpose,
) -> Result<(crate::analysis::Input, Option<DeferredCollection>), SavedInputError> {
    copy.read(|| replay_input_of(copy, value, roster, purpose))
}

fn replay_input_of(
    copy: culprit_model::SavedCopy,
    mut value: Value,
    roster: Option<&culprit_model::Roster>,
    purpose: ReplayPurpose,
) -> Result<(crate::analysis::Input, Option<DeferredCollection>), SavedInputError> {
    let mut deferred = None;
    let provenance = value.get_mut("provenance").ok_or_else(|| message!("engine.reports.bad_encoding"))?;
    let provenance = read_value(provenance.take())?;
    let mut rejected_binding = false;
    let mut input = if let Some(stored) = value.as_object_mut().and_then(|o| o.remove(KEY)) {
        let stored: Stored = read_value(stored)?;
        if stored.version != STORAGE_VERSION {
            return Err(message!("engine.reports.bad_encoding").into());
        }
        let mut snapshot =
            value.get_mut("snapshot").map(Value::take).ok_or_else(|| message!("engine.reports.no_snapshot"))?;
        drop(value);
        apply(&mut snapshot, stored.input)?;
        let (snapshot, collected) = match stored.collected {
            Some(diff) if diff.changes.is_empty() => {
                let snapshot: Box<culprit_core::SnapshotDraft> = read_snapshot(snapshot, roster)?;
                let collected = Some(snapshot.clone());
                (snapshot, collected)
            }
            diff => {
                let collected = if let Some(diff) = diff {
                    let mut collected = snapshot.clone();
                    apply(&mut collected, diff)?;
                    Some(collected)
                } else {
                    None
                };
                let collected = if purpose == ReplayPurpose::SelectRoute {
                    deferred = collected.map(|value| DeferredCollection::check(&snapshot, value, copy)).transpose()?;
                    None
                } else {
                    rejected_binding = refuse_mismatched_acquisition(&snapshot, collected.as_ref(), roster, purpose)?;
                    collected.filter(|_| !rejected_binding)
                };
                (read_snapshot(snapshot, roster)?, collected.map(|value| read_snapshot(value, roster)).transpose()?)
            }
        };
        crate::analysis::Input::retained(culprit_core::ReportEvidence {
            input: snapshot,
            collected,
            recorded_changes: stored.recorded_changes,
        })
    } else if let Some(mut evidence) = value.get_mut("evidence").map(Value::take).filter(|e| !e.is_null()) {
        // A report serialized whole (`serde_json::to_vec(&report)`, as an embedder saves one) keeps its retained
        // input inline rather than as a difference.
        drop(value);
        check_evidence_format(&evidence)?;
        if let Some(roster) = roster {
            if purpose == ReplayPurpose::SelectRoute {
                deferred = evidence
                    .get_mut("collected")
                    .map(Value::take)
                    .filter(|value| !value.is_null())
                    .map(|value| DeferredCollection::check(&evidence["input"], value, copy))
                    .transpose()?;
            } else {
                rejected_binding = refuse_mismatched_acquisition(
                    &evidence["input"],
                    evidence.get("collected"),
                    Some(roster),
                    purpose,
                )?;
            }
            if !acquisition_header(&evidence["input"])?.acquisition().identity_matches() {
                return Err(SavedInputError::Plan(culprit_model::EngineRefusal::InvalidSource.into()));
            }
            if rejected_binding {
                evidence["collected"] = Value::Null;
            }
        }
        preflight_plans(&evidence["input"], roster)?;
        preflight_plans(&evidence["collected"], roster)?;
        let retained = match culprit_core::ReportEvidence::deserialize(evidence.clone()) {
            Ok(retained) => retained,
            Err(error) => {
                decode_snapshot(evidence["input"].take())?;
                if evidence["collected"].is_object() {
                    decode_snapshot(evidence["collected"].take())?;
                }
                return Err(culprit_plans::json_parse_message(&error, None).into());
            }
        };
        crate::analysis::Input::retained(retained)
    } else {
        let snapshot =
            value.get_mut("snapshot").map(Value::take).ok_or_else(|| message!("engine.reports.no_snapshot"))?;
        drop(value);
        crate::analysis::Input::prepared(read_snapshot(snapshot, roster)?)
    }
    .with_provenance(provenance);
    if rejected_binding {
        input.reject_retained_binding();
    }
    share_snapshots(std::iter::once(input.snapshot.as_mut()).chain(input.retained.collected.as_deref_mut()));
    Ok((input, deferred))
}

pub(super) fn share_native_text(report: &mut Report) {
    let evidence =
        report.evidence.iter_mut().flat_map(|e| std::iter::once(e.input.as_mut()).chain(e.collected.as_deref_mut()));
    share_snapshots(std::iter::once(&mut report.snapshot).chain(evidence));
}

fn share_snapshots<'a>(snapshots: impl IntoIterator<Item = &'a mut culprit_core::SnapshotDraft>) {
    use std::{collections::HashSet, sync::Arc};
    let mut texts: HashSet<Arc<str>> = HashSet::new();
    let mut share = |snapshot: &mut culprit_core::SnapshotDraft| {
        for q in snapshot.workload.iter_mut().flat_map(|w| &mut w.queries) {
            for plan in q.plan.iter_mut().chain(q.plan_history.iter_mut().flat_map(|h| h.captured_plan.iter_mut())) {
                let Some(raw) = plan.raw.as_ref() else { continue };
                if let Some(shared) = texts.get(raw.as_ref()) {
                    if !Arc::ptr_eq(raw, shared) {
                        let shared = shared.clone();
                        plan.edit_portable(|plan| {
                            plan.raw = Some(shared);
                            Ok(())
                        })
                        .expect("sharing identical raw text preserves the plan shape");
                    }
                } else {
                    texts.insert(raw.clone());
                }
            }
        }
    };
    for snapshot in snapshots {
        share(snapshot);
    }
}

#[cfg(test)]
mod tests {
    use culprit_portable_roster::engine_ids;

    use super::*;

    #[test]
    fn comparison_preflight_requires_one_query_before_reading_any_plan() {
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::PlanComparisonSource {
            target: crate::PlanComparisonTarget::Archive("sample".into()),
            report_id: "captured".into(),
            query_id: "peer".into(),
            plan_id: None,
        };
        let expected = crate::share::comparison_query_missing(&source);
        let mut rows = [
            serde_json::json!({"id": "peer", "plan": {"invalid": "must not be opened"}}),
            serde_json::json!({"id": "peer"}),
        ];
        for _ in 0..2 {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "snapshot": {
                    "format": culprit_core::SNAPSHOT_FORMAT,
                    "server": {"engine": engine_ids::MSSQL},
                    "id": &source.report_id,
                    "workload": {"queries": &rows}
                }
            }))
            .unwrap();
            let refusal = preflight_history_plans(
                std::path::Path::new("comparison.json"),
                &bytes,
                &roster,
                Some((&source, Some(&engine_ids::MSSQL))),
            )
            .unwrap_err();
            assert_eq!(refusal.code, expected.code);
            assert_eq!(refusal.message, expected.message);
            rows.reverse();
        }
    }

    #[test]
    fn selection_checks_unused_collection_fields_before_roster_admission() {
        let full = culprit_portable_roster::builtin_roster();
        let restricted = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
        let mut report: Value =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let input = report["snapshot"].take();
        let provenance = report["provenance"].take();
        for (path, malformed) in
            [("/tables", serde_json::json!({})), ("/workload/queries/0/plan/root/op", serde_json::json!(false))]
        {
            let mut collected = input.clone();
            *collected.pointer_mut(path).unwrap() = malformed;
            let mut compact = serde_json::json!({ "snapshot": &input, "provenance": &provenance });
            compact[KEY] = serde_json::to_value(Stored {
                version: STORAGE_VERSION,
                input: difference(&input, &input),
                collected: Some(difference(&input, &collected)),
                recorded_changes: vec![],
            })
            .unwrap();
            let inline = serde_json::json!({
                "snapshot": &input,
                "provenance": &provenance,
                "evidence": { "input": &input, "collected": collected, "recorded_changes": [] },
            });
            for value in [compact, inline] {
                for roster in [&full, &restricted] {
                    assert!(
                        matches!(
                            analysis_input(value.clone(), Some(roster), ReplayPurpose::SelectRoute),
                            Err(SavedInputError::Decode(_))
                        ),
                        "{path}"
                    );
                }
            }
        }
    }

    #[test]
    fn selection_checks_the_saved_workload_selector_binding() {
        let mut input: Value = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        input["scan_request"]["population"] = serde_json::json!("explicit");
        input["native_workload_selector"] =
            serde_json::to_value(culprit_model::identity::NativeIdentity::new("first")).unwrap();
        let mut collected = input.clone();
        collected["native_workload_selector"] =
            serde_json::to_value(culprit_model::identity::NativeIdentity::new("second")).unwrap();
        let expected = culprit_model::error::Error::from(culprit_model::EngineRefusal::InvalidSource);
        assert!(matches!(
            DeferredCollection::check(&input, collected, culprit_model::SavedCopy::of(b"")),
            Err(SavedInputError::Plan(error)) if error.code == expected.code && error.message == expected.message
        ));
    }

    #[test]
    fn recorded_notes_keep_raw_arguments_and_render_after_loading_or_replay() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let engine = roster.require(&engine_ids::MSSQL).unwrap();
        use culprit_model::i18n::{MessageValue, scope};
        let mut snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let coverage = culprit_model::message!("engine.cloud.rds.note.log_exports_not_audit");
        snapshot.posture_or_insert_default().unwrap().record_coverage_note(coverage.clone().into());
        snapshot.notes.push(culprit_model::CollectorNote::recorded(
            "query log",
            culprit_model::message!("engine.query_log.statements", n = 1234, count = MessageValue::Count(1234.0)),
        ));
        let report = scope("en", || culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, engine).unwrap());
        let encoded = encode(&report, None).unwrap();
        let stored: Value = serde_json::from_slice(&encoded).unwrap();
        let note =
            stored["snapshot"]["notes"].as_array().unwrap().iter().find(|n| n["collector"] == "query log").unwrap();
        assert_eq!(note["message"]["text"], "");
        assert_eq!(note["message"]["source"]["arguments"]["count"]["value"], 1234.0);
        let en = scope("en", || decode(&encoded).unwrap());
        let fr = scope("fr", || decode(&encoded).unwrap());
        let message =
            |r: &Report| r.snapshot.notes.iter().find(|n| n.collector == "query log").unwrap().message.clone();
        assert_ne!(message(&en), message(&fr));
        let replay = scope("fr", || {
            let input =
                analysis_input(serde_json::from_slice(&encoded).unwrap(), None, ReplayPurpose::Analyze).unwrap();
            culprit_core::analysis::analyze_admitted(*input.snapshot, &[], &roster, engine).unwrap()
        });
        assert_eq!(message(&fr), message(&replay));
        let posture = |report: &Report| report.snapshot.posture().unwrap().coverage_notes.last().unwrap().clone();
        assert_eq!(posture(&en).source(), Some(&coverage));
        assert_eq!(posture(&fr).text(), scope("fr", || coverage.render()));
        assert_ne!(posture(&en), posture(&fr));
        assert_eq!(posture(&fr), posture(&replay));
    }
    #[test]
    fn saved_report_and_standalone_plan_require_the_current_wire_versions() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut report: Value =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        report.as_object_mut().unwrap().remove(KEY);
        report.as_object_mut().unwrap().remove("evidence");
        let plan = report["snapshot"]["workload"]["queries"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find_map(|query| query.get_mut("plan").filter(|plan| plan.is_object()))
            .unwrap();
        assert_eq!(plan["plan_version"], culprit_model::plan::PLAN_WIRE_VERSION);
        let wire = serde_json::to_vec(plan).unwrap();
        assert!(culprit_portable_roster::BuiltinPlan::decode_wire(&wire, &roster, Some(&engine_ids::MSSQL)).is_ok());
        plan.as_object_mut().unwrap().remove("plan_version").unwrap();
        let unversioned = serde_json::to_vec(plan).unwrap();
        assert!(
            culprit_portable_roster::BuiltinPlan::decode_wire(&unversioned, &roster, Some(&engine_ids::MSSQL)).is_err()
        );
        assert!(serde_json::from_slice::<culprit_portable_roster::BuiltinPlan>(&unversioned).is_err());
        assert!(decode(&serde_json::to_vec(&report).unwrap()).is_err());
        assert!(analysis_input(report.clone(), None, ReplayPurpose::Analyze).is_err());

        report["snapshot"]["format"] = serde_json::json!(63);
        assert!(matches!(
            decode(&serde_json::to_vec(&report).unwrap()),
            Err(error) if error.render().contains("format 63")
        ));
    }

    #[test]
    fn history_preflight_refuses_invalid_envelopes_and_foreign_companions_without_an_owner_lookup() {
        let roster = culprit_portable_roster::builtin_roster();
        for malformed in [r#"{"snapshot":{"server":false}}"#, r#"{"id":false}"#] {
            assert!(
                preflight_history_plans(std::path::Path::new("history.json"), malformed.as_bytes(), &roster, None)
                    .is_err()
            );
        }

        let mut snapshot: Value = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        preflight_plans(&snapshot, None).unwrap();
        let plan = snapshot["workload"]["queries"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find_map(|query| query.get_mut("plan").filter(|plan| plan.is_object()))
            .unwrap();
        plan["native"] = serde_json::json!({"engine": "postgres", "facts": {}});
        assert!(preflight_plans(&snapshot, None).is_err());
        assert!(preflight_plans(&snapshot, Some(&roster)).is_err());
    }

    #[test]
    fn report_reader_refuses_duplicate_native_node_keys_before_replay() {
        let bytes = br#"{"snapshot":{"workload":{"queries":[{"plan":{"plan_version":1,
            "engine":"mssql","native":{"engine":"mssql","facts":{"page_server_io":{"2":{},"2":{}}}}}}]}}}"#;
        assert!(serde_json::from_slice::<Value>(bytes).is_ok());
        assert!(crate::json::read_unique(bytes).is_err());
    }

    #[test]
    fn differences_preserve_null_removal_reordering_and_array_length_changes() {
        let values = [
            serde_json::json!({"a": null, "b": [1, "é", {"x": true}]}),
            serde_json::json!({"b": [null, {"z": []}], "c": 4}),
            serde_json::json!({"a": [], "b": [2, 3, 4, 5, 6]}),
        ];
        for before in &values {
            for after in &values {
                let mut result = before.clone();
                apply(&mut result, difference(before, after)).unwrap();
                assert_eq!(&result, after);
            }
        }
        assert!(
            apply(
                &mut serde_json::json!([]),
                Difference { changes: vec![Change::Resize { path: Vec::new(), length: usize::MAX }] }
            )
            .is_err()
        );
    }

    #[test]
    fn growth_is_bounded_across_the_whole_saved_difference() {
        for next in [0, 1] {
            let mut arrays = serde_json::json!([[], []]);
            let diff = Difference {
                changes: vec![
                    Change::Resize { path: vec![Step::Index(0)], length: 3 },
                    Change::Set { path: vec![Step::Index(0), Step::Index(0)], value: Value::Null },
                    Change::Resize { path: vec![Step::Index(next)], length: if next == 0 { 6 } else { 3 } },
                ],
            };
            assert!(apply(&mut arrays, diff).is_err());
            assert!(arrays.as_array().unwrap().iter().map(|a| a.as_array().unwrap().len()).sum::<usize>() <= 3);
        }

        let mut arrays = serde_json::json!([[], []]);
        let after = serde_json::json!([[null, 1, 2], [3, null]]);
        let diff = difference(&arrays, &after);
        apply(&mut arrays, diff).unwrap();
        assert_eq!(arrays, after);
    }

    #[test]
    fn deep_plan_differences_do_not_deepen_the_serialized_document() {
        let mut before = serde_json::json!(0);
        let mut after = serde_json::json!(1);
        for _ in 0..80 {
            before = serde_json::json!({"child": before});
            after = serde_json::json!({"child": after});
        }
        let bytes = serde_json::to_vec(&difference(&before, &after)).unwrap();
        let restored: Difference = serde_json::from_slice(&bytes).unwrap();
        apply(&mut before, restored).unwrap();
        assert_eq!(before, after);
    }

    #[test]
    fn compact_reports_preserve_all_evidence_without_repeating_native_plans() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let engine = roster.require(&engine_ids::MSSQL).unwrap();
        let mut snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let native = "retained-native-plan-canary".repeat(20_000);
        let plan = snapshot.workload.as_mut().unwrap().queries.iter_mut().find_map(|q| q.plan.as_mut()).unwrap();
        plan.edit_portable(|plan| {
            plan.raw = Some(native.clone().into());
            Ok(())
        })
        .unwrap();
        let mut report = culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], &roster, engine).unwrap();
        let evidence = report.evidence.as_mut().unwrap();
        evidence.collected = Some(Box::new(snapshot));
        evidence.input.indexes[0].counters_since = Some("2026-10-01T00:00:00Z".into());
        let raw = |s: &culprit_core::SnapshotDraft| {
            s.workload
                .as_ref()
                .unwrap()
                .queries
                .iter()
                .find_map(|q| q.plan.as_ref().and_then(|p| p.raw.clone()))
                .unwrap()
        };
        assert!(std::sync::Arc::ptr_eq(&raw(&report.snapshot), &raw(&report.evidence.as_ref().unwrap().input)));
        let full = serde_json::to_vec(&report).unwrap();
        let compact = encode(&report, None).unwrap();
        let decoded = decode(&compact).unwrap();
        assert!(std::sync::Arc::ptr_eq(
            &raw(&decoded.snapshot),
            &raw(decoded.evidence.as_ref().unwrap().collected.as_ref().unwrap())
        ));
        assert!(compact.len() < full.len() * 3 / 5, "{} vs {}", compact.len(), full.len());
        assert_eq!(String::from_utf8_lossy(&compact).matches(&native).count(), 1);
        // Output-only plan projections are deliberately discarded by both encodings when loaded.
        assert_eq!(
            serde_json::to_value(decode(&compact).unwrap()).unwrap(),
            serde_json::to_value(decode(&full).unwrap()).unwrap()
        );
        // Saved compactly, or serialized whole: the retained input is read either way.
        for encoded in [&compact, &full] {
            let input = analysis_input(serde_json::from_slice(encoded).unwrap(), None, ReplayPurpose::Analyze).unwrap();
            assert_eq!(
                serde_json::to_value(&input.snapshot).unwrap(),
                serde_json::to_value(decoded.analysis_input()).unwrap()
            );
            assert_eq!(
                serde_json::to_value(&input.retained.collected).unwrap(),
                serde_json::to_value(&decoded.evidence.as_ref().unwrap().collected).unwrap()
            );
            assert!(std::sync::Arc::ptr_eq(&raw(&input.snapshot), &raw(input.retained.collected.as_ref().unwrap())));
            assert_eq!(input.origin, culprit_model::analysis_provenance::AnalysisOrigin::RetainedInput);
        }
        let mut expected = serde_json::to_value(&report).unwrap();
        expected.as_object_mut().unwrap().remove("evidence");
        assert_eq!(serde_json::to_value(super::super::display(&report)).unwrap(), expected);
    }

    #[test]
    fn replay_recomputes_output_and_rejects_invalid_retained_data() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let engine = roster.require(&engine_ids::MSSQL).unwrap();
        let snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, engine).unwrap();
        let mut value = serde_json::from_slice::<Value>(&encode(&report, None).unwrap()).unwrap();
        value["findings"] = serde_json::json!({"obsolete": "finding format"});
        value["summary"] = serde_json::json!("obsolete summary format");
        value["assessments"] = serde_json::json!(false);
        let input = analysis_input(value.clone(), None, ReplayPurpose::Analyze).unwrap();
        assert_eq!(input.snapshot.id, report.analysis_input().id);
        assert_eq!(input.origin, culprit_model::analysis_provenance::AnalysisOrigin::RetainedInput);
        let mut unsupported = value.clone();
        unsupported[KEY]["version"] = serde_json::json!(STORAGE_VERSION + 1);
        assert!(analysis_input(unsupported, None, ReplayPurpose::Analyze).is_err());
        value[KEY]["input"] =
            serde_json::json!({"changes": [{"kind": "resize", "path": ["tables"], "length": usize::MAX}]});
        assert!(analysis_input(value, None, ReplayPurpose::Analyze).is_err());
    }

    #[test]
    fn identical_collection_is_cloned_after_decoding_and_keeps_shared_native_text() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let engine = roster.require(&engine_ids::MSSQL).unwrap();
        let snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let mut report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, engine).unwrap();
        let evidence = report.evidence.as_mut().unwrap();
        evidence.collected = Some(evidence.input.clone());
        let value: Value = serde_json::from_slice(&encode(&report, None).unwrap()).unwrap();
        assert!(value[KEY]["collected"]["changes"].as_array().unwrap().is_empty());
        let replay = analysis_input(value, None, ReplayPurpose::Analyze).unwrap();
        let collected = replay.retained.collected.as_ref().unwrap();
        assert_eq!(serde_json::to_value(&replay.snapshot).unwrap(), serde_json::to_value(collected).unwrap());
        assert_eq!(
            serde_json::to_value(&replay.snapshot).unwrap(),
            serde_json::to_value(report.analysis_input()).unwrap()
        );
        let native = |s: &culprit_core::SnapshotDraft| {
            s.queries().iter().find_map(|q| q.plan.as_ref().and_then(|p| p.raw.clone())).unwrap()
        };
        assert!(std::sync::Arc::ptr_eq(&native(&replay.snapshot), &native(collected)));
    }

    #[test]
    fn read_snapshot_refuses_foreign_deadlock_advice_engine_under_full_or_foreign_roster() {
        let full_roster = culprit_portable_roster::builtin_roster();
        let mssql_only = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let mssql = full_roster.require(&engine_ids::MSSQL).unwrap();
        let pg = full_roster.require(&engine_ids::POSTGRES).unwrap();

        let make_key_lookup = |engine_spec: &culprit_model::Profile| {
            let mut dl = culprit_model::deadlock::Deadlock::new(
                "system_health",
                Some("2026-10-25T03:30:00Z".into()),
                vec![
                    culprit_model::deadlock::DeadlockProcess {
                        id: "p1".into(),
                        session: Some("61".into()),
                        victim: true,
                        database: Some("canary_foreign_db".into()),
                        ..Default::default()
                    },
                    culprit_model::deadlock::DeadlockProcess {
                        id: "p2".into(),
                        session: Some("64".into()),
                        victim: false,
                        database: Some("canary_foreign_db".into()),
                        ..Default::default()
                    },
                ],
                vec![
                    culprit_model::deadlock::DeadlockResource {
                        id: "r1".into(),
                        kind: "keylock".into(),
                        object: Some("dbo.orders".into()),
                        index: Some("ix_orders_status".into()),
                        holders: vec![culprit_model::deadlock::LockHolder {
                            process: "p1".into(),
                            mode: Some("S".into()),
                        }],
                        waiters: vec![culprit_model::deadlock::LockHolder {
                            process: "p2".into(),
                            mode: Some("X".into()),
                        }],
                    },
                    culprit_model::deadlock::DeadlockResource {
                        id: "r2".into(),
                        kind: "keylock".into(),
                        object: Some("dbo.orders".into()),
                        index: Some("PK_orders".into()),
                        holders: vec![culprit_model::deadlock::LockHolder {
                            process: "p2".into(),
                            mode: Some("X".into()),
                        }],
                        waiters: vec![culprit_model::deadlock::LockHolder {
                            process: "p1".into(),
                            mode: Some("S".into()),
                        }],
                    },
                ],
            );
            culprit_model::deadlock::classify_in(engine_spec, &mut dl);
            dl
        };

        let mssql_dl = make_key_lookup(mssql.spec());
        assert!(mssql_dl.fixes.iter().any(|f| f.sql.is_some()), "MSSQL deadlock must carry RCSI advice SQL");
        let mut mssql_dl_no_fixes = mssql_dl.clone();
        mssql_dl_no_fixes.fixes.clear();
        let pg_dl = make_key_lookup(pg.spec());

        let base_pg: Value = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
        let with_deadlock = |dl: &culprit_model::deadlock::Deadlock| {
            let mut snap = base_pg.clone();
            snap["deadlocks"] = serde_json::json!({
                "scope": "database",
                "deadlocks": [dl],
                "source": "pg_log",
                "since_hours": 24.0
            });
            snap
        };

        let pg_with_mssql = with_deadlock(&mssql_dl);
        assert!(
            read_snapshot(pg_with_mssql.clone(), Some(&full_roster)).is_err(),
            "PostgreSQL snapshot with MSSQL deadlock advice_engine must be refused under full roster"
        );
        assert!(
            read_snapshot(pg_with_mssql, Some(&mssql_only)).is_err(),
            "PostgreSQL snapshot with MSSQL deadlock advice_engine must be refused under MSSQL-only roster"
        );

        let pg_with_mssql_empty = with_deadlock(&mssql_dl_no_fixes);
        assert!(
            read_snapshot(pg_with_mssql_empty.clone(), Some(&full_roster)).is_err(),
            "PostgreSQL snapshot with foreign advice_engine must be refused even when fixes is empty"
        );
        assert!(
            read_snapshot(pg_with_mssql_empty, Some(&mssql_only)).is_err(),
            "PostgreSQL snapshot with foreign advice_engine must be refused under MSSQL-only roster even when fixes is empty"
        );

        let pg_with_pg = with_deadlock(&pg_dl);
        assert!(
            read_snapshot(pg_with_pg.clone(), Some(&full_roster)).is_ok(),
            "PostgreSQL snapshot with PostgreSQL deadlock must read cleanly under full roster"
        );
        assert!(
            read_snapshot(pg_with_pg, Some(&mssql_only)).is_err(),
            "PostgreSQL snapshot with PostgreSQL deadlock must be refused when PostgreSQL is omitted from roster"
        );
    }
}
