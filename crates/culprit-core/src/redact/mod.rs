//! Redact literal values before a plan, a comparison or a finding leaves the machine (a PR, a ticket, a chat). Strings
//! and numbers in SQL text and predicates become `'?'` and `?`; names (tables, columns, indexes) and parameter markers
//! (`@P1`, `$1`, `?`, `:name`) stay, so the text still explains the query. Each engine's quoting is followed: SQL
//! Server's `[names]` and `N'…'`, Postgres's `"names"`, `E'…'` and `$$…$$`, MySQL's `` `names` ``, `"…"` strings and
//! backslash escapes.

use crate::finding::Finding;
use crate::model::SnapshotDraft as Snapshot;
#[cfg(test)]
use culprit_model::RedactionStamps;
use culprit_model::StampLookup;
use culprit_model::dialect::grammar::GrammarProfile;
pub(crate) use culprit_model::redact::redact_scoped_message;
use culprit_model::redact::{redact_reference, redact_scope};
pub(in crate::redact) use culprit_protocol::redact::redact_read_context;

mod connection_outcomes;
#[cfg(test)]
mod page_server_reads;
mod plan;
mod pressure;
mod replication;
#[cfg(test)]
mod resource_counters;
mod resources;
mod snapshot;
mod sources;
mod statement_work;
pub(crate) mod visit;
mod wait_counters;

pub use plan::redact_plan_in;
pub use pressure::redact_pressure_signal;
use snapshot::redact_snapshot_with;
pub(crate) use sources::SourceLabels;
pub use sources::public_source_name;
pub use visit::visit_snapshot_sensitive;
pub use wait_counters::redact_wait_stat;

/// Validate a live `QueryProgress::wait` token against the owner's `wait_rules()` and closed public progress wait set.
/// Prefix-wildcard wait classes in `wait_rules()` cannot admit open database, relation, or file identifiers unless the
/// owner's closed progress wait predicate also accepts the token.
pub fn is_public_progress_wait(profile: &culprit_model::Profile, wait: &str) -> bool {
    let trimmed = wait.trim();
    if trimmed.is_empty() {
        return false;
    }
    let rules = crate::engines::native_spec_for_id(profile.id).wait_rules();
    let exact_native_wait = rules.client_output.is_some_and(|w| trimmed.eq_ignore_ascii_case(w))
        || rules.mechanism(trimmed).is_some()
        || rules.commit_stage(trimmed).is_some();
    exact_native_wait || profile.is_public_progress_wait(trimmed)
}

fn admit_owner_progress_field(value: &mut Option<String>, allow: impl FnOnce(&str) -> bool) {
    if let Some(text) = value
        && !text.is_empty()
        && !allow(text)
    {
        *text = culprit_model::REDACTED_PLACEHOLDER.to_owned();
    }
}

/// Validate `QueryProgress` `state`, `wait`, `phase`, and `phase_basis` strictly against the owner's declared
/// session states, `wait_rules()`, and closed progress vocabularies.
pub fn redact_query_progress_fields(
    profile: &culprit_model::Profile,
    state: &mut Option<String>,
    wait: &mut Option<String>,
    phase: &mut Option<String>,
    phase_basis: &mut Option<String>,
) {
    admit_owner_progress_field(state, |text| profile.is_public_session_state(text));
    admit_owner_progress_field(wait, |text| is_public_progress_wait(profile, text));
    admit_owner_progress_field(phase, |text| profile.is_public_progress_phase(text));
    admit_owner_progress_field(phase_basis, |text| profile.is_public_progress_phase_basis(text));
}

use culprit_protocol::redact::FactShareDisposition;

#[cfg(test)]
pub(crate) fn stamp_snapshot_for_test(snapshot: &mut Snapshot) {
    visit::test_stamps::stamp_snapshot(snapshot);
}

/// Ordinary export retains native evidence. Only this explicit sharing boundary withdraws private context.
pub(crate) fn redact_activity_context_for_sharing(
    observation: &mut crate::telemetry::ActivityObservation,
    lookup: &StampLookup<'_>,
) {
    culprit_model::redact::redact_database_name(&mut observation.database, lookup);
    observation.client = None;
    if let Some(session) = observation.session_context.as_deref_mut() {
        session.redact_for_sharing(|native| native.redact_for_sharing(lookup));
    }
}

pub(crate) fn redact_counter_reference(
    reading: &mut Option<culprit_model::measurement::CounterReading>,
    lookup: &StampLookup<'_>,
) -> FactShareDisposition {
    if let Some(reference) = reading.as_mut().and_then(|reading| reading.reference.as_mut()) {
        redact_reference(reference, lookup);
    }
    FactShareDisposition::Keep
}

/// Redact a checked snapshot and its plans under the same roster.
/// Check each plan again as it enters the redaction code.
pub fn redact_snapshot_in(snapshot: &crate::ResolvedSnapshot<'_>) -> culprit_model::error::Result<Snapshot> {
    redact_snapshot_with(snapshot.wire(), snapshot.engine(), |plan| redact_plan_in_roster(plan, snapshot.roster()))
}

fn redact_plan_in_roster(
    plan: &culprit_portable_roster::BuiltinPlan,
    roster: &culprit_model::Roster,
) -> culprit_model::error::Result<culprit_portable_roster::BuiltinPlan> {
    let engine = roster.require(&plan.engine)?;
    let view = crate::engines::PlanView::open(plan, engine.plan_policy())?;
    Ok(redact_plan_in(view))
}

/// Build a detached sharing projection under the admitted snapshot and evidence grammars.
/// Admit the finding's engine-bearing references, including any statement grant, before masking
/// and removing its private receipts. Unresolved provenance requires every grammar in the roster.
/// Display names can survive a literal-looking spelling when the admitted catalog corroborates
/// them. Use the original for joins.
pub fn redact_finding_in(
    finding: &Finding,
    snapshot: &crate::ResolvedSnapshot<'_>,
) -> culprit_model::error::Result<Finding> {
    let mut grammars = vec![snapshot.engine().grammar()];
    add_finding_evidence_grammars(finding, snapshot.wire(), snapshot.roster(), &mut grammars)?;
    let display_grammars: Vec<_> = snapshot.roster().engines().map(|owner| owner.grammar()).collect();
    redact_finding_with_grammars(finding, &grammars, &display_grammars, Some(snapshot.wire()), snapshot.engine().spec())
}

fn add_finding_evidence_grammars(
    finding: &Finding,
    snapshot: &Snapshot,
    roster: &culprit_model::Roster,
    grammars: &mut Vec<&'static GrammarProfile>,
) -> culprit_model::error::Result<()> {
    let queries = snapshot.queries().iter().map(|query| culprit_checks::finding_names::FindingQueryEvidence {
        id: query.id.as_str(),
        current_plan: query.plan.as_ref().map(|plan| (&plan.engine, query.plan_id.as_deref())),
        retained_plan: query.plan_history.as_ref().and_then(|history| {
            history.captured_plan.as_ref().map(|plan| (&plan.engine, history.captured_plan_id.as_deref()))
        }),
    });
    culprit_checks::finding_names::collect_finding_evidence_grammars(
        &finding.base,
        &finding.facts.base,
        queries,
        roster,
        grammars,
    )
}

pub(crate) fn redact_finding_for_profile(
    finding: &Finding,
    profile: &culprit_model::Profile,
) -> culprit_model::error::Result<Finding> {
    let grammar = profile.grammar();
    redact_finding_with_grammars(finding, &[grammar], &[grammar], None, profile)
}

fn finding_prose_labels(
    finding: &Finding,
    snapshot: &Snapshot,
    profile: &culprit_model::Profile,
) -> culprit_model::sql::FindingProseLabels {
    let query_object = finding
        .queries
        .first()
        .filter(|first| finding.queries.iter().all(|other| other.id == first.id))
        .and_then(|reference| snapshot.workload.as_ref()?.query(&reference.id)?.object_name.as_deref());
    culprit_checks::finding_names::finding_prose_labels(
        &finding.base,
        culprit_checks::finding_names::FindingProseInput {
            redaction_stamps: snapshot.redaction_stamps.as_ref(),
            deadlocks: snapshot.deadlocks.as_ref(),
            spaces: snapshot.spaces().collect(),
            query_object,
        },
        profile,
    )
}

/// What a shared snapshot shows by name besides its tables, columns, indexes, settings and queries.
fn other_names<'a>(snapshot: &'a Snapshot, profile: &culprit_model::Profile) -> Vec<&'a str> {
    let plans = snapshot.queries().iter().flat_map(|query| &query.plans).map(|plan| plan.id.as_str());
    let keys = snapshot.foreign_keys.iter();
    (plans.chain([profile.server_name(&snapshot.server)]))
        .chain(snapshot.workload.iter().filter_map(|workload| workload.log.as_deref()))
        .chain(keys.flat_map(|key| [Some(key.name.as_str()), key.delete_rule.as_deref()]).flatten())
        .chain(snapshot.constraints.iter().map(|constraint| constraint.name.as_str()))
        .chain(snapshot.columns.iter().map(|column| column.data_type.as_str()))
        .collect()
}

/// A source, a wait or another word that the engine's owner registered.
fn is_native_name(name: &str, profile: &culprit_model::Profile) -> bool {
    public_source_name(profile.id, name)
        || crate::engines::native_spec_for_id(profile.id).source_vocabulary().recognizes_word(name)
        || wait_counters::is_wait_name(name, profile)
}

fn redact_finding_with_grammars(
    finding: &Finding,
    grammars: &[&GrammarProfile],
    display_grammars: &[&GrammarProfile],
    snapshot: Option<&Snapshot>,
    profile: &culprit_model::Profile,
) -> culprit_model::error::Result<Finding> {
    let mut f = finding.clone();
    // A standalone finding has no shared snapshot against which to rebuild its private read/row reference.
    f.facts.statement_grant = None;
    let stamps = snapshot.and_then(|snapshot| snapshot.redaction_stamps.as_ref());
    let lookup = stamps.map(culprit_model::RedactionStamps::lookup).unwrap_or_default();
    let source = snapshot.and_then(|snapshot| Some(snapshot.workload.as_ref()?.source.as_str()));
    let native_name = |name: &str| match Some(name) == source {
        true => Some(redact_scope(name, &lookup)),
        false => is_native_name(name, profile).then(|| name.to_owned()),
    };
    let mut evidence = snapshot.map(|snapshot| culprit_checks::finding_names::CatalogNameEvidence {
        database: &snapshot.server.database,
        storage: snapshot.pressure.as_ref().zip(snapshot.redaction_stamps.as_ref()).map(|(pressure, stamps)| {
            culprit_checks::slow_storage::StorageEvidence {
                files: &pressure.files,
                database: &snapshot.server.database,
                taken_at: &snapshot.taken_at,
                grouping: profile.storage_file_grouping(),
                stamps,
            }
        }),
        prose_labels: finding_prose_labels(finding, snapshot, profile),
        native_name: &native_name,
        other_names: other_names(snapshot, profile),
        query_ids: snapshot.queries().iter().map(|q| q.id.as_str()).collect(),
        statements: (snapshot.queries().iter())
            .filter(|query| finding.queries.iter().any(|link| link.id == query.id))
            .map(|query| query.text.as_str())
            .collect(),
        tables: snapshot.tables.iter().map(|t| (t.schema.as_str(), t.name.as_str())).collect(),
        columns: snapshot.columns.iter().map(|c| (c.schema.as_str(), c.table.as_str(), c.name.as_str())).collect(),
        indexes: snapshot.indexes.iter().map(|i| (i.schema.as_str(), i.table.as_str(), i.name.as_str())).collect(),
        settings: snapshot.settings.iter().map(|s| s.name.as_str()).collect(),
        sequences: snapshot.sequences().map(|s| s.name.as_str()).collect(),
    });
    if let Some(catalog) = &mut evidence {
        catalog.bind_display_names(&finding.subject, &finding.facts.base, profile.grammar());
    }
    culprit_checks::finding_names::redact_finding_fields(
        &mut f.base,
        |facts| &mut facts.base,
        grammars,
        display_grammars,
        evidence.as_ref(),
        &native_name,
        profile,
    )?;
    // The links name the same schemas as the shared snapshot, where a schema can be a database.
    let schemas = f.facts.base.catalog_refs.iter_mut().filter_map(|reference| reference.schema_mut());
    culprit_model::redact::redact_catalog_schema_names(profile.grammar(), &lookup, schemas);
    Ok(f)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[test]
fn admitted_snapshot_redaction_matches_saved_snapshot_redaction() {
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    stamp_snapshot_for_test(&mut snapshot);
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = redact_snapshot_in(&admitted).unwrap();
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(!wire.contains("127.0.0.1"));
    assert!(shared.redaction_stamps.as_ref().is_some_and(RedactionStamps::is_already_shared));
    assert_eq!(shared.redaction_stamps.as_ref().unwrap().len(), 0);
    let again = redact_snapshot_in(&crate::ResolvedSnapshot::resolve(&shared, &roster).unwrap()).unwrap();
    assert_eq!(serde_json::to_string(&again).unwrap(), wire);
}

#[cfg(test)]
#[test]
fn admitted_postgres_snapshot_redaction_matches_saved_output() {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    stamp_snapshot_for_test(&mut snapshot);
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = redact_snapshot_in(&admitted).unwrap();
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(!wire.contains("127.0.0.1"));
    assert!(shared.redaction_stamps.as_ref().is_some_and(RedactionStamps::is_already_shared));
    let again = redact_snapshot_in(&crate::ResolvedSnapshot::resolve(&shared, &roster).unwrap()).unwrap();
    assert_eq!(serde_json::to_string(&again).unwrap(), wire);
}

#[cfg(test)]
#[test]
fn admitted_mssql_snapshot_redaction_keeps_plan_identity_and_measurements() {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let position = queries.iter().position(|q| q.plan.is_some()).unwrap();
    let query = &mut queries[position];
    query.text = "SELECT 'fixture-value'".into();
    let plan = query.plan.as_mut().unwrap();
    plan.edit_portable(|plan| {
        plan.statement = Some("SELECT 'fixture-plan-value'".into());
        Ok(())
    })
    .unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = redact_snapshot_in(&admitted).unwrap();
    let original = &snapshot.queries()[position];
    let masked = &shared.queries()[position];
    assert_eq!(masked.id, original.id);
    assert_eq!(masked.plan_id, original.plan_id);
    assert_eq!(masked.total_time_ms, original.total_time_ms);
    assert_eq!(masked.text, "SELECT '?'");
    let plan = masked.plan.as_ref().unwrap();
    assert_eq!(plan.engine, culprit_portable_roster::engine_ids::MSSQL);
    assert_eq!(plan.root.id, original.plan.as_ref().unwrap().root.id);
    assert_eq!(plan.statement.as_deref(), Some("SELECT '?'"));
    let wire = serde_json::to_vec(&shared).unwrap();
    assert!(!String::from_utf8_lossy(&wire).contains("fixture-value"));
    assert!(!String::from_utf8_lossy(&wire).contains("fixture-plan-value"));
    let reopened: Snapshot = serde_json::from_slice(&wire).unwrap();
    assert_eq!(serde_json::to_vec(&reopened).unwrap(), wire);
}
