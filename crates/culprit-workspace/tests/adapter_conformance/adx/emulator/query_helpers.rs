use culprit_core::evidence::CommittedRange;
use culprit_protocol::{DiagnosticLifecycle, TelemetryStream};
mod analyses;
mod arrivals;
pub(crate) mod census;
mod contradictions;
mod deployment;
mod eligibility;
pub(super) mod freshness;
mod heads;
mod matrix;
mod query_store;
mod status;
use super::*;

use crate::adapter_conformance::store_conformance::{assert_the_read_begins_with_the_worst, worst_first};
use culprit_evidence::analytical::{
    indexes::ProjectionIndexes,
    query_helpers::{QueryHelperBinding, QueryHelperPolicy},
};
fn binding(range: &CommittedRange, analyzer: culprit_model::ComponentVersion, rules: String) -> QueryHelperBinding {
    QueryHelperBinding::new(
        QueryHelperPolicy {
            name: "FriendlySmoke".into(),
            analyzer,
            rules_version: rules,
            history_from: "2019-01-01T00:00:00Z".into(),
            regression_checks: culprit_core::analysis::regression_checks(),
        },
        &range.manifest().contract,
        range.store_id(),
    )
    .unwrap()
}
async fn count(emulator: &Emulator, call: &str) -> u64 {
    emulator
        .values(
            format!("{call} | summarize N=count()"),
            BTreeMap::new(),
            vec![Column { column_name: "N".into(), column_type: "long".into() }],
        )
        .await[0][0]
        .as_u64()
        .unwrap()
}
/// Asks for the incidents of the whole archive, as no view of the pack does.
const EVERY_EPISODE: &str = "(CulpritIncidentsV1 | distinct EpisodeId)";
async fn assert_first_unavailable(emulator: &Emulator, label: &str, asof: &str) {
    let query = format!(
        "FriendlySmokeStatus({label},datetime({asof}),3650d) | project State,UnavailableFirstObservations | distinct State,UnavailableFirstObservations"
    );
    let state = emulator
        .values(
            query,
            BTreeMap::new(),
            vec![
                Column { column_name: "State".into(), column_type: "string".into() },
                Column { column_name: "UnavailableFirstObservations".into(), column_type: "long".into() },
            ],
        )
        .await;
    assert_eq!(state, vec![vec![json!("first-observation-unavailable"), json!(1)]]);
}
/// One question gives incidents and findings alike, with their whole rows: the kind, the case, the state of the row, how
/// many there are in all, whether it goes on, and whether it has a title.
async fn answers(emulator: &Emulator, label: &str, until: &str) -> Vec<Vec<Value>> {
    let query = format!(
        "FriendlySmokeAnswers({label},datetime(2019),datetime({until})) | order by Rank asc | project Kind,CaseId,State,Cases=tolong(Cases),IsOpen,Titled=isnotempty(Title)"
    );
    let columns = [
        ("Kind", "string"),
        ("CaseId", "string"),
        ("State", "string"),
        ("Cases", "long"),
        ("IsOpen", "bool"),
        ("Titled", "bool"),
    ];
    let columns =
        columns.map(|(name, kind)| Column { column_name: name.into(), column_type: kind.into() }).into_iter().collect();
    emulator.values(query, BTreeMap::new(), columns).await
}

/// The same landed diagnosis supports the visibility boundary, the copied namespaces and the
/// standalone freshness query. Publish it only after the boundary assertions in the visibility case.
struct StagedDiagnosis {
    source: CollectionDescription,
    output: DerivedDiagnosis,
    first: Scenario,
    commands: Vec<String>,
}

impl StagedDiagnosis {
    async fn stage(emulator: &Arc<Emulator>, catalog: &SchemaCatalog) -> Self {
        deployment::assert_compiled_template();
        let (source, output) = crate::capture_fixtures::derived_diagnoses::derived_diagnosis_output(false, false);
        assert_eq!(output.incidents[0].entry.revision.get(), 1);
        assert_eq!(output.incidents[0].entry.lifecycle, DiagnosticLifecycle::Active);
        let first = Scenario::new(
            Recovery::capture(
                "adx:test",
                catalog.digest(),
                source.clone(),
                output.clone().into_records().collect(),
                6_100,
            ),
            emulator.clone(),
        )
        .await;
        let commands = culprit_store_adx::query_assets::configured(binding(
            &first.range,
            output.description.analyzer.clone(),
            output.description.rules_version.clone(),
        ))
        .unwrap()
        .commands;
        for command in &commands {
            emulator.management(true, command);
        }
        deployment::assert_stored_bodies(emulator, &commands);
        first.dispatch(emulator).await;
        Self { source, output, first, commands }
    }

    async fn published(emulator: &Arc<Emulator>, catalog: &SchemaCatalog) -> Self {
        let staged = Self::stage(emulator, catalog).await;
        staged.first.publish(emulator).await;
        staged
    }

    fn after(&self) -> String {
        (self.output.incidents[0].entry.recorded_at.datetime() + chrono::Duration::days(8)).to_rfc3339()
    }
}

pub(super) async fn published_diagnoses(emulator: &Arc<Emulator>, catalog: &SchemaCatalog) {
    let staged = StagedDiagnosis::stage(emulator, catalog).await;
    let after = staged.after();
    let StagedDiagnosis { source, output, first, commands } = staged;
    let label = serde_json::to_string(&output.description.display.connection_alias).unwrap();
    let original_time = output.incidents[0].entry.recorded_at.datetime();
    let from = (original_time - chrono::Duration::minutes(1)).to_rfc3339();
    let until = (original_time + chrono::Duration::minutes(1)).to_rfc3339();
    let later = (original_time + chrono::Duration::days(7)).to_rfc3339();
    // The status only counts an incident of which there was news in the last seven days.
    let within_a_week = (original_time + chrono::Duration::days(6)).to_rfc3339();
    // An alert asks what arrived. All of it is about 2020, and it arrives while the test runs.
    let arrived = "ago(1h),now(),now()";
    let contract = serde_json::to_string(&first.range.manifest().contract.id().unwrap()).unwrap();
    let store = serde_json::to_string(first.range.store_id()).unwrap();
    assert_eq!(
        count(emulator, &format!("CulpritPublishedNamespaceV1({contract},{store},datetime(2019),now())")).await,
        0,
        "unpublished source headers cannot supply resource names or batch membership"
    );
    assert_eq!(
        count(emulator, &format!("FriendlySmokeEpisodeRows({EVERY_EPISODE},now())")).await,
        0,
        "landed incident rows remain unavailable before their publication"
    );
    for stage in ["HeadBasis", "Heads"] {
        assert_eq!(
            count(emulator, &format!("FriendlySmoke{stage}({EVERY_EPISODE},now())")).await,
            0,
            "{stage} cannot promote an unpublished incident"
        );
    }
    let selection = emulator
        .values(
            format!("FriendlySmokeResourceSelection({label},now()) | project MatchCount,ResourceId"),
            BTreeMap::new(),
            vec![
                Column { column_name: "MatchCount".into(), column_type: "long".into() },
                Column { column_name: "ResourceId".into(), column_type: "string".into() },
            ],
        )
        .await;
    assert_eq!(selection, vec![vec![json!(0), json!("")]], "an unpublished alias cannot select a resource");
    let unpublished_window = format!("datetime({from}),datetime({until}),now()");
    assert_eq!(
        count(emulator, &format!("FriendlySmokeIncidentWindow({unpublished_window})")).await,
        0,
        "window projection cannot expose an unpublished head"
    );
    assert_eq!(
        count(emulator, &format!("FriendlySmokeIncidents({label},{unpublished_window})")).await,
        0,
        "resource selection composed with window projection cannot expose unpublished rows"
    );
    assert_eq!(
        count(emulator, &format!("FriendlySmokeIncidentsDuring({label},datetime({from}),datetime({until}))")).await,
        0,
        "a convenience wrapper cannot expose an unpublished Gold row or resource label"
    );
    assert_eq!(
        count(emulator, &format!("FriendlySmokeResources(datetime({after}))")).await,
        0,
        "unpublished names are not visible"
    );
    assert!(answers(emulator, &label, &after).await.is_empty(), "nothing is told before it is published");
    first.publish(emulator).await;
    assert_eq!((output.incidents.len(), output.findings.len()), (1, 1));
    assert_eq!(json!(answers(emulator, &label, &after).await), json!(worst_first(&output)));
    let indexes = Arc::new(ProjectionIndexes::new(first.blobs.clone()));
    let reader = culprit_store_adx::evidence::new(emulator.clone(), indexes).unwrap();
    assert_the_read_begins_with_the_worst(&reader, &first.range, &output).await;
    let window = format!("{label},datetime({from}),datetime({until})");
    // Nonempty data is the failing boundary. Collect every stage and equivalent wrapper before the
    // production assertion; empty-only planning success cannot establish that the published path works.
    matrix::published(emulator, &commands, matrix::Window { resource: &label, from: &from, until: &until }).await;
    census::assert_raw_cohorts(emulator, &output.description.analyzer, &output.description.rules_version).await;
    census::assert_published_counts(emulator, &after).await;
    heads::assert_selection(emulator, &commands).await;
    assert_eq!(
        count(emulator, &format!("FriendlySmokeIncidentWindow(datetime({from}),datetime({until}),datetime({after}))"))
            .await,
        1
    );
    assert_eq!(count(emulator, &format!("FriendlySmokeNewIncidentWindow({arrived})")).await, 1);
    assert_eq!(
        count(
            emulator,
            &format!("FriendlySmokeNewIncidentWindow(datetime({from}),datetime({until}),datetime({after}))")
        )
        .await,
        0,
        "nothing arrived while it went on"
    );
    assert_eq!(
        count(emulator, &format!("FriendlySmokeCollectionStatus(datetime({after}),3650d)")).await,
        0,
        "publishing Gold does not prove a fresh source acquisition"
    );

    for family in ["Findings", "Changes"] {
        assert_eq!(
            count(emulator, &format!("FriendlySmoke{family}During({label},datetime(2019),datetime({after}))")).await,
            1
        );
    }

    let alerts = format!("FriendlySmokeRecordedIncidentAlertsDuring({label},ago(1h),now())");
    assert_eq!(count(emulator, &alerts).await, 1, "an incident is told when it arrives, however long ago it was");
    assert_eq!(
        count(emulator, &format!("FriendlySmokeRecordedIncidentAlertsDuring({window})")).await,
        0,
        "nothing arrived while it went on"
    );
    let provenance = emulator
        .values(
            format!("FriendlySmokeIncidentsDuring({window}) | project PublicationTimeKnown"),
            BTreeMap::new(),
            vec![Column { column_name: "PublicationTimeKnown".into(), column_type: "bool".into() }],
        )
        .await;
    assert_eq!(provenance, vec![vec![json!(false)]]);
    status::assert_census(emulator, &commands, &label, &within_a_week).await;
    let unknown = emulator
        .values(
            "FriendlySmokeStatusNow(\"not-observed\",30m) | project State,PublicationTimeKnown".into(),
            BTreeMap::new(),
            vec![
                Column { column_name: "State".into(), column_type: "string".into() },
                Column { column_name: "PublicationTimeKnown".into(), column_type: "bool".into() },
            ],
        )
        .await;
    assert_eq!(unknown, vec![vec![json!("unknown-label"), json!(false)]]);
    // Exercise the actual namespace renderer with only its native row input changed. Keeping the
    // published RangeId/batch/ordinal intact prevents a conflict guard from masking the owner check.
    let schema = catalog.get(TelemetryStream::DerivedIncidents).unwrap();
    let eligible = culprit_store_adx::fixture_eligible(
        schema,
        culprit_evidence::analytical::semantics::EligibilityScope::Namespace,
    );
    let native_input = "    CulpritIncidentsV1\n";
    assert_eq!(eligible.matches(native_input).count(), 1);
    let foreign_resource = "f".repeat(64);
    assert_ne!(first.range.manifest().source.target.telemetry_id().unwrap(), foreign_resource);
    let foreign_resource = serde_json::to_string(&foreign_resource).unwrap();
    let foreign = eligible
        .replacen("CulpritIncidentsV1NamespaceEligible(", "FriendlySmokeForeignResource(", 1)
        .replacen(native_input, &format!("    CulpritIncidentsV1 | extend ResourceId={foreign_resource}\n"), 1);
    emulator.management(true, &foreign);
    let contract = serde_json::to_string(&first.range.manifest().contract.id().unwrap()).unwrap();
    let store = serde_json::to_string(first.range.store_id()).unwrap();
    assert_eq!(
        count(emulator, &format!("FriendlySmokeForeignResource({contract},{store},datetime(2019),datetime({after}))"))
            .await,
        0,
        "a valid published range/batch cannot lend its authority to a different row resource"
    );
    eligibility::assert_checked_cohort(emulator, &first.range, &after).await;
    let new_call = format!("FriendlySmokeNewIncidents({label},{arrived})");
    assert_eq!(count(emulator, &new_call).await, 1);
    let since = output.incidents[0].entry.first_seen_at.as_str();
    assert_eq!(count(emulator, &format!("{new_call} | where SeenFrom == datetime({since})")).await, 1);
    for listed in ["Findings", "FindingHistory", "Warnings"] {
        let window = format!("{label},datetime(2019),datetime({after}),datetime({after})");
        assert_eq!(count(emulator, &format!("FriendlySmoke{listed}({window})")).await, 1, "{listed}");
    }
    assert_eq!(
        count(emulator, &format!("FriendlySmokeChanges({label},datetime(2019),datetime({after}),datetime({after}))"))
            .await,
        1
    );
    let names = emulator
        .values(
            format!("FriendlySmokeResources(datetime({after})) | project Alias,DatabaseNameKnown"),
            BTreeMap::new(),
            vec![
                Column { column_name: "Alias".into(), column_type: "string".into() },
                Column { column_name: "DatabaseNameKnown".into(), column_type: "bool".into() },
            ],
        )
        .await;
    assert_eq!(names, vec![vec![json!(output.description.display.connection_alias), json!(false)]]);
    // Reanalysis changes interpretation time, never the original revision1 observation clock.
    let mut replay = output.clone();
    replay.description.recorded_at = later.clone();
    replay.validate().unwrap();
    let mut replay_source = source;
    replay_source.observation = SourceObservation::DerivedDiagnosis(Box::new(replay.description.clone()));
    let replay = Scenario::new(
        Recovery::capture("adx:test", catalog.digest(), replay_source, replay.into_records().collect(), 6_101),
        emulator.clone(),
    )
    .await;
    replay.dispatch(emulator).await;
    let now = vec![Column { column_name: "Now".into(), column_type: "string".into() }];
    let analyzed_again = emulator.values("print Now=tostring(now())".into(), BTreeMap::new(), now).await;
    let analyzed_again = analyzed_again[0][0].as_str().unwrap();
    replay.publish(emulator).await;
    let since = format!("FriendlySmokeNewIncidents({label},datetime({analyzed_again}),now(),now())");
    assert_eq!(count(emulator, &since).await, 0, "another analysis of the same read is no news");
    // A later unique active revision must not hide disagreement about the retained first observation.
    for (sequence, case) in [
        (6_102, crate::capture_fixtures::derived_diagnoses::FirstObservationCase::LaterActive),
        (6_103, crate::capture_fixtures::derived_diagnoses::FirstObservationCase::ConflictingClock),
    ] {
        let (source, output) = crate::capture_fixtures::derived_diagnoses::first_observation_evidence(false, case);
        let scenario = Scenario::new(
            Recovery::capture("adx:test", catalog.digest(), source, output.into_records().collect(), sequence),
            emulator.clone(),
        )
        .await;
        scenario.dispatch(emulator).await;
        scenario.publish(emulator).await;
    }
    assert_eq!(count(emulator,&format!("FriendlySmokeIncidents({label},datetime(2019),datetime({after}),datetime({after})) | where Lifecycle == \"active\" and Revision == todecimal(2)")).await,1);
    assert_eq!(
        count(emulator, &new_call).await,
        0,
        "conflicting original clocks withhold novelty even with a unique later active head"
    );
    assert_eq!(count(emulator, &since).await, 0, "the conflicting later clock cannot create a fresh alert");
    assert_first_unavailable(emulator, &label, &within_a_week).await;
    census::assert_published_counts(emulator, &after).await;
    let (resolved_source, resolved) = crate::capture_fixtures::derived_diagnoses::unresolved_derived_diagnosis_output();
    assert_eq!(resolved.incidents[0].entry.lifecycle, DiagnosticLifecycle::Resolved);
    assert_eq!(resolved.incidents[0].entry.episode_id, output.incidents[0].entry.episode_id);
    let resolved = Scenario::new(
        Recovery::capture("adx:test", catalog.digest(), resolved_source, resolved.into_records().collect(), 6_104),
        emulator.clone(),
    )
    .await;
    resolved.dispatch(emulator).await;
    resolved.publish(emulator).await;
    assert_eq!(count(emulator, &new_call).await, 0, "a later resolution doesn't settle the conflict");
    assert_eq!(count(emulator, &format!("FriendlySmokeNewIncidentWindow({arrived})")).await, 0);
    assert_eq!(count(emulator, &format!("FriendlySmokeIncidentWindow(datetime({from}),datetime({until}),datetime({after})) | where Lifecycle == \"resolved\"")).await, 1);

    let told = answers(emulator, &label, &after).await;
    let incident = told.iter().find(|row| row[0] == "incident").unwrap();
    assert_eq!(incident[2..5], [json!("complete"), json!(told.len()), json!(false)], "the last revision counts");
    eligibility::missing_resolution(emulator, &commands, &label, &after).await;
    assert_eq!(count(emulator, &alerts).await, 0);
    assert_eq!(
        count(emulator, &format!("FriendlySmokeIncidentsDuring({window}) | where Lifecycle == \"resolved\"")).await,
        1
    );

    assert_eq!(count(emulator,&format!("FriendlySmokeIncidents({label},datetime(2019),datetime({after}),datetime({after})) | where Lifecycle == \"resolved\"")).await,1);
    assert!(
        count(
            emulator,
            &format!("FriendlySmokeIncidentHistory({label},datetime(2019),datetime({after}),datetime({after}))")
        )
        .await
            >= 2
    );
    let state = emulator
        .values(
            format!("FriendlySmokeStatus(\"not-observed\",datetime({after}),30m) | project State"),
            BTreeMap::new(),
            vec![Column { column_name: "State".into(), column_type: "string".into() }],
        )
        .await;
    assert_eq!(state, vec![vec![json!("unknown-label")]]);
    // Existing exact-member conflict invalidates this published family; it cannot revive an older active head.
    {
        let objects = resolved.blobs.objects.lock().unwrap();
        let mut row: Value = serde_json::from_slice(
            objects.iter().find(|(key, _)| key.starts_with("ready/CulpritIncidentsV1/")).unwrap().1,
        )
        .unwrap();
        row["RowOrdinal"] = json!(99);
        emulator.ingest("CulpritIncidentsV1", &serde_json::to_vec(&row).unwrap());
    }
    assert_eq!(count(emulator, &new_call).await, 0);
    census::assert_published_counts(emulator, &after).await;
    assert_eq!(
        count(emulator, &format!("FriendlySmokeHeadBasis({EVERY_EPISODE},datetime({after}))")).await,
        0,
        "an incomplete publication hides every raw head of the resource that isn't newer than it"
    );
    let state = emulator
        .values(
            format!("FriendlySmokeStatus({label},datetime({after}),3650d) | project State"),
            BTreeMap::new(),
            vec![Column { column_name: "State".into(), column_type: "string".into() }],
        )
        .await;
    assert!(state.iter().any(|row| row[0] == "incomplete-output"));
    let mut reference_label = None;
    for (sequence, case) in [
        (6_105, crate::capture_fixtures::derived_diagnoses::FirstObservationCase::LaterActive),
        (6_106, crate::capture_fixtures::derived_diagnoses::FirstObservationCase::Original),
        (6_107, crate::capture_fixtures::derived_diagnoses::FirstObservationCase::ConflictingReference),
    ] {
        let (source, output) = crate::capture_fixtures::derived_diagnoses::first_observation_evidence(true, case);
        reference_label = Some(serde_json::to_string(&output.description.display.connection_alias).unwrap());
        let scenario = Scenario::new(
            Recovery::capture("adx:test", catalog.digest(), source, output.into_records().collect(), sequence),
            emulator.clone(),
        )
        .await;
        scenario.dispatch(emulator).await;
        scenario.publish(emulator).await;
        let selected = reference_label.as_ref().unwrap();
        let call = format!("FriendlySmokeNewIncidents({selected},{arrived})");
        match case {
            crate::capture_fixtures::derived_diagnoses::FirstObservationCase::LaterActive => {
                assert_eq!(count(emulator, &call).await, 0, "a retained later head cannot invent revision1");
                assert_first_unavailable(emulator, selected, &within_a_week).await;
            }
            crate::capture_fixtures::derived_diagnoses::FirstObservationCase::Original => {
                assert_eq!(
                    count(emulator, &call).await,
                    1,
                    "one consistent first original establishes recorded novelty"
                );
            }
            _ => {}
        }
    }
    let reference_label = reference_label.unwrap();
    assert_eq!(count(emulator,&format!("FriendlySmokeIncidents({reference_label},datetime(2019),datetime({after}),datetime({after})) | where Lifecycle == \"active\" and Revision == todecimal(2)")).await,1);
    assert_eq!(
        count(emulator, &format!("FriendlySmokeNewIncidents({reference_label},{arrived})")).await,
        0,
        "conflicting first receipts cannot be collapsed into a known onset"
    );
    assert_first_unavailable(emulator, &reference_label, &within_a_week).await;
    census::assert_published_counts(emulator, &after).await;
    let (ambiguous_source, ambiguous_output) =
        crate::capture_fixtures::derived_diagnoses::derived_diagnosis_output(true, false);
    assert_eq!(ambiguous_output.description.display.connection_alias, output.description.display.connection_alias);
    let ambiguous = Scenario::new(
        Recovery::capture(
            "adx:test",
            catalog.digest(),
            ambiguous_source,
            ambiguous_output.into_records().collect(),
            6_108,
        ),
        emulator.clone(),
    )
    .await;
    assert_ne!(
        ambiguous.range.manifest().source.target.telemetry_id().unwrap(),
        first.range.manifest().source.target.telemetry_id().unwrap(),
        "the ambiguity control publishes a genuinely distinct resource target"
    );
    ambiguous.dispatch(emulator).await;
    ambiguous.publish(emulator).await;
    let state = emulator
        .values(
            format!("FriendlySmokeStatus({label},datetime({after}),3650d) | project State"),
            BTreeMap::new(),
            vec![Column { column_name: "State".into(), column_type: "string".into() }],
        )
        .await;
    assert_eq!(
        state,
        vec![vec![json!("ambiguous-label")]],
        "two published native resource targets cannot be selected by one shared display label"
    );
    analyses::assert_shown_once(emulator, catalog, &output.description).await;
    analyses::assert_found_in_their_hours(emulator, catalog, &output.description).await;
    census::assert_published_counts(emulator, &after).await;
}

/// Each check uses the complete history, including late arrivals and replayed publications.
pub(super) enum ArrivalCase {
    Timeline,
    IncidentAlerts,
    FirstFindingAlerts,
    LaterFindingAlerts,
}

pub(super) async fn incident_arrivals(emulator: &Arc<Emulator>, catalog: &SchemaCatalog, check: ArrivalCase) {
    let staged = StagedDiagnosis::published(emulator, catalog).await;
    arrivals::assert_arrivals(emulator, &staged.first.range, &staged.output.description, check).await;
    census::assert_published_counts(emulator, &staged.after()).await;
}

pub(super) async fn several_analyses(emulator: &Arc<Emulator>, catalog: &SchemaCatalog) {
    let staged = StagedDiagnosis::published(emulator, catalog).await;
    arrivals::assert_counting(emulator, &staged.first.range, &staged.output.description).await;
    census::assert_published_counts(emulator, &staged.after()).await;
}

pub(super) async fn operational_views(emulator: &Arc<Emulator>, catalog: &SchemaCatalog) {
    let staged = StagedDiagnosis::published(emulator, catalog).await;
    let (range, description) = (&staged.first.range, &staged.output.description);
    arrivals::assert_rhythms(emulator, range, description).await;
    arrivals::assert_open_incidents(emulator, range, description).await;
    contradictions::assert_neither_is_shown(emulator, range, description).await;
    census::assert_published_counts(emulator, &staged.after()).await;
}

pub(super) async fn query_store_views(emulator: &Arc<Emulator>, catalog: &SchemaCatalog) {
    // The window examples call installed functions. The final freshness check needs a published incident.
    StagedDiagnosis::published(emulator, catalog).await;
    query_store::assert_shared_cases(emulator, catalog).await;
}
