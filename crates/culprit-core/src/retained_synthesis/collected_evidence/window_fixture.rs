//! Deterministic query-cohort window fixture shared by pure synthesis and engine window tests.
use crate::evidence::EvidenceCapture;
use crate::evidence::ObjectRecoveryReader;
use crate::evidence::test_support;
use crate::evidence::test_support::QueryCohortCase;
use crate::evidence::test_support::ReadOnlyFixture;
use crate::{PublishedResourceWindow, RuntimePopulationMembership, telemetry::*};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_evidence::delivery::recovery::reopen;
use std::sync::Arc;

pub fn window(from: u32, until: u32) -> PublishedResourceWindow {
    PublishedResourceWindow {
        from: format!("2020-01-01T{from:02}:00:00Z"),
        until: format!("2020-01-01T{until:02}:00:00Z"),
    }
}

pub fn case(hour: u32, epoch: Option<&str>) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut rows) = test_support::query_cohort_evidence(QueryCohortCase::PlanVariation);
    let CollectionTarget::Database(database) = &mut source.target else { panic!() };
    database.incarnation = epoch.map(str::to_owned);
    move_interval(&mut source, &mut rows, hour, hour + 1);
    rebind(&source, &mut rows);
    (source, rows)
}

pub fn move_interval(source: &mut CollectionDescription, rows: &mut [TelemetryRecord], from: u32, until: u32) {
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!() };
    history.interval = TelemetryInterval {
        native_id: format!("native-hour-{from}"),
        from: window(from, until).from,
        until: window(from, until).until,
    };
    if let Some(catalog) = &mut history.population_catalog
        && let RuntimePopulationMembership::ObservedWindow { from: start, until: end } = &mut catalog.membership
    {
        *start = culprit_model::UtcInstant::parse(&history.interval.from).unwrap();
        *end = culprit_model::UtcInstant::parse(&history.interval.until).unwrap();
    }
    let delta = chrono::Duration::hours(i64::from(from) - 6);
    for runtime in rows.iter_mut().filter_map(|row| match row {
        TelemetryRecord::QueryRuntime(runtime) => Some(runtime),
        _ => None,
    }) {
        for value in [&mut runtime.first_execution_at, &mut runtime.last_execution_at].into_iter().flatten() {
            *value = (chrono::DateTime::parse_from_rfc3339(value).unwrap() + delta).to_rfc3339();
        }
    }
}

pub fn rebind(source: &CollectionDescription, rows: &mut [TelemetryRecord]) {
    for row in rows {
        match row {
            TelemetryRecord::QueryDefinition(query) => query.id = query.identity.definition_id(source).unwrap(),
            TelemetryRecord::PlanDefinition(plan) => {
                plan.id = plan.identity.definition_id(source).unwrap();
                plan.query_definition_id = Some(plan.identity.query.definition_id(source).unwrap());
            }
            TelemetryRecord::QueryRuntime(runtime) => rebind_key(source, &mut runtime.key),
            TelemetryRecord::QueryWaits(wait) => rebind_key(source, &mut wait.key),
            _ => panic!("controlled query corpus contains only its original four families"),
        }
    }
}

fn rebind_key(source: &CollectionDescription, key: &mut NativeMeasurementKey) {
    let query = key.references.query.as_mut().unwrap();
    let identity =
        NativeQueryIdentity { query_id: query.native.id.clone(), qualifiers: query.native.qualifiers.clone() };
    query.definition_id = Some(identity.definition_id(source).unwrap());
    if let Some(plan) = &mut key.references.plan {
        plan.definition_id = Some(
            NativePlanIdentity {
                plan_id: plan.native.id.clone(),
                query: identity,
                qualifiers: plan.native.qualifiers.clone(),
            }
            .definition_id(source)
            .unwrap(),
        );
    }
}

pub async fn capture_selected_for_foreign_owner_refusal(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    sequence: u64,
    at: &str,
    families: &[EvidenceFamily],
) -> EvidenceCapture {
    let until = fixture_until(at);
    let fixture = ReadOnlyFixture::capture_for_foreign_owner_refusal_at(source, rows, sequence, at, &until).await;
    read_selected_fixture(fixture, families, EvidenceReadBudget::default()).await
}

pub async fn capture_selected(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    sequence: u64,
    at: &str,
    families: &[EvidenceFamily],
) -> EvidenceCapture {
    capture_selected_with_budget(source, rows, sequence, at, families, EvidenceReadBudget::default()).await
}

pub(super) async fn capture_selected_with_budget(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    sequence: u64,
    at: &str,
    families: &[EvidenceFamily],
    budget: EvidenceReadBudget,
) -> EvidenceCapture {
    let until = fixture_until(at);
    let fixture = ReadOnlyFixture::capture_at(source, rows, sequence, at, &until).await;
    read_selected_fixture(fixture, families, budget).await
}

pub(super) fn fixture_until(at: &str) -> String {
    (chrono::DateTime::parse_from_rfc3339(at).unwrap() + chrono::Duration::seconds(1)).to_rfc3339()
}

pub(in crate::retained_synthesis) async fn read_selected_fixture(
    fixture: ReadOnlyFixture,
    families: &[EvidenceFamily],
    budget: EvidenceReadBudget,
) -> EvidenceCapture {
    let recovery = ObjectRecoveryReader::open(fixture.transport(), fixture.contract.clone()).await.unwrap();
    let range = reopen(&recovery, &fixture.manifest.range_id).await.unwrap();
    EvidenceReader::new(fixture.store.clone(), Arc::new(ProjectionIndexes::new(fixture.transport())))
        .read_capture(&range, families, budget, Some(&recovery))
        .await
        .unwrap()
}
