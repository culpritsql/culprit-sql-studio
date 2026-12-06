//! PostgreSQL and TimescaleDB keyless redaction and sensitive-identity traversal for engine-owned telemetry facts.

use culprit_model::redact::{redact_resource_identity, visit_if_path, visit_resource_identity};
use culprit_model::{Result, SensitiveKind, StampLookup};

use crate::native_failures::log::PostgresLogFailuresSnapshot;
use crate::timescale::jobs::evidence::{
    TimescaleContinuousAggregate, TimescaleJobLastRun, TimescaleJobProcedure, TimescaleJobRun, TimescaleJobState,
    TimescaleReportedJobState,
};

pub fn visit_timescale_job_state(point: &TimescaleJobState, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::LoginName, &point.owner);
    visit_if_path(&point.procedure.schema, visit);
    visit_if_path(&point.procedure.name, visit);
    if let Some(check) = &point.configuration_check {
        visit_if_path(&check.schema, visit);
        visit_if_path(&check.name, visit);
    }
    if let Some(object) = &point.hypertable {
        visit_if_path(&object.schema, visit);
        visit_if_path(&object.name, visit);
    }
    if let Some(statistics) = &point.statistics {
        if let Some(TimescaleReportedJobState::Unknown { native }) = &statistics.reported_job_state {
            visit(SensitiveKind::NativeState, native);
        }
        if let Some(TimescaleJobLastRun::Unknown { native }) = &statistics.last_run_status {
            visit(SensitiveKind::NativeState, native);
        }
    }
}

pub fn redact_timescale_job_state(point: &mut TimescaleJobState, lookup: &StampLookup<'_>) -> Result<String> {
    point.owner = lookup.mask(SensitiveKind::LoginName, &point.owner);
    redact_procedure(&mut point.procedure, lookup);
    if let Some(check) = &mut point.configuration_check {
        redact_procedure(check, lookup);
    }
    if let Some(object) = &mut point.hypertable {
        redact_procedure(object, lookup);
    }
    if let Some(statistics) = &mut point.statistics {
        if let Some(TimescaleReportedJobState::Unknown { native }) = &mut statistics.reported_job_state {
            *native = lookup.mask(SensitiveKind::NativeState, native);
        }
        if let Some(TimescaleJobLastRun::Unknown { native }) = &mut statistics.last_run_status {
            *native = lookup.mask(SensitiveKind::NativeState, native);
        }
    }
    point.key()
}

pub fn visit_timescale_job_run(point: &TimescaleJobRun, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let Some(reported) = &point.procedure {
        visit_if_path(&reported.label.schema, visit);
        visit_if_path(&reported.label.name, visit);
    }
}

pub fn redact_timescale_job_run(point: &mut TimescaleJobRun, lookup: &StampLookup<'_>) -> Result<String> {
    if let Some(reported) = &mut point.procedure {
        redact_procedure(&mut reported.label, lookup);
    }
    point.key()
}

pub fn visit_timescale_continuous_aggregate(
    point: &TimescaleContinuousAggregate,
    visit: &mut dyn FnMut(SensitiveKind, &str),
) {
    visit(SensitiveKind::LoginName, &point.owner);
    for relation in [&point.view, &point.source_hypertable, &point.materialization_hypertable] {
        visit_if_path(&relation.schema, visit);
        visit_if_path(&relation.name, visit);
    }
}

pub fn redact_timescale_continuous_aggregate(
    point: &mut TimescaleContinuousAggregate,
    lookup: &StampLookup<'_>,
) -> Result<String> {
    point.owner = lookup.mask(SensitiveKind::LoginName, &point.owner);
    for relation in [&mut point.view, &mut point.source_hypertable, &mut point.materialization_hypertable] {
        relation.schema = lookup.mask_if_path(&relation.schema);
        relation.name = lookup.mask_if_path(&relation.name);
    }
    point.key()
}

pub fn redact_log_failures(evidence: &mut PostgresLogFailuresSnapshot, lookup: &StampLookup<'_>) {
    evidence.redact_for_sharing();
    if let Some(resource) = &mut evidence.resource {
        redact_resource_identity(resource, lookup);
    }
}

pub fn visit_log_failures(evidence: &PostgresLogFailuresSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let Some(resource) = &evidence.resource {
        visit_resource_identity(resource, visit);
    }
}

fn redact_procedure(value: &mut TimescaleJobProcedure, lookup: &StampLookup<'_>) {
    value.schema = lookup.mask_if_path(&value.schema);
    value.name = lookup.mask_if_path(&value.name);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use culprit_model::{NativeIdentity, RedactionStamps, RedactionToken, SharedResourceIdentity, SharedResourceKind};

    use super::*;
    use crate::timescale::jobs::evidence::{TimescaleJobStatistics, TimescaleRelationLabel};

    fn stamps_for(visit_fn: impl FnOnce(&mut dyn FnMut(SensitiveKind, &str))) -> RedactionStamps {
        let mut entries = BTreeMap::new();
        let mut next = 0u64;
        visit_fn(&mut |kind, raw| {
            entries.entry((kind, raw.to_owned())).or_insert_with(|| {
                next += 1;
                RedactionToken::parse(&format!("redacted-{next:064x}")).unwrap()
            });
        });
        RedactionStamps::from_entries(entries)
    }

    #[test]
    fn timescale_job_state_and_cagg_visit_and_redact_consistently() {
        let mut state = TimescaleJobState {
            position: 1,
            observed_at: "2026-01-01T00:00:00Z".into(),
            job_id: "1001".into(),
            procedure: TimescaleJobProcedure { schema: "public".into(), name: "/private/proc".into() },
            owner: "private_role".into(),
            scheduled: true,
            schedule_interval: "00:05:00".into(),
            max_runtime: "00:00:00".into(),
            max_retries: "-1".into(),
            retry_period: "00:05:00".into(),
            fixed_schedule: Some(true),
            configuration_check: None,
            initial_start: None,
            next_start: None,
            hypertable: None,
            statistics: Some(TimescaleJobStatistics {
                reported_job_state: Some(TimescaleReportedJobState::Unknown { native: "custom_state".into() }),
                last_run_status: Some(TimescaleJobLastRun::Unknown { native: "custom_status".into() }),
                last_run_started_at: None,
                last_successful_finish: None,
                next_start: None,
                last_run_duration: None,
                total_runs: Some("5".into()),
                total_successes: Some("4".into()),
                total_failures: Some("1".into()),
            }),
        };
        let mut cagg = TimescaleContinuousAggregate {
            position: 1,
            observed_at: "2026-01-01T00:00:00Z".into(),
            view: TimescaleRelationLabel { schema: "public".into(), name: "hourly_metrics".into() },
            source_hypertable: TimescaleRelationLabel { schema: "public".into(), name: "raw_metrics".into() },
            materialization_hypertable: TimescaleRelationLabel {
                schema: "_timescaledb_internal".into(),
                name: "/private/mat_hypertable".into(),
            },
            owner: "private_role".into(),
            materialized_only: false,
            compression_enabled: false,
            granular_refresh_enabled: None,
            materialization: None,
        };
        let stamps = stamps_for(|visit| {
            visit_timescale_job_state(&state, visit);
            visit_timescale_continuous_aggregate(&cagg, visit);
        });
        let state_key = redact_timescale_job_state(&mut state, &stamps.lookup()).unwrap();
        let cagg_key = redact_timescale_continuous_aggregate(&mut cagg, &stamps.lookup()).unwrap();
        assert_eq!(state_key, state.key().unwrap());
        assert_eq!(cagg_key, cagg.key().unwrap());
        assert_eq!(state.owner, cagg.owner);
        let wire = format!("{} {}", serde_json::to_string(&state).unwrap(), serde_json::to_string(&cagg).unwrap());
        for secret in ["private_role", "/private/proc", "custom_state", "custom_status", "/private/mat_hypertable"] {
            assert!(!wire.contains(secret), "leaked {secret}");
        }
    }

    #[test]
    fn log_failures_visit_and_redact_resource_identity() {
        let mut failures = PostgresLogFailuresSnapshot::from_observations(
            "postgres-log".into(),
            "2026-01-01T00:00:00Z".into(),
            "2026-01-01T00:05:00Z".into(),
            Some(SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("cluster-private"),
                native: NativeIdentity::new("host-private"),
            }),
            Vec::new(),
        )
        .unwrap();
        let stamps = stamps_for(|visit| visit_log_failures(&failures, visit));
        redact_log_failures(&mut failures, &stamps.lookup());
        let wire = serde_json::to_string(&failures).unwrap();
        assert!(!wire.contains("cluster-private"));
        assert!(!wire.contains("host-private"));
    }
}
