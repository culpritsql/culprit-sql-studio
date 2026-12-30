//! What the scheduler of TimescaleDB shows of a job that failed, and of a view that is behind its own objective.
use super::*;
use crate::{diagnostic_incident::PostgresDiagnosticIncident, incident_history::PostgresIncidentFamily};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, HappenedAt, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
};
use culprit_model::{
    Digest, UtcInstant,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    NativeRecordIdentity,
    diagnostic_revision::{AfterRestart, IncidentRecovery, Moment},
    recipes::{Asks, First, Opener},
};

/// A view hasn't got the newest rows of its table for longer than its owner allows.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct LateMaterialization {
    pub view: TimescaleRelationLabel,
    pub max_lag_minutes: u32,
}

impl DeclaredCase for LateMaterialization {
    const KINDS: &'static [CaseKind<Self>] = &[CaseKind {
        opened_by: &[Opener::Read(
            "postgres.timescale-jobs",
            First::Sorted("pg_catalog.jsonb_build_array(c.view_schema,c.view_name)=ANY($1::text[]::jsonb[]) DESC"),
        )],
        asks: Asks::OwnReport,
        limit: IncidentLimit::Decided("the objective of the view itself"),
        responsible: crate::who::LATE_REFRESH,
        over: IncidentRecovery::HealthySubject(AfterRestart::GoesOn),
        shown_by: |case| (case.view.is_valid() && case.max_lag_minutes > 0).then(Extent::default),
        words: CaseWords {
            title: |case| {
                message!(
                    "incident.timescale.freshness.title",
                    schema = &case.view.schema,
                    view = &case.view.name,
                    minutes = MessageValue::Digits(case.max_lag_minutes.to_string())
                )
            },
            next_step: |_| message!("incident.timescale.freshness.action"),
            verify: |_| message!("incident.timescale.freshness.verify"),
        },
    }];
}

impl IncidentCase for LateMaterialization {
    type Incident = PostgresDiagnosticIncident;

    fn family(&self) -> PostgresIncidentFamily {
        PostgresIncidentFamily::TimescaleJobs
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE)
    }

    /// It doesn't say enough to name its row.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        None
    }
}

/// A run of a background job ended with an error.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct FailedJob {
    pub job: String,
    pub started_at: UtcInstant,
    pub finished_at: UtcInstant,
    pub sql_state: Option<String>,
    pub extension: Digest,
    pub native_run_id: Option<String>,
}

impl DeclaredCase for FailedJob {
    const KINDS: &'static [CaseKind<Self>] = &[CaseKind {
        opened_by: &[
            // The jobs say which one failed last. The runs also have the failures before a later success.
            Opener::Read(
                "postgres.timescale-jobs",
                First::Sorted("CASE WHEN s.last_run_status='Failed' THEN s.last_run_started_at END DESC NULLS LAST"),
            ),
            Opener::Read(
                "postgres.timescale-jobs",
                First::Sorted("((r.succeeded IS FALSE) AND r.start_time=f.last_failure) DESC"),
            ),
        ],
        asks: Asks::OwnReport,
        limit: IncidentLimit::Once("a job that failed did none of its work"),
        responsible: crate::who::BACKGROUND_JOB,
        over: IncidentRecovery::FailedRun {
            listed_in: TIMESCALE_JOBS_SOURCE,
            ended: HappenedAt::Kept(|case| Moment::at(&case.finished_at)),
        },
        shown_by: |case| {
            let names_a_run =
                TimescaleJobRun::valid_identifiers(&case.job, case.native_run_id.as_deref(), case.sql_state.as_deref())
                    && ObservationBounds::new(case.started_at.as_str(), case.finished_at.as_str()).is_some();
            names_a_run.then(Extent::default)
        },
        words: CaseWords {
            title: Self::title,
            next_step: |_| message!("incident.native.timescale.next"),
            verify: |_| message!("incident.native.job.verify"),
        },
    }];
}

impl IncidentCase for FailedJob {
    type Incident = PostgresDiagnosticIncident;

    fn family(&self) -> PostgresIncidentFamily {
        PostgresIncidentFamily::TimescaleJobs
    }

    /// The runs, or the list of the jobs if the login may not see them.
    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        [TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE].iter().any(|source| identity.is_operational_from(source))
    }

    /// The key of a row has its place in the read, which the case doesn't keep.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    /// A job number belongs to one installation of the extension.
    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![&self.job, self.extension.as_str()])
    }
}

impl FailedJob {
    fn title(&self) -> Message {
        let at = MessageValue::Timestamp(self.finished_at.to_string());
        match &self.sql_state {
            Some(code) => message!("incident.native.timescale.failure_code", job = &self.job, at = at, code = code),
            None => message!("incident.native.timescale.failure", job = &self.job, at = at),
        }
    }
}

impl SchedulerIncident<'_> {
    pub fn kept(self) -> Option<PostgresDiagnosticIncident> {
        Some(match self {
            Self::MaterializationLate { point, max_lag_minutes } => {
                let view = point.view.clone();
                PostgresDiagnosticIncident::TimescaleMaterializationLate(LateMaterialization { view, max_lag_minutes })
            }
            Self::JobFailed(run) => PostgresDiagnosticIncident::TimescaleJobFailed(FailedJob {
                job: run.job.into(),
                started_at: UtcInstant::parse(run.started_at).ok()?,
                finished_at: UtcInstant::parse(run.finished_at).ok()?,
                sql_state: run.sql_state.map(str::to_owned),
                extension: run.extension.try_into().ok()?,
                native_run_id: run.native_run_id.map(str::to_owned),
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::diagnostic_revision::NativeIncident;

    #[test]
    fn a_late_view_has_a_name_and_an_objective() {
        let is_valid = |name: &str, max_lag_minutes| {
            let view = TimescaleRelationLabel { schema: "app".into(), name: name.into() };
            PostgresDiagnosticIncident::TimescaleMaterializationLate(LateMaterialization { view, max_lag_minutes })
                .is_valid()
        };
        assert!(is_valid("daily", 1));
        assert!(!is_valid("daily", 0), "no objective");
        assert!(!is_valid("", 1), "no view");
    }
}
