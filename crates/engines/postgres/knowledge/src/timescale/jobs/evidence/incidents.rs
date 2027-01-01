//! What the scheduler of TimescaleDB shows of a job that failed, and of a view that is behind its own objective.
use super::*;
use crate::{diagnostic_incident::PostgresDiagnosticIncident, incident_history::PostgresIncidentFamily};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, HappenedAt, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::{
    Digest, NativeIdentity, UtcInstant,
    derived_diagnosis::DerivedPartKind,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    NativeRecordIdentity,
    derived_diagnosis::responsibility::{PartEvidence, PartName},
    diagnostic_revision::{AfterRestart, IncidentRecovery, Moment, TroubleOf},
    recipes::{Asks, First, Opener},
};

/// All policies of one kind run the same procedure, so only the number tells their jobs apart.
fn job_name(number: &str, procedure: &TimescaleJobProcedure) -> PartName {
    PartName::new(format!("{number} ({})", procedure.qualified())).identified(NativeIdentity::new(number))
}

/// A view hasn't got the newest rows of its table for longer than its owner allows.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct LateMaterialization {
    pub view: TimescaleRelationLabel,
    pub max_lag_minutes: u32,
    /// The job that refreshes it. `None` if it has none, or if the read of the jobs isn't complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub job: Option<TimescaleRefreshJob>,
}

/// A policy that brings a view up to date.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct TimescaleRefreshJob {
    pub number: String,
    pub procedure: TimescaleJobProcedure,
}

impl DeclaredCase for LateMaterialization {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Database,
        opened_by: &[Opener::Read(
            "postgres.timescale-jobs",
            First::Sorted("pg_catalog.jsonb_build_array(c.view_schema,c.view_name)=ANY($1::text[]::jsonb[]) DESC"),
        )],
        asks: Asks::OwnReport,
        limit: IncidentLimit::Decided("the objective of the view itself"),
        responsible: crate::who::LATE_REFRESH,
        names: &[Names::Part {
            kind: DerivedPartKind::Job,
            shown_by: PartEvidence::EngineReported,
            name: |case| {
                let job = case.job.as_ref()?;
                Some(job_name(&job.number, &job.procedure).on(case.view.qualified()))
            },
        }],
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
    };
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

    /// Its owner can give it another objective or another job meanwhile.
    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![&self.view.schema, &self.view.name])
    }
}

/// A run of a background job ended with an error.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct FailedJob {
    pub job: String,
    /// What it runs, as its history says it. The history of an older version doesn't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub procedure: Option<Box<TimescaleJobProcedure>>,
    pub started_at: UtcInstant,
    pub finished_at: UtcInstant,
    pub sql_state: Option<String>,
    pub extension: Digest,
    pub native_run_id: Option<String>,
}

impl DeclaredCase for FailedJob {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Database,
        opened_by: &[
            // The jobs say which one failed last. The runs also have the failures before a later success.
            Opener::Read(
                "postgres.timescale-jobs",
                First::Sorted("CASE WHEN s.last_run_status='Failed' THEN s.last_run_started_at END DESC NULLS LAST"),
            ),
            Opener::Read("postgres.timescale-jobs", First::Sorted("is_the_last_failure DESC,failed DESC")),
        ],
        asks: Asks::OwnReport,
        limit: IncidentLimit::Once("a job that failed did none of its work"),
        responsible: crate::who::BACKGROUND_JOB,
        names: &[Names::Part {
            kind: DerivedPartKind::Job,
            shown_by: PartEvidence::EngineReported,
            name: |case| {
                Some(match &case.procedure {
                    Some(procedure) => job_name(&case.job, procedure),
                    None => PartName::new(&case.job),
                })
            },
        }],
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
    };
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
            Some(code) => {
                let code = MessageValue::name(code);
                message!("incident.native.timescale.failure_code", job = &self.job, at = at, code = code)
            }
            None => message!("incident.native.timescale.failure", job = &self.job, at = at),
        }
    }
}

impl TimescaleOriginal<'_> {
    /// The incidents that these rows show together, each with the place of its row. The row of a late view doesn't say
    /// which job refreshes it, and only the whole list of the jobs shows whether there is just one.
    pub fn incidents<'row, Row: SchedulerRow + 'row>(
        &self,
        rows: impl Iterator<Item = (usize, &'row Row)> + Clone,
    ) -> Vec<(usize, PostgresDiagnosticIncident)> {
        let the_job_of = |view: &TimescaleContinuousAggregate| {
            let mut jobs = rows.clone().filter_map(|(_, row)| match self.accepted(row)? {
                TimescaleJobPoint::State(job) if view.is_refreshed_by(job) => Some(job),
                _ => None,
            });
            let only = jobs.next().filter(|_| self.collected(TIMESCALE_JOBS_SOURCE))?;
            let job = TimescaleRefreshJob { number: only.job_id.clone(), procedure: only.procedure.clone() };
            jobs.next().is_none().then_some(job)
        };
        let shown = |(place, row): (usize, &'row Row)| {
            let shown = self.incident(row)?;
            let job = match &shown {
                SchedulerIncident::MaterializationLate { point, .. } => the_job_of(point),
                SchedulerIncident::JobFailed(_) => None,
            };
            let mut incident = shown.kept()?;
            if let PostgresDiagnosticIncident::TimescaleMaterializationLate(late) = &mut incident {
                late.job = job;
            }
            Some((place, incident))
        };
        rows.clone().filter_map(shown).collect()
    }
}

impl SchedulerIncident<'_> {
    pub fn kept(self) -> Option<PostgresDiagnosticIncident> {
        Some(match self {
            Self::MaterializationLate { point, max_lag_minutes } => {
                let view = point.view.clone();
                PostgresDiagnosticIncident::TimescaleMaterializationLate(LateMaterialization {
                    view,
                    max_lag_minutes,
                    job: None,
                })
            }
            Self::JobFailed(run) => PostgresDiagnosticIncident::TimescaleJobFailed(FailedJob {
                job: run.job.into(),
                procedure: run.procedure.map(|reported| Box::new(reported.label.clone())),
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
            PostgresDiagnosticIncident::TimescaleMaterializationLate(LateMaterialization {
                view,
                max_lag_minutes,
                job: None,
            })
            .is_valid()
        };
        assert!(is_valid("daily", 1));
        assert!(!is_valid("daily", 0), "no objective");
        assert!(!is_valid("", 1), "no view");
    }
}
