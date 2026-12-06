//! Paid SQL Server read phases. Preparation and observation each own unqualified session work and actual SET work.
use super::{MssqlSessionReadWork, SourceSessionWork};
use culprit_protocol::CollectionBudget;
use serde::Serialize;

#[derive(Serialize)]
struct WireReadMetrics<'a, C, W> {
    #[serde(flatten)]
    client: &'a C,
    native_session_work: Option<NativeSessionEnvelope<W>>,
}

#[derive(Serialize)]
struct NativeSessionEnvelope<W> {
    profile: &'static str,
    observation: EngineEnvelope<W>,
}

#[derive(Serialize)]
struct EngineEnvelope<W> {
    engine: culprit_model::EngineId,
    fact: FactEnvelope<W>,
}

#[derive(Serialize)]
struct FactEnvelope<W> {
    kind: &'static str,
    data: W,
}

impl<W> NativeSessionEnvelope<W> {
    fn new(data: W) -> Self {
        Self {
            profile: "engine",
            observation: EngineEnvelope {
                engine: crate::ID,
                fact: FactEnvelope { kind: "mssql-session-read-work", data },
            },
        }
    }
}

#[derive(Serialize)]
struct UnqualifiedWork<'a> {
    qualification_work: Option<()>,
    settlement: super::NativeReadSettlement,
    issue: Option<super::NativeReadWorkIssue>,
    interval: Option<&'a super::MssqlSessionReadInterval>,
}

impl<'a> From<&'a SourceSessionWork> for UnqualifiedWork<'a> {
    fn from(work: &'a SourceSessionWork) -> Self {
        if let Some(never) = work.qualification_work.as_deref() {
            match *never {}
        }
        Self {
            qualification_work: None,
            settlement: work.settlement,
            issue: work.issue,
            interval: work.interval.as_deref(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Phase<C> {
    pub queries: u32,
    pub client: C,
    pub session: Option<SourceSessionWork>,
    pub session_setup: C,
}

impl<C: Serialize> Serialize for Phase<C> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct WirePhase<'a, C> {
            queries: u32,
            metrics: WireReadMetrics<'a, C, UnqualifiedWork<'a>>,
            session_setup: WireReadMetrics<'a, C, ()>,
        }
        WirePhase {
            queries: self.queries,
            metrics: WireReadMetrics {
                client: &self.client,
                native_session_work: self.session.as_ref().map(|work| NativeSessionEnvelope::new(work.into())),
            },
            session_setup: WireReadMetrics { client: &self.session_setup, native_session_work: None },
        }
        .serialize(serializer)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Qualification<C> {
    pub aggregate_budget: CollectionBudget,
    pub preparation: Phase<C>,
    pub observer: Phase<C>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CapturedRead<C> {
    pub client: C,
    pub session: Option<MssqlSessionReadWork<Qualification<C>>>,
}

impl<C: Serialize> Serialize for CapturedRead<C> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WireReadMetrics {
            client: &self.client,
            native_session_work: self.session.as_ref().map(NativeSessionEnvelope::new),
        }
        .serialize(serializer)
    }
}

impl<C> CapturedRead<C> {
    pub fn unqualified(client: C, session: Option<SourceSessionWork>) -> Self {
        Self { client, session: session.map(SourceSessionWork::into_unqualified) }
    }

    pub fn has_unconfirmed_work(&self, client_unconfirmed: impl FnOnce(&C) -> bool) -> bool {
        client_unconfirmed(&self.client)
            || self.session.as_ref().is_some_and(MssqlSessionReadWork::has_unconfirmed_work)
    }
}

/// A settled interval must identify the same native database and include the whole captured window.
pub fn measurement_interval(
    work: super::NativeSessionReadSummary,
    measured_database: &culprit_model::DatabaseIdentity,
    captured_database: &culprit_model::DatabaseIdentity,
    from: &str,
    until: &str,
) -> Option<Box<super::NativeSessionIntervalSummary>> {
    if work.state != super::NativeReadWorkState::Settled
        || measured_database.incarnation.as_ref().is_none_or(|value| value.trim().is_empty())
        || captured_database.incarnation.as_ref().is_none_or(|value| value.trim().is_empty())
        || culprit_protocol::database_resource_id(measured_database).ok()?
            != culprit_protocol::database_resource_id(captured_database).ok()?
    {
        return None;
    }
    let interval = work.interval?;
    let measured = culprit_model::ObservationBounds::new(&interval.observed_from, interval.observed_until.as_deref()?)?;
    culprit_model::ObservationBounds::new(from, until)?;
    (measured.contains(from) && measured.contains(until)).then_some(interval)
}

pub fn qualification_gaps(
    dataset: Option<crate::dataset::MssqlDataset>,
    measurement: Option<&super::NativeSessionIntervalSummary>,
    paid_window: bool,
    source_queries: u32,
) -> Vec<culprit_protocol::RecipeQualificationGap> {
    use culprit_protocol::RecipeQualificationGap;
    let mut gaps = Vec::new();
    if dataset != Some(crate::dataset::MssqlDataset::QueryCompilation) {
        gaps.push(RecipeQualificationGap::UnsupportedNativeProfile);
    }
    match measurement {
        None => gaps.push(RecipeQualificationGap::NativeMeasurementsUnavailable),
        Some(interval)
            if !paid_window
                || interval.first_query_ordinal != 0
                || interval.last_query_ordinal != Some(source_queries) =>
        {
            gaps.push(RecipeQualificationGap::PartialNativeMeasurementWindow);
        }
        Some(_) => {}
    }
    // Normal capture retains neither peak grant evidence nor an active cancellation experiment.
    gaps.push(RecipeQualificationGap::NativeGrantEvidenceUnavailable);
    gaps.push(RecipeQualificationGap::ActiveCancellationUnproved);
    gaps
}
