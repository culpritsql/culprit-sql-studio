//! Paid SQL Server read phases. Preparation and observation each own unqualified session work and actual SET work.
use super::{MssqlSessionReadWork, SourceSessionWork};
use culprit_protocol::CollectionBudget;

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Phase<C> {
    pub queries: u32,
    pub client: C,
    #[serde(serialize_with = "serialize_source_session")]
    pub session: Option<SourceSessionWork>,
    pub session_setup: C,
}

fn serialize_source_session<S: serde::Serializer>(
    session: &Option<SourceSessionWork>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::Serialize;
    session.as_ref().map(|work| work.clone().into_unqualified::<()>()).serialize(serializer)
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Qualification<C> {
    pub aggregate_budget: CollectionBudget,
    pub preparation: Phase<C>,
    pub observer: Phase<C>,
}

#[derive(serde::Serialize)]
pub struct CapturedRead<C> {
    pub client: C,
    pub session: Option<MssqlSessionReadWork<Qualification<C>>>,
}

impl<C> CapturedRead<C> {
    pub fn unqualified(client: C, session: Option<SourceSessionWork>) -> Self {
        Self { client, session: session.map(SourceSessionWork::into_unqualified) }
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
