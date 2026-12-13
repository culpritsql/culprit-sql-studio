//! A section's workload key binds the ordered original measurements and catalog receipts.
//! Its final identity also binds preparation, normalization, comparison and analysis rules.
use super::{OriginalProjection, OriginalProjectionTypes, invalid, time};
use crate::analytical::{prepared::PREPARATION_VERSION, projection::PROJECTION_NORMALIZATION_VERSION};
use culprit_model::{
    Result,
    analysis_provenance::AnalysisProvenance,
    derived_diagnosis::{CollectedQueryPopulation, DerivedCatalogProvenance, DerivedCatalogTime, DerivedInputRole},
    locate_error,
    plan::digest,
    time::canonical_time,
};
use culprit_protocol::{
    CollectedWindowGap, CollectedWindowInput, PublishedResourceWindow, ReplayOrigin, ReplaySource,
    derived_diagnosis::DerivedInputReference,
};

pub const RULES_VERSION: &str = "native-window-3";

pub struct SectionIdentity {
    pub scope_id: String,
    pub population: CollectedQueryPopulation,
    pub observed: PublishedResourceWindow,
    pub analysis_key: String,
}

impl SectionIdentity {
    pub fn from_inputs(
        population: CollectedQueryPopulation,
        inputs: &[CollectedWindowInput],
        catalog_inputs: &[DerivedInputReference],
    ) -> Result<Self> {
        let first = inputs.first().ok_or_else(|| locate_error!(invalid()))?;
        let scope_id = first.original.source_scope_id.clone();
        let mut through = time(&first.interval.from)?;
        for input in inputs {
            let end = time(&input.interval.until)?;
            if input.original.source_scope_id != scope_id || through != time(&input.interval.from)? || through >= end {
                return Err(locate_error!(invalid()));
            }
            through = end;
        }
        let last = inputs.last().ok_or_else(|| locate_error!(invalid()))?;
        let observed = PublishedResourceWindow {
            from: canonical_time(&first.interval.from)?,
            until: canonical_time(&last.interval.until)?,
        };
        let analysis_key =
            fingerprint(&("collected-native-window-v1", &scope_id, &population, &observed, inputs, catalog_inputs))?;
        Ok(Self { scope_id, population, observed, analysis_key })
    }

    /// Keep whole intervals at both edges. Only an uncovered edge is a gap.
    pub fn analysis_id(
        &self,
        provenance: Option<&AnalysisProvenance>,
        comparison_rules: &str,
        requested: &PublishedResourceWindow,
        gaps: &mut Vec<CollectedWindowGap>,
    ) -> Result<String> {
        let id = fingerprint(&(
            RULES_VERSION,
            &self.analysis_key,
            provenance,
            comparison_rules,
            PREPARATION_VERSION,
            PROJECTION_NORMALIZATION_VERSION,
        ))?;
        for (from, until) in [(&requested.from, &self.observed.from), (&self.observed.until, &requested.until)] {
            if time(from)? < time(until)? {
                gaps.push(CollectedWindowGap::SectionDoesNotCoverWindow {
                    analysis_id: id.clone(),
                    scope_id: self.scope_id.clone(),
                    population: self.population.clone(),
                    window: PublishedResourceWindow { from: from.clone(), until: until.clone() },
                });
            }
        }
        Ok(id)
    }
}

fn fingerprint(value: &impl serde::Serialize) -> Result<String> {
    Ok(digest(&serde_json::to_vec(value).map_err(|_| locate_error!(invalid()))?))
}

pub fn catalog_input<D: OriginalProjectionTypes>(original: &dyn OriginalProjection<D>) -> Result<DerivedInputReference>
where
    D::Source: ReplaySource,
{
    let Some(ReplayOrigin::Catalog { observed_until }) = original.source().replay_origin() else {
        return Err(locate_error!(invalid()));
    };
    Ok(DerivedInputReference {
        capture: original.original().clone(),
        role: DerivedInputRole::Catalog,
        catalog: Some(DerivedCatalogProvenance {
            observed_from: canonical_time(original.collected_from())?,
            observed_until: canonical_time(original.collected_until())?,
            native_time: Some(DerivedCatalogTime::Utc { at: canonical_time(observed_until)? }),
        }),
    })
}
