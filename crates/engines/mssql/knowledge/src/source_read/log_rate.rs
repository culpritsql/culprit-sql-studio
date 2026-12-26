//! What limited the log writes behind a throttled request: a Hyperscale component that allows less than the configured
//! rate, or the configured rate itself. The components were read after the wait, so they don't prove what held at its start.
use crate::resources::hyperscale_log_components::{HYPERSCALE_LOG_COMPONENTS_SOURCE, HyperscaleLogComponent};
use culprit_model::{Result, SourceState, locate_error};
use culprit_protocol::{
    CollectionStop, DiagnosticCaptureRef, DiagnosticEvidenceRef, LocalResourceReadScope, NativeReadContext,
    NativeRecordIdentity, source_read::SnapshotReceipts,
};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use ts_rs::TS;

mod report;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum LogRateLimit {
    /// The read showed no component. It doesn't show that none of them slowed the writes down.
    NotReported,
    /// The component that allowed the least log, and the configured rate that its own row carries.
    Component {
        observation: Box<DiagnosticEvidenceRef>,
        component: Box<HyperscaleLogComponent>,
        /// How many other components allowed exactly as little.
        others: u32,
    },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct LogRateAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
    pub limit: LogRateLimit,
}

impl LogRateAnswer {
    pub fn from_components<'a>(
        read: SnapshotReceipts,
        components: impl IntoIterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a HyperscaleLogComponent)>>,
    ) -> Result<Self> {
        let answer = Self {
            limit: LogRateLimit::lowest(&read.result, components)?,
            basis: read.basis,
            basis_context: read.basis_context,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
        };
        answer.is_valid().then_some(answer).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn is_valid(&self) -> bool {
        self.result.follows_native_read(crate::ID, &self.basis, &self.basis_context, &self.result_context)
            && LocalResourceReadScope::from_context(&self.result_context)
                .is_ok_and(|scope| scope.matches_original_context(&self.basis_context))
            && match &self.limit {
                LogRateLimit::NotReported => self.source_state != SourceState::Collected,
                LogRateLimit::Component { observation, component, .. } => {
                    matches!(self.source_state, SourceState::Collected | SourceState::Partial)
                        && matches_receipt(observation, &self.result, component)
                        && self
                            .result_context
                            .target
                            .database()
                            .is_some_and(|database| component.fits_database(database))
                }
            }
    }

    /// Every component that can still be read has to agree with the saved limit. A component that is missing from an
    /// incomplete archive can't take the limit back.
    pub fn verify_selection<'a>(
        &self,
        read_complete: bool,
        components: impl IntoIterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a HyperscaleLogComponent)>>,
    ) -> Result<()> {
        let found = LogRateLimit::lowest(&self.result, components)?;
        let agrees = match (&self.limit, &found) {
            _ if read_complete => found == self.limit,
            (_, LogRateLimit::NotReported) => true,
            (LogRateLimit::NotReported, LogRateLimit::Component { .. }) => false,
            (
                LogRateLimit::Component { component: saved, others: most, .. },
                LogRateLimit::Component { component: found, others, .. },
            ) => saved == found && others <= most || order(saved) < order(found),
        };
        agrees.then_some(()).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(self.result_rows())
    }

    /// The row that the words quote.
    pub fn result_rows(&self) -> Option<&DiagnosticEvidenceRef> {
        match &self.limit {
            LogRateLimit::Component { observation, .. } => Some(observation),
            LogRateLimit::NotReported => None,
        }
    }
}

/// The lowest limit first. Of two equal limits, the component that is further behind explains more.
fn order(component: &HyperscaleLogComponent) -> (u64, Reverse<u64>, &str) {
    (
        component.current_max_log_rate_bps.get(),
        Reverse(component.catchup_distance_bytes.get()),
        component.component_id.as_str(),
    )
}

impl LogRateLimit {
    fn lowest<'a>(
        result: &DiagnosticCaptureRef,
        components: impl IntoIterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a HyperscaleLogComponent)>>,
    ) -> Result<Self> {
        let components = components.into_iter().collect::<Result<Vec<_>>>()?;
        if !components.iter().all(|(observation, component)| matches_receipt(observation, result, component)) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let Some((observation, lowest)) = components.iter().min_by_key(|(_, component)| order(component)) else {
            return Ok(Self::NotReported);
        };
        let equal = components
            .iter()
            .filter(|(_, component)| component.current_max_log_rate_bps == lowest.current_max_log_rate_bps)
            .count();
        Ok(Self::Component {
            observation: Box::new((*observation).clone()),
            component: Box::new((*lowest).clone()),
            others: equal as u32 - 1,
        })
    }
}

fn matches_receipt(
    observation: &DiagnosticEvidenceRef,
    result: &DiagnosticCaptureRef,
    component: &HyperscaleLogComponent,
) -> bool {
    observation.belongs_to(result)
        && matches!(&observation.native_key, NativeRecordIdentity::Operational { source, key }
            if source == HYPERSCALE_LOG_COMPONENTS_SOURCE && component.key().is_ok_and(|expected| &expected == key))
}

#[cfg(test)]
mod tests;
