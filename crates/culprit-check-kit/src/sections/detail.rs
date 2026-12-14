//! Build the same header when an interpreter publishes a detail and when a saved body is admitted.
//! Only the interpreter knows which sources, populations and counts its body represents.
use super::{SectionCoverage, SectionTitle};
use culprit_model::{
    EngineId, EngineRefusal, LocalizedText, Result, SectionHeader, SectionProvenance, SourceId, SourceOutcome,
    SourceState, i18n::ReportText,
};

pub struct DetailSection<'a> {
    id: &'static str,
    origin: SectionProvenance,
    observed_rows: Option<u32>,
    sources: DetailSources<'a>,
}

impl<'a> DetailSection<'a> {
    pub fn new(id: &'static str, origin: SectionProvenance, saved: Option<&'a SectionHeader>) -> Self {
        Self { id, origin, observed_rows: None, sources: DetailSources { saved, coverage: SectionCoverage::default() } }
    }

    /// Current observations are owned by the scan. Independent historical originals have their own admission.
    pub fn current(self, engine: &EngineId) -> Result<Self> {
        if self.origin.engine != *engine {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok(self)
    }

    pub fn measured(mut self, count: u32) -> Self {
        self.observed_rows = Some(count);
        self
    }

    pub fn saved_title(&self) -> Option<&'a LocalizedText> {
        self.sources.saved.map(|header| &header.title)
    }

    pub fn report(
        self,
        declared: SectionTitle,
        title: &ReportText,
        collect: impl FnOnce(&mut DetailSources<'_>) -> Result<()>,
    ) -> Result<SectionHeader> {
        let title = declared.checked(title, self.saved_title()).ok_or(EngineRefusal::InvalidSource)?.clone();
        self.titled(title, collect)
    }

    pub fn group<T>(
        self,
        declared: SectionTitle,
        reports: &[T],
        title: impl Fn(&T) -> &ReportText,
        mut collect: impl FnMut(&mut DetailSources<'_>, &T) -> Result<()>,
    ) -> Result<SectionHeader> {
        // An empty collection carries no original from which to claim a title or a count.
        let Some((first, rest)) = reports.split_first() else {
            return Ok(self.finish(LocalizedText::default()));
        };
        let heading = declared.checked(title(first), self.saved_title()).ok_or(EngineRefusal::InvalidSource)?.clone();
        // One recorded heading covers every body, including display-only bodies on replay.
        for item in rest {
            declared.checked(title(item), Some(&heading)).ok_or(EngineRefusal::InvalidSource)?;
        }
        self.titled(heading, |sources| reports.iter().try_for_each(|item| collect(sources, item)))
    }

    /// Dynamic declarations (for example jobs) must check their own title against the saved heading.
    pub fn titled(
        mut self,
        title: LocalizedText,
        collect: impl FnOnce(&mut DetailSources<'_>) -> Result<()>,
    ) -> Result<SectionHeader> {
        collect(&mut self.sources)?;
        Ok(self.finish(title))
    }

    pub fn finish(self, title: LocalizedText) -> SectionHeader {
        self.sources.coverage.header(self.id, title, self.origin, self.observed_rows, Vec::new())
    }
}

/// Accumulate each historical source in its original position, even when two reads share a source name.
pub struct DetailSources<'a> {
    saved: Option<&'a SectionHeader>,
    coverage: SectionCoverage,
}

impl DetailSources<'_> {
    pub fn record(
        &mut self,
        source: &str,
        state: impl Into<Option<SourceState>>,
        reason: Option<&ReportText>,
    ) -> Result<()> {
        if reason.is_some_and(|text| !text.localized().source_matches_text()) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        self.coverage.record_report(&SourceId::parse(source)?, state.into(), reason, self.saved);
        Ok(())
    }

    pub fn outcome(&mut self, outcome: &SourceOutcome) -> Result<()> {
        if outcome.reason.as_ref().is_some_and(|reason| !reason.source_matches_text()) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        self.coverage.outcome(outcome);
        Ok(())
    }

    pub fn outcomes(&mut self, outcomes: &[SourceOutcome]) -> Result<()> {
        outcomes.iter().try_for_each(|outcome| self.outcome(outcome))
    }
}
