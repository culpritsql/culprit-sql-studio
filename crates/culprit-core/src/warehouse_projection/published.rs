//! Bind retained native findings and incidents to the portable archive reader.
use crate::{
    DerivedChange, DerivedFinding, DerivedIncident, DerivedQueryIdentity, WindowPublishedAnalysis,
    WindowPublishedChange, WindowPublishedFinding,
};
use culprit_evidence::reader_contract::archive::{
    AnalysisContext, ArchivedChange, ArchivedFinding, ArchivedIncident, ChangeClock, PublishedAnswers,
    WindowArtifactChoice,
};
use culprit_model::{EngineId, Result, Severity, SharedResourceKind, TelemetryInterval, plan::DefinitionPayload};
use culprit_protocol::WindowPublishedRules;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, IncidentDatabaseSelector, PublishedResourceWindow, WindowNativeClock,
    WindowRowPlacement, derived_diagnosis::DerivedDiagnosisDescription,
    reports::incident_history_report::IncidentHistoryEntry,
};

impl ArchivedIncident for DerivedIncident {
    fn analysis_id(&self) -> &str {
        &self.analysis_id
    }
    fn database(&self) -> Option<&IncidentDatabaseSelector> {
        self.database.as_ref()
    }
    fn refresh_language(&mut self) -> Result<()> {
        DerivedIncident::refresh_language(self)
    }
    fn entry(&self) -> &IncidentHistoryEntry {
        &self.entry
    }
    fn original_interval(&self) -> Option<&TelemetryInterval> {
        self.original_interval.as_ref()
    }
    fn revision_reference(&self) -> &DiagnosticEvidenceRef {
        &self.revision_reference
    }

    fn fits_description(&self, description: &DerivedDiagnosisDescription) -> bool {
        DerivedIncident::fits_description(self, description)
    }
    fn shared_member(&self) -> Option<(SharedResourceKind, &str)> {
        self.culprit_queries.iter().chain(&self.affected_queries).chain(&self.candidate_queries).find_map(|query| {
            match &query.identity {
                Some(DerivedQueryIdentity::SharedActivity { member_id, member_kind, .. }) => {
                    Some((*member_kind, member_id.as_str()))
                }
                _ => None,
            }
        })
    }

    fn artifacts<'a>(&'a self, choices: &mut Vec<WindowArtifactChoice<'a>>) {
        for query in self.affected_queries.iter().chain(&self.culprit_queries).chain(&self.candidate_queries) {
            if !query.evidence.is_empty() {
                choices.push(WindowArtifactChoice {
                    title: &self.entry.title,
                    references: query.evidence.iter().collect(),
                    sql_sha256: payload_sha(&query.sql),
                });
            }
        }
    }
}

impl ArchivedFinding for DerivedFinding {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.referenced_evidence()
    }
    fn actionable(&self) -> bool {
        !self.finding.inactive && self.finding.actionability.is_actionable()
    }
    fn high_severity(&self) -> bool {
        self.finding.severity == Severity::High
    }
}

impl ArchivedChange for DerivedChange {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.referenced_evidence()
    }
    fn minor(&self) -> bool {
        self.change.minor
    }
    fn clock(&self) -> ChangeClock<'_> {
        ChangeClock { at: &self.change.at, after: self.change.after.as_deref(), until: self.change.until.as_deref() }
    }
}

impl PublishedAnswers for WindowPublishedAnalysis {
    type Finding = DerivedFinding;
    type Change = DerivedChange;
    fn from_original(
        context: AnalysisContext,
        owner: EngineId,
        findings: Vec<(&Self::Finding, WindowRowPlacement)>,
        changes: Vec<(&Self::Change, WindowRowPlacement)>,
        read_complete: bool,
    ) -> Self {
        use crate::retained_synthesis::{ChecksSynthesizer, checks_synthesis::BUILTIN_RULES_VERSION};
        let rules = if context.description.rules_version == BUILTIN_RULES_VERSION
            && context.description.analyzer == ChecksSynthesizer::builtin_analyzer()
        {
            WindowPublishedRules::MatchesCurrentBuiltin
        } else {
            WindowPublishedRules::OtherRules { expected: BUILTIN_RULES_VERSION.into() }
        };
        Self {
            copies: vec![context.capture.clone()],
            context,
            limitations: vec![],
            native_clock: WindowNativeClock::Unknown,
            native_window_qualified: false,
            rules,
            findings: findings
                .into_iter()
                .map(|(finding, placement)| WindowPublishedFinding {
                    engine: owner.clone(),
                    finding: finding.clone(),
                    placement,
                })
                .collect(),
            changes: changes
                .into_iter()
                .map(|(change, placement)| WindowPublishedChange { change: change.clone(), placement })
                .collect(),
            read_complete,
        }
    }

    fn description(&self) -> &DerivedDiagnosisDescription {
        &self.context.description
    }
    fn copies(&self) -> &[DiagnosticCaptureRef] {
        &self.copies
    }
    fn add_copy(&mut self, copy: DiagnosticCaptureRef) {
        self.copies.push(copy);
    }
    fn native_clock(&self) -> &WindowNativeClock {
        &self.native_clock
    }
    fn set_clock(&mut self, clock: WindowNativeClock, window: &PublishedResourceWindow) -> Result<()> {
        self.native_window_qualified = self.read_complete && clock.overlaps(window)? == Some(true);
        self.native_clock = clock;
        Ok(())
    }
    fn findings_mut(&mut self) -> impl Iterator<Item = (&Self::Finding, &mut WindowRowPlacement)> {
        self.findings.iter_mut().map(|row| (&row.finding, &mut row.placement))
    }
    fn artifacts<'a>(&'a self, choices: &mut Vec<WindowArtifactChoice<'a>>) {
        for row in &self.findings {
            let finding = &row.finding;
            if let Some(query) = &finding.query {
                choices.push(WindowArtifactChoice {
                    title: &finding.finding.title,
                    references: vec![&query.reference],
                    sql_sha256: payload_sha(&query.sql),
                });
            } else if !finding.inputs.is_empty() {
                choices.push(WindowArtifactChoice {
                    title: &finding.finding.title,
                    references: finding.inputs.iter().collect(),
                    sql_sha256: None,
                });
            }
        }
        for row in &self.changes {
            if !row.change.inputs.is_empty() {
                choices.push(WindowArtifactChoice {
                    title: row.change.change.title.text(),
                    references: row.change.inputs.iter().collect(),
                    sql_sha256: None,
                });
            }
        }
    }
}

fn payload_sha(payload: &DefinitionPayload) -> Option<&str> {
    match payload {
        DefinitionPayload::Available { sha256, .. } => Some(sha256),
        _ => None,
    }
}
