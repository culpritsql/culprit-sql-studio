//! Derived diagnosis outputs use the same canonical range, projection and receipt contract as raw streams.
//! Details is the whole bounded, redacted typed DTO, not a destination-specific reconstruction or native fact.
use super::*;

mod details;

columns! {
    Diagnosis {
        change_evaluations => "ChangeEvaluations": required JsonContainer,
        finding_evaluations => "FindingEvaluations": required JsonContainer,
        context_issues => "ContextIssues": required JsonContainer,
        output_coverage => "OutputCoverage": required JsonContainer,
        output_limitations => "OutputLimitations": required JsonContainer,
        analysis_id => "AnalysisId": required String,
        analyzer => "Analyzer": required JsonContainer,
        rules_version => "RulesVersion": required String,
        language => "Language": required String,
        analysis_origin => "AnalysisOrigin": required String,
        input_read_complete => "InputReadComplete": required Bool,
        input_references => "InputReferences": required JsonContainer,
        original_observed_from => "OriginalObservedFrom": required Timestamp,
        original_observed_until => "OriginalObservedUntil": required Timestamp,
        recorded_at => "RecordedAt": required Timestamp,
        database_selector => "DatabaseSelector": optional String,
        connection_alias => "ConnectionAlias": required String,
        environment => "Environment": optional String,
        database_name => "DatabaseName": optional String,
        detail_state => "DetailState": required String,
        detail_sha256 => "DetailSha256": required String,
        details => "Details": required JsonContainer,
    }
}

columns! {
    Incident {
        episode_id => "EpisodeId": required String,
        controller_version => "ControllerVersion": required Long,
        revision_id => "RevisionId": required String,
        revision => "Revision": required ExactCounter,
        previous_revision => "PreviousRevision": optional String,
        target_id => "TargetId": required String,
        target_scope => "TargetScope": required String,
        original_scope_id => "OriginalScopeId": required String,
        original_scope => "OriginalScope": required String,
        original_source => "OriginalSource": required String,
        title => "Title": required String,
        phase => "Phase": required String,
        lifecycle => "Lifecycle": required String,
        enrichment_status => "EnrichmentStatus": required String,
        original_recorded_at => "OriginalRecordedAt": required Timestamp,
        native_first_seen_at => "NativeFirstSeenAt": required String,
        native_last_seen_at => "NativeLastSeenAt": required String,
        original_interval_id => "OriginalIntervalId": optional String,
        original_interval_from => "OriginalIntervalFrom": optional Timestamp,
        original_interval_until => "OriginalIntervalUntil": optional Timestamp,
        original_reference => "OriginalReference": required JsonContainer,
        victim_summary => "VictimSummary": required String,
        affected_queries => "AffectedQueries": required JsonContainer,
        culprit_queries => "CulpritQueries": required JsonContainer,
        candidate_queries => "CandidateQueries": required JsonContainer,
        attribution_status => "AttributionStatus": required String,
        mechanism => "Mechanism": optional String,
        developer_action => "DeveloperAction": required String,
        verification => "Verification": required String,
        caller => "Caller": optional JsonContainer,
    }
}

columns! {
    Finding {
        finding_id => "FindingId": required String,
        check_id => "CheckId": required String,
        category => "Category": required String,
        severity => "Severity": required String,
        actionability => "Actionability": required String,
        confidence => "Confidence": required String,
        title => "Title": required String,
        summary => "Summary": required String,
        subject => "Subject": required JsonContainer,
        impact => "Impact": required JsonContainer,
        metrics => "Metrics": required JsonContainer,
        affected_queries => "AffectedQueries": required JsonContainer,
        original_query => "OriginalQuery": optional JsonContainer,
        established_cause => "EstablishedCause": optional JsonContainer,
        developer_action => "DeveloperAction": optional JsonContainer,
        verification => "Verification": required JsonContainer,
        caveats => "Caveats": required JsonContainer,
        inactive => "Inactive": required Bool,
        guidance => "Guidance": required String,
        original_references => "OriginalReferences": required JsonContainer,
    }
}

columns! {
    Change {
        change_id => "ChangeId": required String,
        change_kind => "ChangeKind": required String,
        original_source => "OriginalSource": required String,
        action => "Action": optional String,
        changed_at => "ChangedAt": required String,
        changed_after => "ChangedAfter": optional String,
        changed_until => "ChangedUntil": optional String,
        title => "Title": required String,
        detail => "Detail": optional String,
        table_name => "TableName": optional String,
        object_name => "ObjectName": optional String,
        original_references => "OriginalReferences": required JsonContainer,
    }
}

pub fn incidents(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritIncidentsV1", common.iter().chain(Diagnosis::FIELDS).chain(Incident::FIELDS).copied())
}
pub fn findings(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritFindingsV1", common.iter().chain(Diagnosis::FIELDS).chain(Finding::FIELDS).copied())
}
pub fn changes(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritChangesV1", common.iter().chain(Diagnosis::FIELDS).chain(Change::FIELDS).copied())
}
