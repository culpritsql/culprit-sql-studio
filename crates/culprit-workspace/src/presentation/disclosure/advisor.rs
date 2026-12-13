//! Both the CLI and MCP publish the same advice. A source or kind is a
//! closed decision made by the advisor. Its detailed prose can quote private
//! evidence, so only the decision supplies the public explanation.

use super::{advice_query_previews, project_advice_relation, sanitize_relation_identifier, withhold_invalid_instant};
use crate::presentation::mask::{IdentityMasker, mask_finding_id_str};
use culprit_core::{CandidateSource, CleanupKind, TableAdviceKind};
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::{error::Result, t};
use std::collections::BTreeMap;

fn candidate_reason(source: CandidateSource) -> String {
    match source {
        CandidateSource::Optimizer => t!("engine.reporting.index.optimizer"),
        CandidateSource::PlanScan => t!("engine.reporting.index.scan"),
        CandidateSource::ForeignKey => t!("engine.reporting.index.foreign_key"),
        CandidateSource::EngineBuilt => t!("engine.reporting.index.engine_built"),
    }
}

fn cleanup_reason(kind: CleanupKind) -> String {
    match kind {
        CleanupKind::Duplicate => t!("engine.reporting.index.duplicate"),
        CleanupKind::Prefix => t!("engine.reporting.index.prefix"),
        CleanupKind::Overlap => t!("engine.reporting.index.overlap"),
        CleanupKind::Unused => t!("engine.reporting.index.unused"),
    }
}

fn table_reason(kind: TableAdviceKind) -> String {
    match kind {
        TableAdviceKind::ScanHeavy => t!("engine.reporting.index.scan_heavy"),
        TableAdviceKind::ForwardedFetches => t!("engine.reporting.index.forwarded"),
        TableAdviceKind::OverIndexed => t!("engine.reporting.index.over_indexed"),
    }
}

pub fn index_advice(
    advice: &mut culprit_core::IndexAdvice,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
    known_findings: Option<&BTreeMap<String, String>>,
    roster: &culprit_model::Roster,
) -> Result<()> {
    project_index_advice(advice, policy, roster, |id, policy| {
        *id = mask_finding_id_str(id, policy, masker, known_findings);
    })
}

/// The digest publisher translates IDs for all linked rows after composition.
pub(crate) fn digest_advice(
    advice: &mut culprit_core::IndexAdvice,
    source: &culprit_core::ResolvedSnapshot<'_>,
) -> Result<()> {
    project_index_advice(advice, SqlDisclosure::redacted(source.engine()), source.roster(), |_, _| {})
}

fn project_index_advice(
    advice: &mut culprit_core::IndexAdvice,
    policy: SqlDisclosure,
    roster: &culprit_model::Roster,
    project_id: impl Fn(&mut String, SqlDisclosure),
) -> Result<()> {
    let engine =
        advice.engine.as_ref().ok_or_else(|| culprit_model::error_detail::DeliveryProblem::InvalidContract.error())?;
    let owner = roster.require(engine)?;
    let policy = policy.for_owner(owner);
    advice_query_previews(advice, owner.grammar(), |text| policy.sql(text));
    if policy.allows_original() {
        return Ok(());
    }
    let grammar = owner.grammar();
    let culprit_core::IndexAdvice { connection: _, engine: _, taken_at, counters, candidates, cleanups, tables, notes } =
        advice;
    withhold_invalid_instant(taken_at);
    let sanitize_ident = |raw: &mut String| {
        *raw = sanitize_relation_identifier(raw, grammar, 1, 1);
    };
    let sanitize_opt_ident = |raw: &mut Option<String>| {
        if let Some(value) = raw {
            sanitize_ident(value);
        }
    };

    if !counters.is_empty() {
        *counters = t!("engine.reporting.index.window");
    }
    for candidate in candidates {
        let culprit_core::IndexCandidate {
            schema,
            table,
            keys,
            include,
            source,
            reason,
            sql,
            filter,
            widens,
            queries: _,
            requests,
            db_time_share: _,
            lookups: _,
            estimated_improvement: _,
            table_rows: _,
            writes_per_day: _,
            write_cost,
            verify,
            finding_id,
        } = candidate;
        project_advice_relation(schema, table, policy);
        for key in keys {
            sanitize_ident(key);
        }
        for col in include {
            sanitize_ident(col);
        }
        sanitize_opt_ident(widens);
        *reason = candidate_reason(*source);
        *sql = sql.as_ref().map(|text| policy.redact_suggested(text)).transpose()?;
        *filter = filter.as_deref().map(|text| policy.expression(text).into_owned());
        if write_cost.is_some() {
            *write_cost = Some(t!("engine.reporting.index.write_cost"));
        }
        for request in requests {
            let culprit_core::MergedRequest { equality, inequality, include, lookups: _, improvement: _ } = request;
            for col in equality {
                sanitize_ident(col);
            }
            for col in inequality {
                sanitize_ident(col);
            }
            for col in include {
                sanitize_ident(col);
            }
        }
        if !verify.is_empty() {
            *verify = vec![t!("view.advisor.plan_scan.verify_compare")];
        }
        if let Some(finding_id) = finding_id {
            project_id(finding_id, policy);
        }
    }
    for cleanup in cleanups {
        let culprit_core::IndexCleanup {
            kind,
            schema,
            table,
            index,
            keys,
            other,
            other_keys,
            size_bytes: _,
            reads: _,
            writes: _,
            reason,
            sql,
            caveats,
            finding_id,
        } = cleanup;
        project_advice_relation(schema, table, policy);
        sanitize_ident(index);
        for key in keys {
            sanitize_ident(key);
        }
        sanitize_opt_ident(other);
        for key in other_keys {
            sanitize_ident(key);
        }
        *reason = cleanup_reason(*kind);
        *sql = sql.as_ref().map(|text| policy.redact_suggested(text)).transpose()?;
        if !caveats.is_empty() {
            *caveats = vec![t!("engine.reporting.index.check_dependencies")];
        }
        if let Some(finding_id) = finding_id {
            project_id(finding_id, policy);
        }
    }
    for table in tables {
        let culprit_core::TableAdvice {
            kind,
            schema,
            table,
            reason,
            rows: _,
            indexes: _,
            writes_per_day: _,
            full_scans_per_day: _,
            rows_scanned_per_day: _,
            forwarded_per_day: _,
            sql,
            queries: _,
            finding_id,
        } = table;
        project_advice_relation(schema, table, policy);
        *reason = table_reason(*kind);
        *sql = sql.as_ref().map(|text| policy.redact_suggested(text)).transpose()?;
        if let Some(finding_id) = finding_id {
            project_id(finding_id, policy);
        }
    }
    if !notes.is_empty() {
        *notes = vec![t!("engine.reporting.index.note")];
    }
    Ok(())
}
