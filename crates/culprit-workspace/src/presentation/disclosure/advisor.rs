//! Both the CLI and MCP publish the same advice. A source or kind is a
//! closed decision made by the advisor. Its detailed prose can quote private
//! evidence, so only the decision supplies the public explanation.

use super::{advice_query_previews, project_advice_relation, sanitize_relation_identifier, withhold_invalid_instant};
use crate::presentation::mask::{IdentityMasker, mask_finding_id, mask_finding_id_str};
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::redact::public;
use culprit_model::reports::advice::{CandidateSource, CleanupKind, TableAdviceKind};
use culprit_model::reports::advice::{IndexAdvice, IndexCandidate, IndexCleanup, MergedRequest, TableAdvice};
use culprit_model::{REDACTED_PLACEHOLDER, SuggestedSql, error::Result, t};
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

/// Replace explanations while the source and cleanup kind are still typed.
/// The digest adds native recommendations before the common identifier and SQL pass.
pub(crate) fn project_advice_messages(advice: &mut IndexAdvice) {
    if !advice.counters.is_empty() {
        advice.counters = t!("engine.reporting.index.window");
    }
    for candidate in &mut advice.candidates {
        candidate.reason = candidate_reason(candidate.source);
    }
    for cleanup in &mut advice.cleanups {
        cleanup.reason = cleanup_reason(cleanup.kind);
    }
    for table in &mut advice.tables {
        table.reason = table_reason(table.kind);
    }
    if !advice.notes.is_empty() {
        advice.notes = vec![t!("engine.reporting.index.note")];
    }
}

/// Project both the ordinary advisor and any engine-native recommendations exactly once.
pub(crate) fn digest_advice(
    advice: &mut culprit_model::reports::digest::DigestIndexAdvice,
    policy: SqlDisclosure,
) -> Result<()> {
    let project = |table: &mut String, sql: &mut Option<SuggestedSql>| -> Result<()> {
        *sql = sql.as_ref().map(|sql| policy.redact_suggested(sql)).transpose()?;
        *table = if let Some((schema, name)) = table.split_once('.') {
            let (mut schema, mut name) = (schema.to_owned(), name.to_owned());
            project_advice_relation(&mut schema, &mut name, policy);
            format!("{schema}.{name}")
        } else {
            policy.object_name(table).unwrap_or_else(|| REDACTED_PLACEHOLDER.into())
        };
        Ok(())
    };
    let identifier = |value: &mut String| {
        *value = sanitize_relation_identifier(value, policy.grammar(), 1, 1);
    };
    for create in &mut advice.create {
        project(&mut create.table, &mut create.sql)?;
        for column in create.keys.iter_mut().chain(&mut create.include) {
            identifier(column);
        }
    }
    for drop in &mut advice.drop {
        project(&mut drop.table, &mut drop.sql)?;
        identifier(&mut drop.index);
        for column in drop.keys.iter_mut().chain(&mut drop.other) {
            identifier(column);
        }
    }
    Ok(())
}

pub fn index_advice(
    advice: &mut IndexAdvice,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
    findings: &[culprit_core::Finding],
    roster: &culprit_model::Roster,
) -> Result<()> {
    let engine =
        advice.engine.as_ref().ok_or_else(|| culprit_model::error_detail::DeliveryProblem::InvalidContract.error())?;
    let owner = roster.require(engine)?;
    let policy = policy.for_owner(owner);
    advice_query_previews(advice, owner.grammar(), |text| policy.sql(text));
    if policy.allows_original() {
        return Ok(());
    }
    let public_ids: BTreeMap<_, _> = findings
        .iter()
        .map(|finding| (finding.id.to_string(), mask_finding_id(finding, policy, masker).to_string()))
        .collect();
    let known_findings = Some(&public_ids);
    project_advice_messages(advice);
    let grammar = owner.grammar();
    // Rewrite candidates carry only statements, whose text `advice_query_previews` has projected above.
    let IndexAdvice { connection, engine, taken_at, counters, candidates, cleanups, tables, rewrites, notes } = advice;
    public((connection, engine, counters, rewrites, notes));
    withhold_invalid_instant(taken_at);
    let sanitize_ident = |raw: &mut String| {
        *raw = sanitize_relation_identifier(raw, grammar, 1, 1);
    };
    let sanitize_opt_ident = |raw: &mut Option<String>| {
        if let Some(value) = raw {
            sanitize_ident(value);
        }
    };

    for candidate in candidates {
        let IndexCandidate {
            schema,
            table,
            keys,
            include,
            source,
            reason,
            sql,
            filter,
            widens,
            queries,
            requests,
            db_time_share,
            lookups,
            estimated_improvement,
            table_rows,
            writes_per_day,
            write_cost,
            verify,
            finding_id,
        } = candidate;
        public((source, reason, queries, db_time_share, lookups, estimated_improvement, table_rows, writes_per_day));
        project_advice_relation(schema, table, policy);
        for key in keys {
            sanitize_ident(key);
        }
        for col in include {
            sanitize_ident(col);
        }
        sanitize_opt_ident(widens);
        *sql = sql.as_ref().map(|text| policy.redact_suggested(text)).transpose()?;
        *filter = filter.as_deref().map(|text| policy.expression(text).into_owned());
        if write_cost.is_some() {
            *write_cost = Some(t!("engine.reporting.index.write_cost"));
        }
        for request in requests {
            let MergedRequest { equality, inequality, include, lookups, improvement } = request;
            public((lookups, improvement));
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
            *finding_id = mask_finding_id_str(finding_id, policy, masker, known_findings);
        }
    }
    for cleanup in cleanups {
        let IndexCleanup {
            kind,
            schema,
            table,
            index,
            keys,
            other,
            other_keys,
            size_bytes,
            reads,
            writes,
            reason,
            sql,
            caveats,
            finding_id,
        } = cleanup;
        public((kind, size_bytes, reads, writes, reason));
        project_advice_relation(schema, table, policy);
        sanitize_ident(index);
        for key in keys {
            sanitize_ident(key);
        }
        sanitize_opt_ident(other);
        for key in other_keys {
            sanitize_ident(key);
        }
        *sql = sql.as_ref().map(|text| policy.redact_suggested(text)).transpose()?;
        if !caveats.is_empty() {
            *caveats = vec![t!("engine.reporting.index.check_dependencies")];
        }
        if let Some(finding_id) = finding_id {
            *finding_id = mask_finding_id_str(finding_id, policy, masker, known_findings);
        }
    }
    for table in tables {
        let TableAdvice {
            kind,
            schema,
            table,
            reason,
            rows,
            indexes,
            writes_per_day,
            full_scans_per_day,
            rows_scanned_per_day,
            forwarded_per_day,
            sql,
            queries,
            finding_id,
        } = table;
        public((
            kind,
            reason,
            rows,
            indexes,
            writes_per_day,
            full_scans_per_day,
            rows_scanned_per_day,
            forwarded_per_day,
            queries,
        ));
        project_advice_relation(schema, table, policy);
        *sql = sql.as_ref().map(|text| policy.redact_suggested(text)).transpose()?;
        if let Some(finding_id) = finding_id {
            *finding_id = mask_finding_id_str(finding_id, policy, masker, known_findings);
        }
    }
    Ok(())
}
