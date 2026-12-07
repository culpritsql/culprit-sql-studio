//! Keep the admitted finding order and mask fields before a client formats them.

use culprit_core::{
    CatalogObjectRef, Category, Finding, FindingFacts, Fix, Impact, Metric, QueryRef, Report, Severity, Subject,
    SubjectKind,
};
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure, resources::FileReference};

use crate::presentation::mask::{IdentityMasker, mask_finding_id};

pub fn select(report: &Report, category: Option<Category>, min: Severity) -> impl Iterator<Item = &Finding> {
    report
        .findings
        .iter()
        .filter(move |finding| finding.severity >= min && category.is_none_or(|category| finding.category == category))
}

/// The caller identifies whether the SQL can be projected using the report grammar.
#[derive(Clone, Copy)]
pub enum FixSql {
    ReportGrammar,
    Unproven,
}

pub fn project(finding: &mut Finding, policy: SqlDisclosure, fix_sql: FixSql) {
    project_with(finding, policy, fix_sql, &IdentityMasker::unstamped());
}

pub fn project_with(finding: &mut Finding, policy: SqlDisclosure, fix_sql: FixSql, masker: &IdentityMasker<'_>) {
    let projected_id = mask_finding_id(finding, policy, masker);
    let Finding { base } = finding;
    let culprit_model::finding::Finding {
        id,
        check: _,
        category: _,
        severity: _,
        actionability: _,
        confidence: _,
        title,
        summary,
        subject,
        impact,
        metrics,
        queries,
        fix,
        verify,
        verification_basis: _,
        caveats,
        last_seen: _,
        inactive: _,
        facts,
    } = base;

    *id = projected_id;
    let redact_text = |text: &str| policy.opaque(text).to_owned();
    if !policy.allows_original() {
        if let Some(recorded) = &mut facts.base.messages.title {
            culprit_model::redact::redact_recorded_message(recorded, &redact_text);
            *title = recorded.render();
        } else {
            *title = policy.opaque(title).into();
        }
        if let Some(recorded) = &mut facts.base.messages.summary {
            culprit_model::redact::redact_recorded_message(recorded, &redact_text);
            *summary = recorded.render();
        } else {
            *summary = policy.opaque(summary).into();
        }
    } else {
        *title = policy.opaque(title).into();
        *summary = policy.opaque(summary).into();
    }

    let Subject { kind, name } = subject;
    if !policy.allows_original() {
        match kind {
            SubjectKind::Table | SubjectKind::Index => {
                *name = masker.mask(SensitiveKind::NativeIdentity, name);
            }
            SubjectKind::Database => {
                *name = masker.mask(SensitiveKind::DatabaseName, name);
            }
            SubjectKind::Query | SubjectKind::Setting => {
                if name.contains(['/', '\\']) {
                    *name = masker.mask(SensitiveKind::FilePath, name);
                }
            }
        }
    }

    let Impact { score: _, db_time_share: _, time_ms_per_day: _, label, label_key: _ } = impact;
    *label = policy.opaque(label).into();

    for (idx, Metric { label, value: _, unit: _, text, key: _ }) in metrics.iter_mut().enumerate() {
        *label = policy.opaque(label).into();
        if !policy.allows_original()
            && let Some(recorded) = u32::try_from(idx).ok().and_then(|i| facts.base.messages.metric_texts.get_mut(&i))
        {
            culprit_model::redact::redact_recorded_value(recorded, &redact_text);
            *text = Some(recorded.render_text());
        } else {
            *text = text.as_deref().map(|value| policy.opaque(value).into());
        }
    }
    for QueryRef { id: _, plan_node: _, note } in queries {
        *note = note.as_deref().map(|text| policy.opaque(text).into());
    }
    if let Some(Fix { summary, sql, cost }) = fix {
        if !policy.allows_original()
            && let Some(recorded) = &mut facts.base.messages.fix_summary
        {
            culprit_model::redact::redact_recorded_message(recorded, &redact_text);
            *summary = recorded.render();
        } else {
            *summary = policy.opaque(summary).into();
        }
        *sql = match fix_sql {
            FixSql::ReportGrammar => sql.as_deref().map(|raw| policy.sql(raw).into_owned()),
            FixSql::Unproven => sql.take().filter(|_| policy.allows_original()),
        };
        *cost = cost.as_deref().map(|text| policy.opaque(text).into());
    }
    for (idx, text) in verify.iter_mut().enumerate() {
        if !policy.allows_original()
            && let Some(recorded) = facts.base.messages.verify.get_mut(idx)
        {
            culprit_model::redact::redact_recorded_message(recorded, &redact_text);
            *text = recorded.render();
        } else {
            *text = policy.opaque(text).into();
        }
    }
    for text in caveats.iter_mut() {
        *text = policy.opaque(text).into();
    }

    project_facts(facts, policy, masker);
}

fn project_facts(facts: &mut FindingFacts, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let FindingFacts { base, statement_grant, plan_baseline: _ } = facts;
    let culprit_model::finding::FindingFacts {
        advice: _,
        cause: _,
        workload_dependency: _,
        table,
        catalog_refs,
        histogram_columns,
        index_keys,
        lock_wait: _,
        plan_change: _,
        plan_timeline,
        recommended_plan: _,
        runtime_variation: _,
        bloat: _,
        log_write: _,
        large_rows: _,
        storage_files,
        cleanup_holder,
        cleanup_horizon: _,
        cleanup_retention_key,
        cleanup_visibility_complete: _,
        cleanup_tied_holders: _,
        nothing_to_check: _,
        statement,
        uncosted_plan_explained: _,
        explains_elapsed_time: _,
        refine_role: _,
        fix_kind: _,
        index_advice: _,
        signal_slot: _,
        focuses_plan_view: _,
        messages: _,
    } = base;

    *statement = None;
    *statement_grant = None;
    if policy.allows_original() {
        return;
    }
    *plan_timeline = None;
    if let Some(name) = table {
        *name = masker.mask(SensitiveKind::NativeIdentity, name);
    }
    for reference in catalog_refs {
        mask_catalog_ref(reference, masker);
    }
    for col in histogram_columns {
        *col = masker.mask(SensitiveKind::NativeIdentity, col);
    }
    for key in index_keys {
        *key = masker.mask(SensitiveKind::NativeIdentity, key);
    }
    for FileReference {
        name,
        name_token,
        kind: _,
        context: _,
        database,
        scope: _,
        stats_reset: _,
        write_operation: _,
    } in storage_files
    {
        *name = name_token
            .as_ref()
            .map(|token| token.as_str().to_owned())
            .unwrap_or_else(|| masker.mask(SensitiveKind::FilePath, name));
        if let Some(db) = database {
            *db = masker.mask(SensitiveKind::DatabaseName, db);
        }
    }
    if let Some(holder) = cleanup_holder {
        *holder = masker.mask(SensitiveKind::NativeIdentity, holder);
    }
    if let Some(retention) = cleanup_retention_key {
        *retention = masker.mask(SensitiveKind::NativeIdentity, retention);
    }
}

fn mask_catalog_ref(reference: &mut CatalogObjectRef, masker: &IdentityMasker<'_>) {
    match reference {
        CatalogObjectRef::Table { schema, table } => {
            *schema = masker.mask(SensitiveKind::NativeIdentity, schema);
            *table = masker.mask(SensitiveKind::NativeIdentity, table);
        }
        CatalogObjectRef::Index { schema, table, index } => {
            *schema = masker.mask(SensitiveKind::NativeIdentity, schema);
            *table = masker.mask(SensitiveKind::NativeIdentity, table);
            *index = masker.mask(SensitiveKind::NativeIdentity, index);
        }
        CatalogObjectRef::Column { schema, table, column } => {
            *schema = masker.mask(SensitiveKind::NativeIdentity, schema);
            *table = masker.mask(SensitiveKind::NativeIdentity, table);
            *column = masker.mask(SensitiveKind::NativeIdentity, column);
        }
        CatalogObjectRef::ForeignKey { schema, table, name }
        | CatalogObjectRef::Constraint { schema, table, name }
        | CatalogObjectRef::Statistics { schema, table, name } => {
            *schema = masker.mask(SensitiveKind::NativeIdentity, schema);
            *table = masker.mask(SensitiveKind::NativeIdentity, table);
            *name = masker.mask(SensitiveKind::NativeIdentity, name);
        }
        CatalogObjectRef::Sequence { name } => {
            *name = masker.mask(SensitiveKind::NativeIdentity, name);
        }
    }
}
