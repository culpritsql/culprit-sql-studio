//! The owned small-cache fixture requires the actual bounded dispatch roster, including native plan binding.
use crate::{cached_statements, read::ReadSession};
use culprit_model::{Error, Result, plan::digest, snapshot_options::SnapshotOptions};
use culprit_protocol::CollectionStop;
use culprit_read::{ClientReadMetrics, ReadMetricsRecorder, ReadProgress, ReadTaskOutcome};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Serialize)]
pub(super) struct ExpectedRead {
    role: &'static str,
    template_id: String,
}
fn templates(selected: usize, plans: usize) -> [(&'static str, String); 4] {
    [
        ("summary", crate::cached_runtime::summary_sql()),
        ("planned-payload", cached_statements::detail_sql(true, true, plans.min(selected))),
        ("text-only-payload", cached_statements::detail_sql(false, true, selected.saturating_sub(plans))),
        ("independent-binding", crate::relational_inputs::binding_check_sql().into()),
    ]
}
pub(super) fn expected_reads(selected: usize, plans: usize) -> [ExpectedRead; 4] {
    templates(selected, plans).map(|(role, sql)| ExpectedRead { role, template_id: digest(sql.as_bytes()) })
}
pub(super) fn validate(
    metrics: Option<&crate::SourceReadMetrics>,
    queries: u32,
    selected_queries: usize,
    options: &SnapshotOptions,
) -> Result<()> {
    validate_payload_shapes(selected_queries, options)?;
    let metrics = metrics.ok_or_else(invalid)?;
    let expected = expected_reads(selected_queries, options.plans as usize)
        .map(|read| read.template_id)
        .into_iter()
        .collect::<BTreeSet<_>>();
    if !metrics.client.is_valid()
        || metrics.session.as_ref().is_some_and(|work| !work.is_valid(|_| false))
        || metrics.has_unconfirmed_work(ClientReadMetrics::has_unconfirmed_work)
        || metrics.client.untracked_tasks != 0
        || queries as usize != expected.len()
        || metrics.client.templates.len() != expected.len()
        || metrics.client.templates.iter().any(|metric| {
            !expected.contains(&metric.template_id)
                || metric.completed_tasks != 1
                || metric.failures != 0
                || metric.timeouts != 0
                || metric.cancellations != 0
        })
    {
        return Err(invalid());
    }
    Ok(())
}
fn validate_payload_shapes(selected_queries: usize, options: &SnapshotOptions) -> Result<()> {
    let planned = (options.plans as usize).min(selected_queries);
    let text_only = selected_queries - planned;
    let budget = ReadSession::application_budget();
    if selected_queries > options.top_queries as usize
        || planned == 0
        || text_only == 0
        || planned > cached_statements::detail_selectors_per_read(&budget, true, true)?
        || text_only > cached_statements::detail_selectors_per_read(&budget, false, true)?
    {
        return Err(invalid());
    }
    Ok(())
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

pub(super) fn redacted_diagnostic(metrics: &crate::SourceReadMetrics) -> Result<serde_json::Value> {
    if !metrics.client.is_valid() || metrics.session.as_ref().is_some_and(|work| !work.is_valid(|_| false)) {
        return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
    }
    Ok(serde_json::json!({
        "client": {
            "connection_work": metrics.client.connection_work,
            "active_tasks": metrics.client.active_tasks,
            "untracked_tasks": metrics.client.untracked_tasks,
            "templates": culprit_read::restrict_read_templates(&metrics.client.templates),
        },
        "has_unconfirmed_work": metrics.has_unconfirmed_work(ClientReadMetrics::has_unconfirmed_work),
        "session_settlement": metrics.session.as_ref().map(|work| work.settlement),
        "session_issue": metrics.session.as_ref().and_then(|work| work.issue),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn options() -> SnapshotOptions {
        SnapshotOptions { top_queries: 50, plans: 2, ..Default::default() }
    }
    fn metrics() -> crate::SourceReadMetrics {
        let recorder = ReadMetricsRecorder::with_grammar(crate::native_owner().grammar());
        for (_, sql) in templates(3, 2) {
            let template = recorder.begin(&sql);
            recorder.finish(template.as_deref(), Duration::ZERO, &ReadProgress::default(), &ReadTaskOutcome::default());
        }
        crate::SourceReadMetrics::unqualified(recorder.snapshot().unwrap(), None)
    }

    #[test]
    fn the_small_cache_roster_includes_the_independent_binding_without_repeating_payload_shapes() {
        let observed = metrics();
        validate(Some(&observed), expected_reads(3, 2).len() as u32, 3, &options()).unwrap();
        for change in ["missing-binding", "foreign-template", "repeated-payload", "failed", "unconfirmed", "active"] {
            let mut altered = crate::SourceReadMetrics::unqualified(observed.client.clone(), None);
            let mut queries = expected_reads(3, 2).len() as u32;
            match change {
                "missing-binding" => {
                    let binding = digest(crate::relational_inputs::binding_check_sql().as_bytes());
                    altered.client.templates.retain(|template| template.template_id != binding);
                    queries -= 1;
                }
                "foreign-template" => altered.client.templates[0].template_id = digest(b"unrelated-native-template"),
                "repeated-payload" => {
                    altered.client.templates[0].completed_tasks += 1;
                    queries += 1;
                }
                "failed" => altered.client.templates[0].failures = 1,
                "unconfirmed" => {
                    altered.client.templates[0].failures = 1;
                    altered.client.templates[0].unconfirmed_cancellations = 1;
                }
                _ => altered.client.active_tasks = 1,
            }
            assert!(validate(Some(&altered), queries, 3, &options()).is_err(), "{change}");
        }
        assert!(validate(None, expected_reads(3, 2).len() as u32, 3, &options()).is_err());
    }

    #[test]
    fn caller_shape_bounds_reuse_the_existing_application_payload_budget() {
        validate_payload_shapes(50, &options()).unwrap();
        assert!(validate_payload_shapes(2, &options()).is_err(), "the literal-marker control needs a text-only member");
        assert!(validate_payload_shapes(51, &options()).is_err());
        let budget = ReadSession::application_budget();
        let planned_limit = cached_statements::detail_selectors_per_read(&budget, true, true).unwrap();
        let text_limit = cached_statements::detail_selectors_per_read(&budget, false, true).unwrap();
        let planned =
            SnapshotOptions { plans: (planned_limit + 1) as u32, top_queries: (planned_limit + 2) as u32, ..options() };
        assert!(validate_payload_shapes(planned_limit + 2, &planned).is_err());
        let text = SnapshotOptions { plans: 1, top_queries: (text_limit + 2) as u32, ..options() };
        assert!(validate_payload_shapes(text_limit + 2, &text).is_err());
    }

    #[test]
    fn failure_accounting_retains_exact_template_counts_without_serializing_source_sql() {
        let metrics = metrics();
        let summary = redacted_diagnostic(&metrics).unwrap();
        let diagnostic = serde_json::json!({"expected_reads":expected_reads(3, 2),"read_work":summary});
        let encoded = serde_json::to_string(&diagnostic).unwrap();
        for (role, sql) in templates(3, 2) {
            assert!(encoded.contains(role));
            assert!(encoded.contains(&digest(sql.as_bytes())));
            assert!(!encoded.contains(&sql));
        }
        assert_eq!(
            diagnostic["read_work"]["client"]["templates"].as_array().unwrap().len(),
            expected_reads(3, 2).len()
        );
        assert!(
            diagnostic["read_work"]["client"]["templates"].as_array().unwrap().iter().all(|template| {
                template["completed_tasks"] == 1 && template["statement"]["state"] == "unavailable"
            })
        );
    }
}
