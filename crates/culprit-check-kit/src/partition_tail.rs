//! End-of-range policy for engines that declare catalog partition bounds.
use crate::Words;
use culprit_model::{CheckId, Fix, Severity, format, t};

/// The stable family for catalog space and partition findings, shared by checks that identify an expiring tail.
pub const TABLE_CAPACITY_FAMILY: &str = "table-bloat";

pub fn table_capacity_family() -> CheckId {
    CheckId::parse(TABLE_CAPACITY_FAMILY).expect("declared table capacity finding family")
}

/// A range-partitioned table whose last partition ends within a week, or ended within one, with no DEFAULT or MAXVALUE
/// partition to catch what comes after.
#[derive(Clone, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ExpiringPartition {
    pub parent: String,
    pub parts: usize,
    pub last_part: String,
    pub bound_literal: String,
    pub days_remaining: f64,
    pub severity: Severity,
}

pub fn expiring_partitions(
    parents: impl IntoIterator<Item = (String, Vec<(String, String)>)>,
    now_epoch: f64,
    parse_bound: impl Fn(&str) -> Option<(String, f64)>,
) -> Vec<ExpiringPartition> {
    parents
        .into_iter()
        .filter_map(|(parent, parts)| {
            let mut parsed = Vec::with_capacity(parts.len());
            for (part_name, bound) in &parts {
                if bound.eq_ignore_ascii_case("default") || bound.to_ascii_uppercase().contains("MAXVALUE") {
                    return None;
                }
                let (literal, epoch) = parse_bound(bound)?;
                parsed.push((part_name.as_str(), literal, epoch));
            }
            let (last_part, bound_literal, max_epoch) = parsed.into_iter().max_by(|a, b| a.2.total_cmp(&b.2))?;
            let days_remaining = (max_epoch - now_epoch) / 86_400.0;
            if !(-7.0..=7.0).contains(&days_remaining) {
                return None;
            }
            Some(ExpiringPartition {
                last_part: last_part.to_string(),
                parts: parts.len(),
                parent,
                bound_literal,
                days_remaining,
                severity: if days_remaining <= 2.0 { Severity::High } else { Severity::Medium },
            })
        })
        .collect()
}

pub fn expiring_partition_words(e: &ExpiringPartition) -> Words {
    let parent = &e.parent;
    let parent_short = parent.rsplit('.').next().unwrap_or(parent);
    let last_part = &e.last_part;
    let bound_literal = &e.bound_literal;
    let bound_date = bound_literal.get(..10).unwrap_or(bound_literal);
    let (parts, days_remaining) = (e.parts, e.days_remaining);
    let mut words = Words::default();
    if days_remaining > 0.0 {
        words.title = t!(
            "check.table_bloat.partition.title.ends",
            parent = parent_short,
            part = last_part,
            date = bound_date,
            days = format::days(days_remaining)
        );
        words.impact_label = t!("check.table_bloat.partition.impact.ends", days = format::days(days_remaining));
    } else {
        words.title =
            t!("check.table_bloat.partition.title.ended", parent = parent_short, part = last_part, date = bound_date);
        words.impact_label = t!("check.table_bloat.partition.impact.ended", date = bound_date);
    }
    words.summary =
        t!("check.table_bloat.partition.summary", parent = parent, n = parts, part = last_part, bound = bound_literal);
    words.metric_labels =
        vec![t!("check.table_bloat.partition.metric.partitions"), t!("check.table_bloat.partition.metric.days")];
    words.fix = Some(Fix {
        summary: t!("check.table_bloat.partition.fix", parent = parent, bound = bound_literal),
        sql: None,
        cost: Some(t!("check.table_bloat.partition.fix_cost")),
    });
    words.verify = vec![t!("check.table_bloat.partition.verify", parent = parent)];
    words
}
