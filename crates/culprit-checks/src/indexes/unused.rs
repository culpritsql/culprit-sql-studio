use super::*;
use culprit_check_kit::evidence::requirements::Requirement;
use culprit_model::{
    SourceState,
    coverage::{source_outcome, sources},
};

pub const UPKEEP_A_DAY: f64 = 100_000.0;

pub fn unread_subject_key(schema: &str, table: &str) -> String {
    format!("{schema}.{table}")
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::UnusedIndex,
        Category::Indexes,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::IndexCatalog, Requirement::UnreadIndexes, Requirement::UnreadIndexSizes],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.unused_index.info.title"),
            description: culprit_model::t!("check.unused_index.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.capabilities = &[Capability::IndexUsage];
    declaration.index_advice = Some(culprit_model::finding::IndexAdviceRole::Cleanup);
    declaration
});

pub struct UnreadIndexes<'s> {
    usage: Usage,
    period: CounterPeriod,
    taken_at: &'s str,
    cleanup: Vec<IndexCleanup>,
    table_kind: Option<&'s str>,
    profile: &'static culprit_model::Profile,
    server: culprit_model::ServerPolicyInput<'s>,
    schema: &'s str,
    table: &'s str,
    indexes: Vec<&'s IndexStat>,
    /// Of all of them together. None if nobody knows it.
    size: Option<f64>,
    /// The writes that maintained them since the counters started.
    writes: Option<f64>,
    /// SQL Server counts the writes that maintained each index (`user_updates`), not the table's: the number is the
    /// index's own. MySQL's per-index count is the table's writes, and PostgreSQL keeps only the table's.
    index_counted: bool,
    /// The youngest index, where it may be younger than the counters: its age in days, and the latest it may have been
    /// created. It has gone unread only since then.
    youngest: Option<(f64, &'s str)>,
    /// The days that a collector counted for all of them, over the restarts of the counters.
    added_up: Option<f64>,
    /// The days they have surely gone unread.
    days: Option<f64>,
    /// Those that lead with a foreign key's columns, with the key.
    foreign_keys: Vec<(&'s IndexStat, &'s ForeignKey)>,
    /// Not every foreign key was read, so an index can support one that isn't among them.
    keys_missing: bool,
    severity: Severity,
    score: f64,
    confidence: Confidence,
}

fn unread_decision(u: &UnreadIndexes<'_>) -> IndexDecision {
    let (schema, table) = (u.schema, u.table);
    let table_name = unread_subject_key(schema, table);
    let mut decision = IndexDecision::new(&table_name, subject(SubjectKind::Table, &table_name));
    decision.facts.catalog_refs.push(CatalogObjectRef::Table { schema: schema.to_owned(), table: table.to_owned() });
    for i in &u.indexes {
        decision.facts.catalog_refs.push(CatalogObjectRef::Index {
            schema: i.schema.clone(),
            table: i.table.clone(),
            index: i.name.clone(),
        });
    }
    for (_, fk) in &u.foreign_keys {
        decision.facts.catalog_refs.push(CatalogObjectRef::ForeignKey {
            schema: fk.schema.clone(),
            table: fk.table.clone(),
            name: fk.name.clone(),
        });
    }
    decision.severity = u.severity;
    decision.confidence = u.confidence;
    decision.evidence.impact.score = ScoreBasis::Explicit(u.score);
    decision.metrics.extend(IndexMetric::size(u.size));
    if let Some(w) = u.writes {
        let label = if u.index_counted {
            message!("check.unused_index.metric.index_writes")
        } else {
            message!("check.unused_index.metric.table_writes")
        };
        decision.metrics.push(IndexMetric::unkeyed(label, w, Unit::Count));
    }
    if let Some(d) = u.days {
        decision.metrics.push(IndexMetric::said(key!("common.metric.counting_for"), d, Unit::Days));
    }
    decision.facts.fix_kind = shared_cleanup_role(u.cleanup.iter());
    decision
}

pub(super) fn word_unread(u: &UnreadIndexes<'_>, profile: &culprit_model::Profile) -> Words {
    let (schema, table) = (u.schema, u.table);
    let table_name = format!("{schema}.{table}");
    let mut words = Words::default();
    let n = u.indexes.len();
    let since = u.usage.say(&match (u.added_up, &u.youngest) {
        (Some(days), _) => t!("check.unused_index.since_counted", days = format::digits(days.floor().to_string())),
        (None, Some((age, created))) => t!(
            "check.unused_index.since_created",
            days = culprit_model::format::digits(age.round().to_string()),
            date = format::friendly_date(created, u.taken_at),
            n = n
        ),
        (None, None) => u.period.say(),
    });
    let everywhere = u.usage.counts_every_reader();
    words.title = match u.indexes.as_slice() {
        [one] if everywhere => t!("check.unused_index.title.one", index = &one.name, table = table),
        [one] => {
            t!("check.unused_index.title.one_counted", index = &one.name, table = table, scope = u.usage.place())
        }
        many if !everywhere => t!(
            "check.unused_index.title.many_counted",
            count = culprit_model::format::digits(many.len().to_string()),
            table = table,
            scope = u.usage.place()
        ),
        many => t!(
            "check.unused_index.title.many",
            count = culprit_model::format::digits(many.len().to_string()),
            table = table
        ),
    };
    let indexes = format::list(&u.indexes.iter().map(|i| i.name.clone()).collect::<Vec<_>>());
    let size = u.size.map(format::bytes);
    words.summary = match u.writes {
        // Nothing written either: the cost is the space, not the upkeep.
        Some(0.0) => [
            Some(if u.index_counted {
                t!("check.unused_index.summary.unwritten_index", indexes = &indexes, since = &since, n = n)
            } else {
                t!(
                    "check.unused_index.summary.unwritten_table",
                    indexes = &indexes,
                    since = &since,
                    table = &table_name
                )
            }),
            size.as_ref().map(|size| t!("check.unused_index.summary.space", size = size, n = n)),
        ],
        writes => [
            Some(match writes {
                Some(w) if u.index_counted => t!(
                    "check.unused_index.summary.unread_index_written",
                    indexes = &indexes,
                    since = &since,
                    writes = format::count(w),
                    n = n
                ),
                Some(w) => t!(
                    "check.unused_index.summary.unread_table_written",
                    indexes = &indexes,
                    since = &since,
                    table = &table_name,
                    writes = format::count(w)
                ),
                None => t!("check.unused_index.summary.unread", indexes = &indexes, since = &since),
            }),
            Some(match &size {
                Some(size) => t!("check.unused_index.summary.upkeep", size = size, n = n),
                None => t!("check.unused_index.summary.upkeep_unsized", n = n),
            }),
        ],
    }
    .into_iter()
    .flatten()
    .chain(u.usage.elsewhere(n))
    .collect::<Vec<_>>()
    .join(" ");
    let label = size.as_ref().map(|size| t!("check.unused_index.impact", size = size));
    set_label(&mut words, label.unwrap_or_else(|| t!("check.unused_index.impact.unsized", n = n)));
    words.fix = Some(Fix {
        summary: advise(&u.cleanup, u.profile.unused_index_advice(u.server, u.table_kind)),
        sql: cleanup_script(&u.cleanup, profile),
        cost: Some(match &size {
            Some(size) => t!("check.unused_index.fix_cost", size = size, table = &table_name),
            None => cheaper_writes(&table_name),
        }),
    });
    words.verify = vec![t!("check.unused_index.verify.unread")];
    words.caveats.push(t!("check.unused_index.caveat.restarts"));
    if u.added_up.is_some() {
        words.caveats.push(t!("check.unused_index.caveat.added_up"));
    }
    if !u.foreign_keys.is_empty() {
        let backers: Vec<String> = u
            .foreign_keys
            .iter()
            .map(|(i, fk)| t!("check.unused_index.caveat.backer", index = &i.name, foreign_key = &fk.name))
            .collect();
        words.caveats.push(t!(
            "check.unused_index.caveat.foreign_keys",
            backers = format::list(&backers),
            n = backers.len()
        ));
    }
    if u.keys_missing {
        words.caveats.push(t!("check.unused_index.caveat.foreign_keys_missing"));
    }
    if let Some(defs) = definitions(&u.indexes) {
        words.caveats.push(t!("check.unused_index.caveat.definitions", definitions = defs));
    }
    words
}

pub(super) fn cases<'a>(
    base: &'a SnapshotBase,
    profile: &'static culprit_model::Profile,
    reading: CounterWindow,
    catalog: &CatalogReview<'a>,
    cleanup: impl Fn(usize) -> IndexCleanup,
) -> Vec<Decision<IndexCase<UnreadIndexes<'a>>>> {
    let fields = base.fields();
    let since = fields.taken_at.as_str();
    let unused = catalog.unused();
    let keys_missing = source_outcome(&fields.sources, sources::FOREIGN_KEYS)
        .is_some_and(|read| matches!(read.state, SourceState::Partial | SourceState::Unavailable));
    let Ok(server) = profile.server_policy(&fields.server) else {
        return Vec::new();
    };
    let mut groups: Vec<(&str, &str, Vec<usize>)> = Vec::new();
    for i in unused {
        let row = &fields.indexes[i];
        match groups
            .iter_mut()
            .find(|(schema, table, _)| *schema == row.schema.as_str() && *table == row.table.as_str())
        {
            Some((_, _, group)) => group.push(i),
            None => groups.push((&row.schema, &row.table, vec![i])),
        }
    }
    let size_of = |group: &[usize]| group.iter().map(|&i| fields.indexes[i].size_bytes).sum::<Option<f64>>();
    let sized = |(_, _, group): &(&str, &str, Vec<usize>)| size_of(group);
    largest_first(groups, sized)
        .into_iter()
        .map(|(schema, table, group)| {
            let row = base.table(schema, table);
            let indexes: Vec<_> = group.iter().map(|i| &fields.indexes[*i]).collect();
            let size = size_of(&group);
            let known_size = size.unwrap_or(0.0);
            let added_up = indexes.iter().filter_map(|row| row.unread_days).reduce(f64::min);
            let writes = indexes
                .iter()
                .filter_map(|row| row.writes)
                .reduce(f64::max)
                .or_else(|| row.and_then(culprit_check_kit::index_findings::table_row_writes))
                // These were only counted since the last restart.
                .filter(|_| added_up.is_none());
            let index_counted = profile.counts_per_index_writes() && indexes.iter().any(|row| row.writes.is_some());
            let youngest = group
                .iter()
                .filter_map(|i| {
                    Some((
                        super::catalog::age_days(&fields.indexes[*i], since)?,
                        fields.indexes[*i].created_at_latest.as_deref()?,
                    ))
                })
                .filter(|(age, _)| catalog.usage.watched_days.is_none_or(|days| *age < days))
                .min_by(|a, b| a.0.total_cmp(&b.0));
            let days = added_up.or(youngest.map(|(age, _)| age)).or(catalog.usage.watched_days);
            // One that nobody can date may be younger than the counters.
            let is_dated =
                indexes.iter().all(|row| row.unread_days.is_some() || super::catalog::age_days(row, since).is_some());
            let writes_a_day =
                writes.zip(reading.of_table(row, since).days).map(|(count, rate_days)| count / rate_days);
            let everywhere = catalog.usage.counts_every_reader();
            let costly =
                known_size >= 1024.0 * 1024.0 * 1024.0 || writes_a_day.is_some_and(|count| count >= UPKEEP_A_DAY);
            // Another server may need them, whatever they cost.
            let severity = if everywhere && costly { Severity::Medium } else { Severity::Low };
            let foreign_keys =
                group.iter().filter_map(|i| Some((&fields.indexes[*i], catalog.backing_foreign_key(*i)?))).collect();
            let value = UnreadIndexes {
                usage: catalog.usage,
                period: reading.period,
                taken_at: since,
                cleanup: group.iter().copied().map(&cleanup).collect(),
                table_kind: row.and_then(|table| table.kind.as_deref()),
                profile,
                server,
                schema,
                table,
                indexes,
                size,
                writes,
                index_counted,
                youngest,
                added_up,
                days,
                foreign_keys,
                keys_missing,
                severity,
                score: severity_score(severity) + (known_size / (1024.0 * 1024.0 * 1024.0)).min(10.0),
                // A week of counting is what makes them unread; a month also covers a monthly job.
                confidence: match days {
                    _ if !everywhere => Confidence::Low,
                    Some(days) if days >= 30.0 && is_dated => Confidence::High,
                    _ => Confidence::Medium,
                },
            };
            unread_decision(&value).finish(value)
        })
        .collect()
}

#[cfg(test)]
mod tests;
