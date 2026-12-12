use super::*;

pub const UPKEEP_A_DAY: f64 = 100_000.0;

pub fn unread_subject_key(schema: &str, table: &str) -> String {
    format!("{schema}.{table}")
}

pub(super) fn declaration(id: culprit_model::CheckId) -> CheckDecl {
    let mut declaration = CheckDecl::new(id, Category::Indexes);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().index_usage_or_filtered);
    declaration.capabilities = &[Capability::IndexUsage];
    declaration.requires = &[
        culprit_check_kit::evidence::Requirement::Observed(super::has_index_catalog),
        culprit_check_kit::evidence::Requirement::Observed(super::has_index_history),
    ];
    declaration.index_advice = Some(culprit_model::finding::IndexAdviceRole::Cleanup);
    declaration
}

pub struct UnreadIndexes<'s> {
    period: CounterPeriod,
    taken_at: &'s str,
    cleanup: Vec<IndexCleanup>,
    table_kind: Option<&'s str>,
    profile: &'static culprit_model::Profile,
    server: culprit_model::ServerPolicyInput<'s>,
    schema: &'s str,
    table: &'s str,
    indexes: Vec<&'s IndexStat>,
    size: f64,
    /// The writes that maintained them since the counters started.
    writes: Option<f64>,
    /// SQL Server counts the writes that maintained each index (`user_updates`), not the table's: the number is the
    /// index's own. MySQL's per-index count is the table's writes, and PostgreSQL keeps only the table's.
    index_counted: bool,
    /// The youngest index, where it may be younger than the counters: its age in days, and the latest it may have been
    /// created. It has gone unread only since then.
    youngest: Option<(f64, &'s str)>,
    /// The days they have surely gone unread.
    days: Option<f64>,
    /// Those that lead with a foreign key's columns, with the key.
    foreign_keys: Vec<(&'s IndexStat, &'s ForeignKey)>,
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
    decision.metrics.push(IndexMetric::said(key!("common.metric.size"), u.size, Unit::Bytes));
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

pub(super) fn word_unread(u: &UnreadIndexes<'_>) -> Words {
    let (schema, table) = (u.schema, u.table);
    let table_name = format!("{schema}.{table}");
    let mut words = Words::default();
    let n = u.indexes.len();
    let since = match u.youngest {
        Some((age, created)) => t!(
            "check.unused_index.since_created",
            days = age.round().to_string(),
            date = format::friendly_date(created, u.taken_at),
            n = n
        ),
        None => u.period.say(),
    };
    words.title = match u.indexes.as_slice() {
        [one] => t!("check.unused_index.title.one", index = &one.name, table = table),
        many => t!("check.unused_index.title.many", count = many.len().to_string(), table = table),
    };
    let indexes = format::list(&u.indexes.iter().map(|i| i.name.clone()).collect::<Vec<_>>());
    let size = format::bytes(u.size);
    words.summary = match u.writes {
        // Nothing written either: the cost is the space, not the upkeep.
        Some(0.0) => [
            if u.index_counted {
                t!("check.unused_index.summary.unwritten_index", indexes = &indexes, since = &since, n = n)
            } else {
                t!(
                    "check.unused_index.summary.unwritten_table",
                    indexes = &indexes,
                    since = &since,
                    table = &table_name
                )
            },
            t!("check.unused_index.summary.space", size = &size, n = n),
        ],
        writes => [
            match writes {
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
            },
            t!("check.unused_index.summary.upkeep", size = &size, n = n),
        ],
    }
    .join(" ");
    set_label(&mut words, t!("check.unused_index.impact", size = &size));
    words.fix = Some(Fix {
        summary: u.profile.unused_index_advice(u.server, u.table_kind),
        sql: Some(u.cleanup.iter().map(|action| action.sql.as_str()).collect::<Vec<_>>().join("\n")),
        cost: Some(t!("check.unused_index.fix_cost", size = &size, table = &table_name)),
    });
    words.verify = vec![t!("check.unused_index.verify.unread")];
    words.caveats.push(t!("check.unused_index.caveat.restarts"));
    words.caveats.push(t!("check.unused_index.caveat.replicas"));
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
    if let Some(defs) = definitions(&u.indexes) {
        words.caveats.push(t!("check.unused_index.caveat.definitions", definitions = defs));
    }
    words
}

pub(super) fn cases<'a>(
    base: &'a SnapshotBase,
    profile: &'static culprit_model::Profile,
    facts: &CatalogFacts<'_>,
    rows: &[SearchIndex<'_>],
    redundant: &[(usize, usize)],
    cleanup: impl Fn(&IndexStat) -> IndexCleanup,
) -> Vec<Decision<IndexCase<UnreadIndexes<'a>>>> {
    let fields = base.fields();
    let since = fields.taken_at.as_str();
    let backer = |i: usize| backs_foreign_key(&fields.foreign_keys, &fields.indexes[i], facts.layouts[i]);
    let unused = catalog::unused(rows, facts.usage, since, redundant, |i| {
        profile.foreign_key_requires_backing_index() && backer(i).is_some()
    });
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
    groups
        .into_iter()
        .map(|(schema, table, group)| {
            let row = base.table(schema, table);
            let indexes: Vec<_> = group.iter().map(|i| &fields.indexes[*i]).collect();
            let size: f64 = indexes.iter().filter_map(|row| row.size_bytes).sum();
            let writes = indexes.iter().filter_map(|row| row.writes).reduce(f64::max).or_else(|| {
                let row = row?;
                Some(row.inserts? + row.updates.unwrap_or(0.0) + row.deletes.unwrap_or(0.0))
            });
            let index_counted = profile.counts_per_index_writes() && indexes.iter().any(|row| row.writes.is_some());
            let youngest = group
                .iter()
                .filter_map(|i| Some((rows[*i].age_days(since)?, fields.indexes[*i].created_at_latest.as_deref()?)))
                .filter(|(age, _)| facts.usage.watched_days.is_none_or(|days| *age < days))
                .min_by(|a, b| a.0.total_cmp(&b.0));
            let days = youngest.map(|(age, _)| age).or(facts.usage.watched_days);
            let writes_a_day = writes.zip(facts.rate_days).map(|(count, rate_days)| count / rate_days);
            let severity =
                if size >= 1024.0 * 1024.0 * 1024.0 || writes_a_day.is_some_and(|count| count >= UPKEEP_A_DAY) {
                    Severity::Medium
                } else {
                    Severity::Low
                };
            let foreign_keys = group.iter().filter_map(|i| Some((&fields.indexes[*i], backer(*i)?))).collect();
            let value = UnreadIndexes {
                period: facts.period,
                taken_at: since,
                cleanup: indexes.iter().map(|i| cleanup(i)).collect(),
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
                days,
                foreign_keys,
                severity,
                score: severity_score(severity) + (size / (1024.0 * 1024.0 * 1024.0)).min(10.0),
                confidence: match days {
                    Some(days) if days >= 30.0 => Confidence::High,
                    Some(days) if days >= 7.0 => Confidence::Medium,
                    _ => Confidence::Low,
                },
            };
            unread_decision(&value).finish(value)
        })
        .collect()
}
