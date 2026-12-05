//! The `unindexed-fk` check: Foreign key columns with no index starting with them, which makes deletes on the parent and joins from the child slow.

use super::wording::{BetweenScans, CounterPeriod};
use super::*;
use crate::ForeignKey;
use crate::analysis::checks::indexes::diagnosis::share_words;
use crate::analysis::checks::indexes::diagnosis::{
    IndexCase, IndexDecision, IndexMetric, index_diagnosis, legacy_finding, set_label,
};
use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::plan_presentation::PlanInput;
use culprit_check_kit::Wording;
use culprit_check_kit::{Applicability, CheckDecl, Decision, ScoreBasis, Words};
use culprit_model::t;

pub fn unindexed_fk_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    declaration().info(roster.engines(), t!("check.unindexed_fk.info.title"), t!("check.unindexed_fk.info.description"))
}

check!(
    UnindexedFkCheck: unindexed_fk_info, select = roster,
    decide = unindexed_fk_cases, policy = plans,
    render = unindexed_fk_finding,
    case<'s> = UnindexedFk<'s>,
    evidence = &[Evidence::IndexCatalog, Evidence::ForeignKeys],
);

/// The unindexed-fk findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn unindexed_fk(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &crate::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::Check::run_in(
            &UnindexedFkCheck,
            snapshot,
            crate::EngineAccess::admitted(owner),
            crate::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// What the unindexed-fk check concludes about one subject.
pub enum UnindexedFk<'s> {
    /// A foreign key on a table large enough for a finding of its own, that no index serves.
    Key(Box<UnindexedKey<'s>>),
    /// Many foreign keys without an index, mostly on small tables: the habit, not the table.
    Pattern(UnindexedPattern<'s>),
    /// A foreign key whose column's type differs from its parent's.
    TypeMismatch(TypeMismatch<'s>),
    /// An indexed or key column that stores UUIDs as text.
    UuidText(UuidText<'s>),
}

fn unindexed_fk_cases<'s>(
    snapshot: &'s Snapshot,
    engine: crate::EngineAccess,
    plans: crate::CheckPlans<'_>,
) -> Vec<UnindexedFk<'s>> {
    let unindexed = unindexed_foreign_keys_in(snapshot, engine);
    let mut out: Vec<UnindexedFk> = unindexed
        .iter()
        .filter_map(|(fk, rows)| {
            rows.filter(|r| *r >= FK_OWN_FINDING_ROWS)
                .map(|r| UnindexedFk::Key(Box::new(unindexed_key(snapshot, fk, r, engine, plans))))
        })
        .collect();
    out.extend(unindexed_fk_pattern(snapshot, &unindexed, engine).map(UnindexedFk::Pattern));
    out.extend(fk_type_mismatches(snapshot, engine).into_iter().map(UnindexedFk::TypeMismatch));
    out.extend(uuid_text_indexed_columns(snapshot, engine).into_iter().map(UnindexedFk::UuidText));
    out
}

fn declaration() -> CheckDecl {
    let mut declaration =
        CheckDecl::new(culprit_model::CheckId::parse("unindexed-fk").expect("literal check id"), Category::Indexes);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().btree_duplicate_or_fk);
    declaration.capabilities = &[Capability::TableStats];
    declaration.requires = &[
        culprit_check_kit::evidence::Requirement::Observed(
            crate::analysis::checks::indexes::diagnosis::has_index_catalog,
        ),
        culprit_check_kit::evidence::Requirement::Observed(
            crate::analysis::checks::indexes::diagnosis::has_foreign_keys,
        ),
    ];
    declaration.refine_role = Some(crate::FindingRole::UnindexedForeignKey);
    declaration.explains_elapsed_time = Some(crate::ElapsedTimeExplanation::Direct);
    declaration
}

index_diagnosis!(
    UnindexedFkDiagnosis,
    UnindexedFk,
    declaration,
    unindexed_fk_cases,
    unindexed_fk_finding_decision,
    word_fk,
    plans_ddl
);

pub(crate) fn unindexed_fk_finding_id(key: &ForeignKey) -> Option<crate::FindingId> {
    let table = format!("{}.{}", key.schema, key.table);
    crate::FindingId::new(&declaration().id, &super::diagnosis::index_columns_subject_key(&table, &key.columns)).ok()
}

fn unindexed_fk_finding(snapshot: &Snapshot, case: UnindexedFk<'_>) -> Finding {
    legacy_finding(&declaration(), unindexed_fk_finding_decision(snapshot, case), |case| word_fk(case, None))
}

fn unindexed_fk_finding_decision<'s>(
    _snapshot: &'s Snapshot,
    case: UnindexedFk<'s>,
) -> Decision<IndexCase<UnindexedFk<'s>>> {
    match &case {
        UnindexedFk::Key(key) => unindexed_key_decision(key),
        UnindexedFk::Pattern(pattern) => pattern_decision(pattern),
        UnindexedFk::TypeMismatch(mismatch) => type_mismatch_finding_decision(mismatch),
        UnindexedFk::UuidText(uuid) => uuid_text_finding_decision(uuid),
    }
    .finish(case)
}

fn word_fk(case: &UnindexedFk<'_>, wording: Option<&Wording<'_>>) -> Words {
    match case {
        UnindexedFk::Key(key) => word_key(key, wording),
        UnindexedFk::Pattern(pattern) => word_pattern(pattern, wording),
        UnindexedFk::TypeMismatch(mismatch) => word_type_mismatch(mismatch),
        UnindexedFk::UuidText(uuid) => word_uuid_text(uuid),
    }
}

/// Whether an index can serve the foreign key: it leads with the key columns, isn't disabled, and covers every row the
/// check can match. A filtered (partial) index can't, unless its filter only leaves out rows whose key is NULL (those
/// never match a parent row): checking a parent delete has to find soft-deleted children too.
pub(crate) fn fk_is_indexed(snapshot: &Snapshot, fk: &crate::ForeignKey) -> bool {
    snapshot.indexes_on(&fk.schema, &fk.table).any(|i| {
        !i.is_disabled
            && leads_with(i, &fk.columns)
            && i.filter.as_deref().is_none_or(|f| only_excludes_null_keys(f, &fk.columns))
    })
}

pub(super) fn leads_with(i: &IndexStat, columns: &[String]) -> bool {
    let keys = i.key_names();
    keys.len() >= columns.len()
        && i.can_seek(columns)
        && lower_set(&keys[..columns.len()].iter().map(|s| s.to_string()).collect::<Vec<_>>()) == lower_set(columns)
}

/// `([customer_id] IS NOT NULL)`, `(a IS NOT NULL AND b IS NOT NULL)`: a filter whose every condition is one of the key
/// columns being NOT NULL.
pub(super) fn only_excludes_null_keys(filter: &str, columns: &[String]) -> bool {
    let plain: String = filter
        .chars()
        .filter(|c| !matches!(c, '[' | ']' | '"' | '`' | '(' | ')'))
        .collect::<String>()
        .to_ascii_lowercase();
    let words: Vec<&str> = plain.split_whitespace().collect();
    words.split(|w| *w == "and").all(|condition| match condition {
        [column, "is", "not", "null"] => {
            let name = column.rsplit('.').next().unwrap_or(column);
            columns.iter().any(|c| c.eq_ignore_ascii_case(name))
        }
        _ => false,
    })
}

/// Child tables smaller than this get no finding of their own: reading one in full is cheap today.
pub(crate) const FK_OWN_FINDING_ROWS: f64 = 10_000.0;

/// A child table this big, read in full for each parent row deleted this many times a day, is Medium: about half a
/// second a read of a million rows makes it a minute a day, Medium's amount of time.
const FK_MEDIUM_ROWS: f64 = 1_000_000.0;
const FK_MEDIUM_PARENT_DELETES_A_DAY: f64 = 100.0;

/// An index led by the key's columns that its filter keeps from serving the key.
pub(super) fn filtered_fk_index<'a>(snapshot: &'a Snapshot, fk: &'a crate::ForeignKey) -> Option<&'a IndexStat> {
    snapshot.indexes_on(&fk.schema, &fk.table).find(|i| {
        leads_with(i, &fk.columns) && i.filter.as_deref().is_some_and(|f| !only_excludes_null_keys(f, &fk.columns))
    })
}

/// Whether the database checks the key when a parent row is deleted or re-keyed. SQL Server's NOCHECK CONSTRAINT
/// switches a foreign key off entirely (`sys.foreign_keys.is_disabled`, read with the untrusted constraints): nothing
/// looks for child rows then, so nothing needs an index for it. A key that is only untrusted (added WITH NOCHECK) is
/// still checked on every delete.
pub(crate) fn fk_is_enforced(snapshot: &Snapshot, fk: &crate::ForeignKey) -> bool {
    !snapshot.constraints.iter().any(|c| {
        c.kind == crate::ConstraintKind::ForeignKey
            && c.disabled
            && c.name.eq_ignore_ascii_case(&fk.name)
            && c.schema.eq_ignore_ascii_case(&fk.schema)
            && c.table.eq_ignore_ascii_case(&fk.table)
    })
}

/// The foreign keys the database checks (see [`fk_is_enforced`]) that have columns.
pub(crate) fn enforced_foreign_keys(snapshot: &Snapshot) -> impl Iterator<Item = &crate::ForeignKey> {
    snapshot.foreign_keys.iter().filter(|fk| !fk.columns.is_empty() && fk_is_enforced(snapshot, fk))
}

/// Every foreign key no index can serve, with its child table's rows when known, largest first. A key repeated on the
/// same columns (a duplicate constraint), or whose columns lead another unindexed key on the same table (one index on
/// the longer key serves both), is listed once. A key the database doesn't check isn't listed.
/// Whether `q`'s captured plan shows no index serving `table` by `columns`: a step that reads the table in full looking
/// for rows by the key (its filter names a key column and keeps few of the rows it reads), or an index the engine
/// builds on those columns for itself on every run. The engine's own account, never the text alone; a statement without
/// a captured plan shows nothing. A full read that filters on something else, or on nothing (a report over every row,
/// the build side of a hash join), wouldn't use an index on the key. On SQLite, whose plans name no conditions, a
/// search through another index that isn't unique, by something other than the key, counts too when the statement
/// compares the key with a value: it reads every row that index finds and checks the key on each (`customer_id = ? AND
/// status = ?` searching an index on status).
pub(crate) fn plan_reads_whole(snapshot: &Snapshot, q: &QueryStat, table: &str, columns: &[String]) -> bool {
    plan_reads_whole_for(snapshot, q, check_query_plan(q, None), table, columns)
}

pub(crate) fn plan_reads_whole_in(
    snapshot: &Snapshot,
    q: &QueryStat,
    table: &str,
    columns: &[String],
    plans: crate::CheckPlans<'_>,
) -> bool {
    let plan = check_query_plan(q, Some(plans));
    plan_reads_whole_for(snapshot, q, plan, table, columns)
}

fn plan_reads_whole_for(
    snapshot: &Snapshot,
    q: &QueryStat,
    input: Option<PlanInput<'_>>,
    table: &str,
    columns: &[String],
) -> bool {
    let Some(input) = input else { return false };
    let plan = input.wire();
    let leaf = |name: &str| {
        name.rsplit('.')
            .next()
            .unwrap_or(name)
            .trim_matches(|c| matches!(c, '[' | ']' | '"' | '`'))
            .to_ascii_lowercase()
    };
    let table = leaf(table);
    // A key column as a whole word in `text`, and with `valued`, compared with a value (`customer_id" = ?`), not with
    // another column (a join's ON).
    let names = |text: &str, valued: bool| {
        let text = text.to_ascii_lowercase();
        columns.iter().any(|c| {
            let c = c.to_ascii_lowercase();
            text.match_indices(&c).any(|(at, _)| {
                let word = |ch: Option<char>| ch.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
                let rest = &text[at + c.len()..];
                if word(text[..at].chars().last()) || word(rest.chars().next()) {
                    return false;
                }
                !valued || {
                    let rest = rest.trim_start_matches(['"', '`', ']']).trim_start();
                    rest.strip_prefix('=').is_some_and(|v| {
                        v.trim_start()
                            .starts_with(|ch: char| matches!(ch, '?' | '$' | '\'' | ':' | '@') || ch.is_ascii_digit())
                    }) || rest.starts_with("in (")
                }
            })
        })
    };
    // SQLite's plans name no conditions: there the statement says what it looks the rows up by.
    let view = input.admitted_view();
    let omits_filter_predicates = view.policy().plan_omits_filter_predicates();
    let by_key = |n: &crate::PlanNode| {
        let names_key = if omits_filter_predicates {
            names(&q.text, true)
        } else {
            [n.predicate.as_deref(), n.seek_predicate.as_deref()].into_iter().flatten().any(|f| names(f, false))
        };
        names_key && n.kept_share().is_none_or(|k| k <= crate::plan::INDEX_KEEPS_AT_MOST)
    };
    // An index of the table's in the catalog that holds a key value more than once: a search through it can find many
    // rows. The rowid and primary key (SQLite's plan names them so) find one.
    let not_unique = |index: &str| {
        snapshot
            .indexes
            .iter()
            .find(|i| leaf(&i.table) == table && i.name.eq_ignore_ascii_case(index))
            .is_some_and(|i| !i.is_unique && !i.is_primary_key)
    };
    let searches_past_key = |n: &crate::PlanNode| {
        omits_filter_predicates
            && n.kind == NodeKind::Seek
            && n.names.index.as_ref().is_some_and(|name| not_unique(name.as_str()))
            && !n.seek_predicate.as_deref().is_some_and(|s| names(s, false))
            && names(&q.text, true)
    };
    plan.nodes().iter().any(|n| {
        n.names.relation.as_ref().is_some_and(|relation| {
            relation.relation.as_str().eq_ignore_ascii_case(&table)
                && relation.catalog.as_ref().is_none_or(|catalog| catalog.as_str() == snapshot.server.database)
        }) && ((n.kind == NodeKind::Scan && by_key(n)) || searches_past_key(n))
    }) || culprit_plans::insights::engine_built_indexes(plan).iter().any(|b| {
        leaf(&b.table) == table
            && b.keys.len() >= columns.len()
            && b.keys.iter().zip(columns).all(|(k, c)| k.eq_ignore_ascii_case(c))
    })
}

pub(crate) fn unindexed_foreign_keys_in(
    snapshot: &Snapshot,
    access: crate::EngineAccess,
) -> Vec<(&ForeignKey, Option<f64>)> {
    // Absence needs the catalog of the key's own table: a source that failed, or (on YugabyteDB) one of its indexes
    // without sharding metadata, leaves the key unjudged.
    unindexed_foreign_keys_with(snapshot, |fk| {
        crate::analysis::evidence::index_catalog_for_table_in(snapshot, &fk.schema, &fk.table, access).is_none()
    })
}

fn unindexed_foreign_keys_with(
    snapshot: &Snapshot,
    catalog_known: impl Fn(&crate::ForeignKey) -> bool,
) -> Vec<(&crate::ForeignKey, Option<f64>)> {
    let keys = |fk: &crate::ForeignKey| fk.columns.iter().map(|c| c.to_ascii_lowercase()).collect::<Vec<_>>();
    let same_table = |a: &crate::ForeignKey, b: &crate::ForeignKey| {
        a.schema.eq_ignore_ascii_case(&b.schema) && a.table.eq_ignore_ascii_case(&b.table)
    };
    // A foreign key on a partition is the partitioned table's key, copied: judged once, at the parent.
    let is_partition =
        |fk: &crate::ForeignKey| snapshot.table(&fk.schema, &fk.table).is_some_and(|t| t.partition_of.is_some());
    let candidates: Vec<&crate::ForeignKey> = enforced_foreign_keys(snapshot)
        .filter(|fk| !fk_is_indexed(snapshot, fk) && !is_partition(fk) && catalog_known(fk))
        .collect();
    let mut out: Vec<(&crate::ForeignKey, Option<f64>)> = Vec::new();
    for fk in &candidates {
        let (mine, longer) = (keys(fk), |o: &&crate::ForeignKey| {
            let theirs = keys(o);
            same_table(fk, o) && theirs.len() > fk.columns.len() && theirs.starts_with(&keys(fk))
        });
        if candidates.iter().any(longer) || out.iter().any(|(o, _)| same_table(fk, o) && keys(o) == mine) {
            continue;
        }
        out.push((fk, snapshot.table(&fk.schema, &fk.table).and_then(|t| t.rows)));
    }
    out.sort_by(|a, b| {
        b.1.unwrap_or(-1.0)
            .total_cmp(&a.1.unwrap_or(-1.0))
            .then_with(|| (&a.0.schema, &a.0.table, &a.0.name).cmp(&(&b.0.schema, &b.0.table, &b.0.name)))
    });
    out
}

/// Canonical type family for comparing a foreign key's child column against its referenced parent column.
/// Width-only string differences (`varchar(50)` vs `varchar(100)`) and engine aliases (`int4` vs `integer` vs
/// `serial`, `int(11)` vs `int`) map to the same canonical family so only genuine cross-type mismatches (`int` vs
/// `bigint`, `int unsigned` vs `int`, `varchar` vs `nvarchar`, `text` vs `integer`) are reported.
fn canonical_fk_type(profile: &crate::Profile, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(affinity) = profile.fk_type_affinity(&lower) {
        return Some(affinity.into());
    }
    let mut stripped = String::with_capacity(lower.len());
    let mut depth = 0usize;
    for ch in lower.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => stripped.push(ch),
            _ => {}
        }
    }
    let mut unsigned = false;
    let mut collation: Option<String> = None;
    let mut charset: Option<String> = None;
    let raw_words: Vec<&str> = stripped.split_whitespace().collect();
    let mut words = Vec::with_capacity(raw_words.len());
    let mut i = 0;
    while i < raw_words.len() {
        match raw_words[i] {
            "unsigned" => {
                unsigned = true;
                i += 1;
            }
            "signed" | "zerofill" => {
                i += 1;
            }
            "collate" if i + 1 < raw_words.len() => {
                collation = Some(raw_words[i + 1].to_string());
                i += 2;
            }
            "character" if raw_words.get(i + 1) == Some(&"set") && i + 2 < raw_words.len() => {
                charset = Some(raw_words[i + 2].to_string());
                i += 3;
            }
            "charset" if i + 1 < raw_words.len() => {
                charset = Some(raw_words[i + 1].to_string());
                i += 2;
            }
            other => {
                words.push(other);
                i += 1;
            }
        }
    }
    let base = words.join(" ");
    if base.is_empty() {
        return None;
    }
    let family = match base.as_str() {
        "int1" | "tinyint" => "tinyint",
        "int2" | "smallint" | "smallserial" | "serial2" => "smallint",
        "int3" | "mediumint" => "mediumint",
        "int" | "integer" | "int4" | "serial" | "serial4" => "int",
        "int8" | "bigint" | "bigserial" | "serial8" => "bigint",
        "dec" | "decimal" | "numeric" => "numeric",
        "float4" | "real" => "real",
        "float8" | "double precision" | "double" | "float" => "float",
        "bool" | "boolean" => "boolean",
        "character varying" | "varchar" | "character" | "char" | "bpchar" | "text" | "citext"
            if profile.character_types_share_fk_text_family() =>
        {
            "text"
        }
        "varchar" | "char" | "text" => "varchar",
        "nvarchar" | "nchar" | "ntext" | "national character varying" | "national character" => "nvarchar",
        "varbinary" | "binary" | "image" => "varbinary",
        "timestamp with time zone" | "timestamptz" => "timestamptz",
        "timestamp without time zone" | "timestamp" => "timestamp",
        other => other,
    };
    let mut out = if unsigned { format!("{family} unsigned") } else { family.to_string() };
    if let Some(cs) = charset {
        out.push_str(&format!(" charset {cs}"));
    }
    if let Some(coll) = collation {
        out.push_str(&format!(" collate {coll}"));
    }
    Some(out)
}

/// A foreign key column whose type differs from the parent column's it references.
pub struct TypeMismatch<'s> {
    fk: &'s ForeignKey,
    child: &'s crate::ColumnInfo,
    parent: &'s crate::ColumnInfo,
}

/// Foreign keys whose child and parent columns have incompatible data types (`int` vs `bigint`, `int unsigned` vs
/// `int`, `varchar` vs `nvarchar`).
fn fk_type_mismatches(snapshot: &Snapshot, engine: crate::EngineAccess) -> Vec<TypeMismatch<'_>> {
    if crate::analysis::evidence::index_catalog_in(snapshot, engine).is_some() || snapshot.columns.is_empty() {
        return Vec::new();
    }
    let profile = engine.profile();
    let is_partition =
        |fk: &ForeignKey| snapshot.table(&fk.schema, &fk.table).is_some_and(|t| t.partition_of.is_some());
    let find_col = |schema: &str, table: &str, col: &str| {
        snapshot.columns.iter().find(|c| {
            c.schema.eq_ignore_ascii_case(schema)
                && c.table.eq_ignore_ascii_case(table)
                && c.name.eq_ignore_ascii_case(col)
        })
    };
    let mut out: Vec<TypeMismatch> = Vec::new();
    for fk in enforced_foreign_keys(snapshot).filter(|fk| !is_partition(fk)) {
        for (c_name, p_name) in fk.columns.iter().zip(&fk.ref_columns) {
            let (Some(c_col), Some(p_col)) =
                (find_col(&fk.schema, &fk.table, c_name), find_col(&fk.ref_schema, &fk.ref_table, p_name))
            else {
                continue;
            };
            let (Some(c_canon), Some(p_canon)) =
                (canonical_fk_type(profile, &c_col.data_type), canonical_fk_type(profile, &p_col.data_type))
            else {
                continue;
            };
            if c_canon == p_canon {
                continue;
            }
            // One finding a child column, whichever keys it is in.
            if out.iter().any(|m| m.fk.schema == fk.schema && m.fk.table == fk.table && m.child.name == c_col.name) {
                continue;
            }
            out.push(TypeMismatch { fk, child: c_col, parent: p_col });
        }
    }
    out
}

fn type_mismatch_finding_decision(m: &TypeMismatch<'_>) -> IndexDecision {
    let (fk, c_col, p_col) = (m.fk, m.child, m.parent);
    let child = format!("{}.{}", fk.schema, fk.table);
    let id_key = format!("type-mismatch:{child}({})", c_col.name);
    let mut decision = IndexDecision::new(&id_key, subject(SubjectKind::Table, &child));
    decision.facts.catalog_refs = vec![
        crate::CatalogObjectRef::Table { schema: fk.schema.clone(), table: fk.table.clone() },
        crate::CatalogObjectRef::ForeignKey {
            schema: fk.schema.clone(),
            table: fk.table.clone(),
            name: fk.name.clone(),
        },
        crate::CatalogObjectRef::Column {
            schema: c_col.schema.clone(),
            table: c_col.table.clone(),
            column: c_col.name.clone(),
        },
        crate::CatalogObjectRef::Table { schema: fk.ref_schema.clone(), table: fk.ref_table.clone() },
        crate::CatalogObjectRef::Column {
            schema: p_col.schema.clone(),
            table: p_col.table.clone(),
            column: p_col.name.clone(),
        },
    ];
    decision.confidence = Confidence::High;
    decision.metrics.push(IndexMetric::said_text(
        crate::key!("check.unindexed_fk.metric.child_column"),
        format!("{}.{} ({})", fk.table, c_col.name, c_col.data_type),
    ));
    decision.metrics.push(IndexMetric::said_text(
        crate::key!("check.unindexed_fk.metric.parent_column"),
        format!("{}.{} ({})", fk.ref_table, p_col.name, p_col.data_type),
    ));
    decision
        .metrics
        .push(IndexMetric::said_text(crate::key!("check.unindexed_fk.metric.foreign_key"), fk.name.clone()));
    decision
}

fn word_type_mismatch(m: &TypeMismatch<'_>) -> Words {
    let (fk, c_col, p_col) = (m.fk, m.child, m.parent);
    let child = format!("{}.{}", fk.schema, fk.table);
    let parent = format!("{}.{}", fk.ref_schema, fk.ref_table);
    let mut words = Words {
        title: t!(
            "check.unindexed_fk.title.type_mismatch",
            table = &fk.table,
            column = &c_col.name,
            column_type = &c_col.data_type,
            parent_table = &fk.ref_table,
            parent_column = &p_col.name,
            parent_type = &p_col.data_type,
            foreign_key = &fk.name
        ),
        ..Words::default()
    };
    words.summary = [
        t!(
            "check.unindexed_fk.summary.type_mismatch",
            foreign_key = &fk.name,
            child = &child,
            column = &c_col.name,
            column_type = &c_col.data_type,
            parent = &parent,
            parent_column = &p_col.name,
            parent_type = &p_col.data_type
        ),
        t!("check.unindexed_fk.summary.type_mismatch_cost"),
    ]
    .join(" ");
    set_label(
        &mut words,
        t!("check.unindexed_fk.impact.type_mismatch", column_type = &c_col.data_type, parent_type = &p_col.data_type),
    );
    words.fix = Some(Fix {
        summary: t!(
            "check.unindexed_fk.fix.type_mismatch",
            child = &child,
            column = &c_col.name,
            parent = &parent,
            parent_column = &p_col.name
        ),
        sql: None,
        cost: Some(t!("check.unindexed_fk.fix_cost.type_mismatch")),
    });
    words.verify = vec![t!(
        "check.unindexed_fk.verify.type_mismatch",
        table = &fk.table,
        column = &c_col.name,
        parent_table = &fk.ref_table,
        parent_column = &p_col.name
    )];
    words
}

/// An indexed or foreign-key column of a large table that stores UUIDs as text.
pub struct UuidText<'s> {
    table: &'s crate::TableStat,
    column: &'s crate::ColumnInfo,
    rows: f64,
    /// The engine's own 16-byte type for them.
    native: crate::engines::UuidStorage,
}

/// Indexed or foreign-key columns on large tables (`>= 100k` rows) that store UUIDs/GUIDs in character/text types
/// (`varchar(36)`, `char(36)`, `text`) instead of the engine's native 16-byte representation (`uuid`,
/// `uniqueidentifier`, `binary(16)`).
fn uuid_text_indexed_columns(snapshot: &Snapshot, engine: crate::EngineAccess) -> Vec<UuidText<'_>> {
    let profile = engine.profile();
    if !profile.enforces_integer_column_bounds()
        || crate::analysis::evidence::index_catalog_in(snapshot, engine).is_some()
        || snapshot.columns.is_empty()
    {
        return Vec::new();
    }
    let Some(native) = profile.uuid_storage() else { return Vec::new() };
    let mut out = Vec::new();
    for table in &snapshot.tables {
        if table.partition_of.is_some() {
            continue;
        }
        let Some(rows) = table.rows.filter(|r| *r >= 100_000.0) else {
            continue;
        };
        let is_indexed_or_fk = |col_name: &str| {
            snapshot
                .indexes_on(&table.schema, &table.name)
                .any(|idx| idx.key_names().iter().any(|k| k.eq_ignore_ascii_case(col_name)))
                || snapshot.foreign_keys.iter().any(|fk| {
                    fk.schema.eq_ignore_ascii_case(&table.schema)
                        && fk.table.eq_ignore_ascii_case(&table.name)
                        && fk.columns.iter().any(|c| c.eq_ignore_ascii_case(col_name))
                })
        };
        for column in snapshot.columns.iter().filter(|c| {
            c.schema.eq_ignore_ascii_case(&table.schema)
                && c.table.eq_ignore_ascii_case(&table.name)
                && is_uuid_text_column(c)
                && is_indexed_or_fk(&c.name)
        }) {
            out.push(UuidText { table, column, rows, native });
        }
    }
    out
}

fn uuid_text_finding_decision(u: &UuidText<'_>) -> IndexDecision {
    let (table, col, rows) = (u.table, u.column, u.rows);
    let native_type = u.native.data_type;
    let qual = table.qualified();
    let id_key = format!("uuid-text:{qual}({})", col.name);
    let mut decision = IndexDecision::new(&id_key, subject(SubjectKind::Table, &qual));
    decision.facts.catalog_refs = vec![
        crate::CatalogObjectRef::Table { schema: table.schema.clone(), table: table.name.clone() },
        crate::CatalogObjectRef::Column {
            schema: col.schema.clone(),
            table: col.table.clone(),
            column: col.name.clone(),
        },
    ];
    decision.confidence = Confidence::High;
    decision.metrics.push(IndexMetric::said(crate::key!("common.metric.rows_in_table"), rows, Unit::Rows));
    decision.metrics.push(IndexMetric::said_text(
        crate::key!("check.unindexed_fk.metric.column"),
        format!("{}.{} ({})", table.name, col.name, col.data_type),
    ));
    decision.metrics.push(IndexMetric::said_text(
        crate::key!("check.unindexed_fk.metric.recommended_type"),
        native_type.to_string(),
    ));
    decision
}

fn word_uuid_text(u: &UuidText<'_>) -> Words {
    let (table, col, rows) = (u.table, u.column, u.rows);
    let native_type = u.native.data_type;
    let qual = table.qualified();
    let mut words = Words::default();
    set_label(
        &mut words,
        t!("check.unindexed_fk.impact.uuid_text", column_type = &col.data_type, native = native_type),
    );
    words.title = t!(
        "check.unindexed_fk.title.uuid_text",
        table = &table.name,
        column = &col.name,
        column_type = &col.data_type,
        native = native_type,
        rows = format::count(rows)
    );
    words.summary = [
        t!(
            "check.unindexed_fk.summary.uuid_text",
            table = &qual,
            column = &col.name,
            rows = format::count(rows),
            column_type = &col.data_type
        ),
        t!("check.unindexed_fk.summary.uuid_text_cost", engine = u.native.cost_context),
    ]
    .join(" ");
    words.fix = Some(Fix {
        summary: t!(
            "check.unindexed_fk.fix.uuid_text",
            table = &qual,
            column = &col.name,
            column_type = &col.data_type,
            native = native_type
        ),
        sql: None,
        cost: Some(t!("check.unindexed_fk.fix_cost.uuid_text")),
    });
    words.verify =
        vec![t!("check.unindexed_fk.verify.uuid_text", table = &qual, column = &col.name, native = native_type)];
    words
}

fn is_uuid_text_column(col: &crate::ColumnInfo) -> bool {
    let dt = col.data_type.trim().to_ascii_lowercase();
    let name = col.name.trim().to_ascii_lowercase();
    let named_uuid = name == "uuid" || name.ends_with("_uuid") || name == "guid" || name.ends_with("_guid");
    let default_uuid = col.default.as_deref().is_some_and(|d| {
        let lower = d.to_ascii_lowercase();
        lower.contains("uuid") || lower.contains("newid")
    });
    let is_char_36 = matches!(
        dt.as_str(),
        "char(36)" | "varchar(36)" | "character(36)" | "character varying(36)" | "nchar(36)" | "nvarchar(36)"
    );
    let is_unbounded_or_wide_text = matches!(dt.as_str(), "text" | "varchar" | "character varying" | "nvarchar");
    (is_char_36 && (named_uuid || default_uuid)) || (is_unbounded_or_wide_text && named_uuid)
}

/// A foreign key no index serves, on a table large enough for a finding of its own, and what its finding concludes.
pub struct UnindexedKey<'s> {
    period: CounterPeriod,
    between_scans: BetweenScans,
    create_index: NewIndexAdvice<'s>,
    profile: &'static crate::Profile,
    deletes_per_day: bool,
    fk: &'s ForeignKey,
    rows: f64,
    /// The parent's deletes, each a full read of this table, where they come to an amount ([`FK_MEDIUM_PARENT_DELETES_A_DAY`]
    /// a day), and the days the counters cover.
    deletes: Option<(f64, f64)>,
    /// PostgreSQL: the parent's updates that weren't HOT, and the share that were.
    parent_cold: Option<(f64, f64)>,
    /// The statements the plans show reading this table by the key without an index, and their share of database time.
    slowed: Vec<&'s QueryStat>,
    impact: Option<QueryImpact>,
    /// The statements listed with it: those slowed, otherwise those that use the key.
    listed: Vec<&'s QueryStat>,
    /// The parent deleted nothing over a week of counters: the index would mostly serve joins.
    quiet_parent: Option<QuietParent<'s>>,
    /// The parent's rows, where so few that each key matches a large share of this table.
    lookup_parent_rows: Option<f64>,
    /// An index led by the key that its filter keeps from serving it.
    filtered_index: Option<&'s IndexStat>,
    /// SQLite, which checks a key only on connections that turn PRAGMA foreign_keys on.
    sqlite: bool,
    severity: Severity,
    score: f64,
    confidence: Confidence,
}

fn unindexed_key<'s>(
    snapshot: &'s Snapshot,
    fk: &'s ForeignKey,
    rows: f64,
    engine: crate::EngineAccess,
    plans: crate::CheckPlans<'_>,
) -> UnindexedKey<'s> {
    // Queries that go through the key, still running: a plain insert into the child only validates the key against the
    // parent's primary key, which needs no index here.
    let touching: Vec<&QueryStat> = through_foreign_key_in(snapshot, fk, engine, plans)
        .into_iter()
        .filter(|q| !crate::analysis::query_is_history(snapshot, q))
        .collect();
    let quiet_parent = parent_quiet(snapshot, fk, engine.profile());
    // SQLite checks foreign keys only on connections that turn PRAGMA foreign_keys on, which Culprit can't see.
    let profile = engine.profile();
    let sqlite = profile.foreign_keys_opt_in_per_connection();
    // Severity needs an amount, not the table's size alone: the parent's deletes, each a full read of this table, as a
    // rate over an hour or more of counters (or, below, the time of the statements the plans show slowed).
    let parent_deletes = snapshot.table(&fk.ref_schema, &fk.ref_table).and_then(|t| t.deletes).filter(|d| *d > 0.0);
    let deletes_a_day = parent_deletes.and_then(|d| counter_rate_per_day(snapshot, d));
    let measured = deletes_a_day.is_some_and(|d| d >= FK_MEDIUM_PARENT_DELETES_A_DAY);
    let cascading = matches!(fk.delete_rule.as_deref(), Some("CASCADE" | "SET NULL" | "SET DEFAULT"));
    let parent_cold = profile
        .tracks_heap_hot_updates()
        .then(|| {
            let pt = snapshot.table(&fk.ref_schema, &fk.ref_table)?;
            let updates = pt.updates.filter(|u| u.is_finite() && *u >= 10_000.0)?;
            let hot = pt.storage.as_ref()?.hot_updates.filter(|h| h.is_finite() && *h >= 0.0 && *h <= updates)?;
            let ratio = hot / updates;
            (ratio < 0.5).then_some((updates - hot, ratio))
        })
        .flatten();
    let parent_cold_measured =
        parent_cold.is_some_and(|(cold, _)| counter_rate_per_day(snapshot, cold).is_some_and(|d| d >= 10_000.0));
    let mut severity = if ((rows >= FK_MEDIUM_ROWS && (measured || parent_cold_measured))
        || (rows >= 100_000.0 && cascading && quiet_parent.is_none()))
        && !sqlite
    {
        Severity::Medium
    } else {
        Severity::Low
    };
    let mut score = base_score(severity) + (rows.log10() - 4.0).max(0.0) * 2.0;
    // The statements the missing index slows are this finding's (refine folds their heavy-query findings into it), so
    // their database time is its weight too, graded by the same amount rule. Only those whose plan shows it: naming the
    // key in the text isn't enough, since another index can serve the statement or the column can be another table's.
    let slowed: Vec<&QueryStat> =
        touching.iter().copied().filter(|q| plan_reads_whole_in(snapshot, q, &fk.table, &fk.columns, plans)).collect();
    let impact = query_impact(snapshot, &slowed).filter(|i| i.share >= 0.01);
    if let Some(impact) = &impact {
        score = score_for_share(impact.share).max(score);
        severity = severity.max(severity_for_impact(snapshot, &slowed, impact));
    }
    // The statements it claims: those the plans show slowed when there are any (the share and the headline count these),
    // otherwise the ones that name the key with no captured plan to say otherwise, as evidence of the relation in use.
    let listed = if slowed.is_empty() { touching } else { slowed.clone() };
    UnindexedKey {
        period: CounterPeriod::from_snapshot(snapshot, engine),
        between_scans: crate::analysis::checks::indexes::wording::between_scans(snapshot),
        create_index: NewIndexAdvice::for_catalog(snapshot, engine, &fk.schema, &fk.table, false),
        profile,
        deletes_per_day: counter_days(snapshot).is_some_and(|days| counters_measure_a_day_in(snapshot, days, profile)),
        fk,
        rows,
        deletes: parent_deletes.filter(|_| measured).zip(counter_days(snapshot)),
        parent_cold,
        slowed,
        impact,
        listed,
        confidence: if quiet_parent.is_some() { Confidence::Low } else { Confidence::High },
        quiet_parent,
        lookup_parent_rows: lookup_parent_rows(snapshot, fk),
        filtered_index: filtered_fk_index(snapshot, fk),
        sqlite,
        severity,
        score,
    }
}

fn unindexed_key_decision(k: &UnindexedKey<'_>) -> IndexDecision {
    let fk = k.fk;
    let child = format!("{}.{}", fk.schema, fk.table);
    let key = super::diagnosis::index_columns_subject_key(&child, &fk.columns);
    let mut decision = IndexDecision::new(key, subject(SubjectKind::Table, &child));
    decision.facts.index_keys = fk.columns.clone();
    decision.facts.catalog_refs = vec![
        crate::CatalogObjectRef::Table { schema: fk.schema.clone(), table: fk.table.clone() },
        crate::CatalogObjectRef::ForeignKey {
            schema: fk.schema.clone(),
            table: fk.table.clone(),
            name: fk.name.clone(),
        },
    ];
    for col in &fk.columns {
        decision.facts.catalog_refs.push(crate::CatalogObjectRef::Column {
            schema: fk.schema.clone(),
            table: fk.table.clone(),
            column: col.clone(),
        });
    }
    if let Some(filtered) = k.filtered_index {
        decision.facts.catalog_refs.push(crate::CatalogObjectRef::Index {
            schema: filtered.schema.clone(),
            table: filtered.table.clone(),
            index: filtered.name.clone(),
        });
    }
    if k.deletes.is_some() || k.parent_cold.is_some() || k.quiet_parent.is_some() || k.lookup_parent_rows.is_some() {
        decision
            .facts
            .catalog_refs
            .push(crate::CatalogObjectRef::Table { schema: fk.ref_schema.clone(), table: fk.ref_table.clone() });
    }
    decision.severity = k.severity;
    decision.confidence = k.confidence;
    decision.evidence.impact.score = ScoreBasis::Explicit(k.score);
    if let Some(impact) = &k.impact {
        decision.set_query_impact(impact.share, impact.per_day_ms);
        decision.evidence.impact.score = ScoreBasis::Explicit(k.score);
    }
    decision.facts.advice.disappears_after_rescan = true;
    decision.facts.advice.running_totals_explained = !k.slowed.is_empty() && k.between_scans.applies();
    decision.metrics.push(IndexMetric::said(crate::key!("common.metric.rows_in_table"), k.rows, Unit::Rows));
    decision
        .metrics
        .push(IndexMetric::said_text(crate::key!("check.unindexed_fk.metric.foreign_key"), fk.name.clone()));
    if let Some(rule) = fk.delete_rule.as_deref() {
        decision.metrics.push(IndexMetric::said_text(
            crate::key!("check.unindexed_fk.metric.on_delete"),
            format!("ON DELETE {rule}"),
        ));
    }
    decision.evidence.queries = query_refs(&k.listed.iter().copied().take(5).collect::<Vec<_>>());
    decision.facts.fix_kind = k.create_index.create_role(&fk.columns, &[]);
    decision.facts.index_advice = Some(crate::IndexAdviceRole::Add);
    decision
}

fn word_key(k: &UnindexedKey<'_>, wording: Option<&Wording<'_>>) -> Words {
    let fk = k.fk;
    let child = format!("{}.{}", fk.schema, fk.table);
    let parent = format!("{}.{}", fk.ref_schema, fk.ref_table);
    let cols = format::list(&fk.columns);
    let mut words = Words {
        title: t!("check.unindexed_fk.title", table = &fk.table, columns = &cols, parent_table = &fk.ref_table),
        ..Words::default()
    };
    let mut summary = vec![
        t!("check.unindexed_fk.summary.check", parent = &parent, child = &child, rows = format::count(k.rows)),
        t!("check.unindexed_fk.summary.joins", table = &fk.table, parent_table = &fk.ref_table),
    ];
    if let Some(rule @ ("CASCADE" | "SET NULL" | "SET DEFAULT")) = fk.delete_rule.as_deref() {
        summary.push(t!(
            "check.unindexed_fk.summary.cascade",
            rule = rule,
            parent = &parent,
            child = &child,
            action = if rule == "CASCADE" { "delete" } else { "update" }
        ));
    }
    if let Some((cold, hot_ratio)) = k.parent_cold {
        summary.push(t!(
            "check.unindexed_fk.summary.parent_cold",
            parent = &parent,
            cold = format::count(cold),
            hot = format::percent(hot_ratio),
            child = &child
        ));
    }
    if let Some((deletes, days)) = k.deletes {
        summary.push(t!(
            "check.unindexed_fk.summary.deletes",
            parent = &parent,
            how_many = k.period.how_many(deletes, days, crate::key!("common.noun.row"), k.deletes_per_day),
            child = &child
        ));
    }
    if k.sqlite {
        words.caveats.push(t!("check.unindexed_fk.caveat.sqlite_key"));
    }
    set_label(&mut words, t!("check.unindexed_fk.impact", rows = format::count(k.rows)));
    if let Some(impact) = &k.impact {
        share_words(&mut words, impact);
        summary.push(t!("check.unindexed_fk.summary.share", share = format::percent(impact.share)));
    }
    if let Some(quiet) = &k.quiet_parent {
        summary.push(quiet_parent_sentence(quiet, k.period.say()));
    }
    words.summary = summary.join(" ");
    if let Some(parent_rows) = k.lookup_parent_rows {
        words.caveats.push(t!(
            "check.unindexed_fk.caveat.lookup_parent",
            parent = &parent,
            parent_rows = format::count(parent_rows),
            per_key = format::count(k.rows / parent_rows),
            child = &child
        ));
    }
    words.fix = Some(Fix {
        summary: t!("check.unindexed_fk.fix", n = fk.columns.len(), child = &child),
        sql: k.create_index.sql(wording, &fk.columns, &[]),
        cost: k.create_index.write_cost(),
    });
    words.verify = fk_verify(&k.between_scans, fk, &k.slowed, k.profile);
    if let Some(i) = k.filtered_index {
        words.caveats.push(filtered_caveat(i, &parent));
    }
    words
}

/// The statements that go through a foreign key, as its finding and the index advisor list them: those that use the
/// key (`advisor::uses_foreign_key`: a key column searched, a delete on the parent, a join of the two tables), except
/// one whose captured plan shows the index wouldn't serve it: a plan that reads the child some other way (the build
/// side of a hash join, a filter on another column) or never reads it at all. A plan that reads the child by the key
/// without an index ([`plan_reads_whole`]) is one it serves; a statement with no captured plan may be, and stays.
pub(crate) fn through_foreign_key_in<'a>(
    snapshot: &'a Snapshot,
    fk: &ForeignKey,
    access: crate::EngineAccess,
    plans: crate::CheckPlans<'_>,
) -> Vec<&'a QueryStat> {
    through_foreign_key_for(snapshot, fk, access.grammar(), Some(plans))
}

fn through_foreign_key_for<'a>(
    snapshot: &'a Snapshot,
    fk: &ForeignKey,
    grammar: &crate::dialect::GrammarProfile,
    plans: Option<crate::CheckPlans<'_>>,
) -> Vec<&'a QueryStat> {
    crate::analysis::support::check_queries_touching(snapshot, &fk.schema, &fk.table, grammar, plans)
        .filter(|(q, _)| crate::analysis::advisor::uses_foreign_key_in(grammar, &q.text, fk))
        .filter(|(q, plan)| plan.is_none() || plan_reads_whole_for(snapshot, q, *plan, &fk.table, &fk.columns))
        .map(|(q, _)| q)
        .collect()
}

/// How to check an unindexed foreign key's fix: where plans show statements reading the child by the key without an
/// index (the share the finding claims), explaining one of them again shows the new index in use, as the engine says
/// it; the next scan's catalog has the key indexed, so the finding is gone (a parent delete then finds the child's
/// rows through it, which no scan shows by itself); and those statements' time a run drops, between two scans on a
/// source of running totals ([`crate::queries::what_changed_between_scans`]).
fn fk_verify(
    between_scans: &BetweenScans,
    fk: &ForeignKey,
    slowed: &[&QueryStat],
    profile: &crate::Profile,
) -> Vec<String> {
    let child = format!("{}.{}", fk.schema, fk.table);
    let parent = format!("{}.{}", fk.ref_schema, fk.ref_table);
    let name = index_name(&fk.table, &fk.columns);
    let name = if profile.preserves_generated_index_name_case() { name } else { name.to_ascii_lowercase() };
    let n = slowed.len();
    let mut out = Vec::new();
    if let Some(first) = slowed.first() {
        out.push(t!(
            "check.unindexed_fk.verify.explain",
            n = n,
            query = &first.id,
            child = &child,
            index = &name,
            // SQLite's EXPLAIN QUERY PLAN says it in its own words (after the table's name or its alias).
            sqlite = if profile.plan_omits_filter_predicates() { "yes" } else { "no" }
        ));
    }
    out.push(t!("check.unindexed_fk.verify.rescan", parent = &parent, child = &child));
    // What the statements behind the share show: their time a run, which on running totals only two scans show.
    if !slowed.is_empty() {
        out.push(
            between_scans
                .verify(
                    &t!("check.unindexed_fk.verify.queries", n = n),
                    &t!("check.unindexed_fk.verify.cheaper", n = n),
                )
                .unwrap_or_else(|| t!("check.unindexed_fk.verify.workload", n = n)),
        );
    }
    out
}

/// A parent table that has deleted nothing (and maybe updated nothing) over a week of counters.
pub(crate) struct QuietParent<'s> {
    schema: &'s str,
    table: &'s str,
    /// It updated nothing either.
    unchanged: bool,
}

/// Whether a key's parent table has deleted nothing, when PostgreSQL or MySQL counted its deletes for at least a week
/// ([`watched_long_enough`]): the check that needs the index runs only when a parent row is deleted or its key changes,
/// so then the index is for joins, not for the check. `None` when it deleted rows, or nobody knows.
fn parent_quiet<'s>(snapshot: &'s Snapshot, fk: &'s ForeignKey, profile: &crate::Profile) -> Option<QuietParent<'s>> {
    let parent = snapshot.table(&fk.ref_schema, &fk.ref_table)?;
    if parent.deletes != Some(0.0) || !watched_long_enough_in(snapshot, profile) {
        return None;
    }
    Some(QuietParent { schema: &fk.ref_schema, table: &fk.ref_table, unchanged: parent.updates == Some(0.0) })
}

fn quiet_parent_sentence(quiet: &QuietParent<'_>, since: String) -> String {
    t!(
        "check.unindexed_fk.summary.quiet_parent",
        parent = format!("{}.{}", quiet.schema, quiet.table),
        since = since,
        unchanged = if quiet.unchanged { "yes" } else { "no" }
    )
}

/// The sentence that says a key's parent table has deleted nothing ([`parent_quiet`]), as the index advisor says it
/// too.
pub(crate) fn parent_never_deletes_in(
    snapshot: &Snapshot,
    fk: &ForeignKey,
    access: crate::EngineAccess,
) -> Option<String> {
    parent_quiet(snapshot, fk, access.profile())
        .map(|quiet| quiet_parent_sentence(&quiet, since_phrase_in(snapshot, access)))
}

/// A parent table so small (a lookup table) that each of its keys matches a large share of the child's rows: an index
/// on the key makes a parent delete cheap, but a read of one key's rows would still scan. Its rows.
fn lookup_parent_rows(snapshot: &Snapshot, fk: &ForeignKey) -> Option<f64> {
    let parent_rows = snapshot.table(&fk.ref_schema, &fk.ref_table)?.rows.filter(|r| *r >= 1.0)?;
    (parent_rows <= 1.0 / crate::INDEX_KEEPS_AT_MOST).then_some(parent_rows)
}

fn filtered_caveat(i: &IndexStat, parent: &str) -> String {
    t!(
        "check.unindexed_fk.caveat.filtered",
        index = &i.name,
        filter = i.filter.as_deref().unwrap_or_default(),
        parent = parent
    )
}

/// Many foreign keys unindexed, mostly on tables too small for a finding of their own.
pub struct UnindexedPattern<'s> {
    database: &'s str,
    targets: Vec<(NewIndexAdvice<'s>, &'s [String])>,
    opt_in: bool,
    concurrently: bool,
    /// The keys the database checks, and those no index serves.
    total: usize,
    unindexed: usize,
    /// Those on tables under [`FK_OWN_FINDING_ROWS`] rows, with their rows, largest first.
    small: Vec<(&'s ForeignKey, f64)>,
    /// Those on larger tables (each a finding of its own), and on tables of unknown size.
    big: usize,
    unknown: usize,
    /// The filtered indexes that lead with a key but can't serve it.
    filtered: Vec<&'s IndexStat>,
}

/// One finding for the habit rather than the table: many foreign keys unindexed, mostly on tables too small for a
/// finding of their own. A schema helper or ORM that declares keys without indexes is the usual cause, and fixing it
/// there covers the keys still to come.
fn unindexed_fk_pattern<'s>(
    snapshot: &'s Snapshot,
    unindexed: &[(&'s ForeignKey, Option<f64>)],
    access: crate::EngineAccess,
) -> Option<UnindexedPattern<'s>> {
    let total = enforced_foreign_keys(snapshot).count();
    let small: Vec<(&ForeignKey, f64)> =
        unindexed.iter().filter_map(|(fk, rows)| rows.filter(|r| *r < FK_OWN_FINDING_ROWS).map(|r| (*fk, r))).collect();
    if small.len() < 3 || (unindexed.len() as f64) < total as f64 * 0.25 {
        return None;
    }
    Some(UnindexedPattern {
        database: &snapshot.server.database,
        targets: small
            .iter()
            .map(|(fk, _)| {
                (NewIndexAdvice::for_catalog(snapshot, access, &fk.schema, &fk.table, false), fk.columns.as_slice())
            })
            .collect(),
        opt_in: access.profile().foreign_keys_opt_in_per_connection(),
        concurrently: access.profile().online_index_ddl() == crate::engines::OnlineIndexDdlKind::Concurrently,
        total,
        unindexed: unindexed.len(),
        small,
        big: unindexed.iter().filter(|(_, rows)| rows.is_some_and(|r| r >= FK_OWN_FINDING_ROWS)).count(),
        unknown: unindexed.iter().filter(|(_, rows)| rows.is_none()).count(),
        filtered: unindexed.iter().filter_map(|(fk, _)| filtered_fk_index(snapshot, fk)).collect(),
    })
}

fn pattern_decision(p: &UnindexedPattern<'_>) -> IndexDecision {
    let mut decision = IndexDecision::new("schema", subject(SubjectKind::Database, p.database));
    decision.facts.index_advice = Some(crate::IndexAdviceRole::Add);
    for (fk, _) in &p.small {
        decision.facts.catalog_refs.push(crate::CatalogObjectRef::ForeignKey {
            schema: fk.schema.clone(),
            table: fk.table.clone(),
            name: fk.name.clone(),
        });
        decision
            .facts
            .catalog_refs
            .push(crate::CatalogObjectRef::Table { schema: fk.schema.clone(), table: fk.table.clone() });
    }
    decision.confidence = Confidence::High;
    decision.evidence.impact.score =
        ScoreBasis::Explicit(base_score(Severity::Low) + (p.small.len() as f64).log2().min(4.0));
    decision.metrics.push(IndexMetric::said(
        crate::key!("check.unindexed_fk.metric.unindexed"),
        p.unindexed as f64,
        Unit::Count,
    ));
    decision.metrics.push(IndexMetric::said(
        crate::key!("check.unindexed_fk.metric.foreign_keys"),
        p.total as f64,
        Unit::Count,
    ));
    if !p.filtered.is_empty() {
        decision.metrics.push(IndexMetric::said(
            crate::key!("check.unindexed_fk.metric.filtered"),
            p.filtered.len() as f64,
            Unit::Count,
        ));
    }
    decision.facts.fix_kind = p.targets.iter().find_map(|(target, columns)| target.create_role(columns, &[]));
    decision
}

fn word_pattern(p: &UnindexedPattern<'_>, wording: Option<&Wording<'_>>) -> Words {
    let under = format::count(FK_OWN_FINDING_ROWS);
    let (total, unindexed) = (p.total.to_string(), p.unindexed.to_string());
    let mut words = Words {
        title: if p.unindexed == p.total {
            t!("check.unindexed_fk.title.pattern_all", total = &total)
        } else {
            t!("check.unindexed_fk.title.pattern", unindexed = &unindexed, total = &total)
        },
        ..Words::default()
    };
    let names = p
        .small
        .iter()
        .take(4)
        .map(|(fk, rows)| {
            t!(
                "check.unindexed_fk.pattern.key",
                key = format!("{}({})", fk.table, fk.columns.join(", ")),
                rows = format::count(*rows)
            )
        })
        .collect::<Vec<_>>();
    let elsewhere = [
        (p.big > 0).then(|| t!("check.unindexed_fk.pattern.big", n = p.big.to_string())),
        (p.unknown > 0).then(|| t!("check.unindexed_fk.pattern.unknown", n = p.unknown.to_string())),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    let small = p.small.len().to_string();
    let listed = if p.small.len() <= 4 { "all" } else { "largest" };
    let mut summary = vec![
        if elsewhere.is_empty() {
            t!(
                "check.unindexed_fk.summary.pattern_all_small",
                count = &small,
                under = &under,
                listed = listed,
                names = format::list(&names)
            )
        } else {
            t!(
                "check.unindexed_fk.summary.pattern_small",
                count = &small,
                under = &under,
                elsewhere = format::list(&elsewhere),
                listed = listed,
                names = format::list(&names)
            )
        },
        t!("check.unindexed_fk.summary.pattern_check"),
    ];
    match p.filtered.as_slice() {
        [] => {}
        [one] => summary.push(t!("check.unindexed_fk.summary.pattern_filtered_one", index = &one.name)),
        many => summary.push(t!("check.unindexed_fk.summary.pattern_filtered", count = many.len().to_string())),
    }
    summary.push(t!("check.unindexed_fk.summary.pattern_habit"));
    words.summary = summary.join(" ");
    set_label(&mut words, t!("check.unindexed_fk.impact.pattern", unindexed = &unindexed, total = &total));
    if p.opt_in {
        words.caveats.push(t!("check.unindexed_fk.caveat.sqlite_keys"));
    }
    let mut fix = vec![t!("check.unindexed_fk.fix.pattern")];
    if p.concurrently {
        fix.push(t!("check.unindexed_fk.fix.pattern_postgres"));
    }
    let scripts: Vec<String> =
        p.targets.iter().filter_map(|(target, columns)| target.sql(wording, columns, &[])).collect();
    words.fix = Some(Fix {
        summary: fix.join(" "),
        sql: (!scripts.is_empty()).then(|| scripts.join("\n\n")),
        cost: Some(t!("check.unindexed_fk.fix_cost.pattern")),
    });
    words.verify = vec![t!("check.unindexed_fk.verify.pattern")];
    words.caveats.push(t!("check.unindexed_fk.caveat.pattern_never_deleted"));
    words
}

#[cfg(test)]
mod admitted_policy_tests {
    use super::*;
    use crate::EngineAccess;

    fn access(engine: EngineId) -> EngineAccess {
        EngineAccess::admitted(culprit_portable_roster::builtin_roster().require(&engine).unwrap())
    }

    #[test]
    fn large_key_checks_connection_and_hot_update_policy_from_admission() {
        let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::POSTGRES);
        let fk = snapshot.foreign_keys.iter().find(|fk| fk.ref_table == "orders").unwrap().clone();
        let parent = snapshot.tables.iter_mut().find(|table| table.name == "orders").unwrap();
        parent.updates = Some(100_000.0);
        parent.storage = Some(crate::TableStorage { hot_updates: Some(5_000.0), ..Default::default() });
        let roster = culprit_portable_roster::builtin_roster();
        let plans = crate::CheckEngines::Admitted(&roster).plans();
        let postgres = unindexed_key(&snapshot, &fk, 100_000.0, access(crate::engine_ids::POSTGRES), plans);
        let sqlite = unindexed_key(&snapshot, &fk, 100_000.0, access(crate::engine_ids::SQLITE), plans);
        assert_eq!(postgres.parent_cold, Some((95_000.0, 0.05)));
        assert_eq!(sqlite.parent_cold, None);
        assert!(!postgres.sqlite);
        assert!(sqlite.sqlite);
    }

    #[test]
    fn large_key_query_lookup_uses_the_admitted_grammar() {
        let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::MSSQL);
        let mut fk = crate::analysis::waits::snapshot_with(crate::engine_ids::POSTGRES).foreign_keys.remove(0);
        fk.table = "orders".into();
        fk.columns = vec!["customer_id".into()];
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        query.text = "SELECT * FROM “orders” WHERE customer_id = 1".into();
        query.plan = None;
        snapshot.workload.as_mut().unwrap().queries.truncate(1);
        let roster = culprit_portable_roster::builtin_roster();
        let plans = crate::CheckEngines::Admitted(&roster).plans();
        assert_eq!(through_foreign_key_in(&snapshot, &fk, access(crate::engine_ids::MSSQL), plans).len(), 1);
        assert!(through_foreign_key_in(&snapshot, &fk, access(crate::engine_ids::CLICKHOUSE), plans).is_empty());
    }

    #[test]
    fn large_key_verification_uses_the_admitted_index_name_and_explain_style() {
        let snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::MSSQL);
        let mut fk = crate::analysis::waits::snapshot_with(crate::engine_ids::POSTGRES).foreign_keys.remove(0);
        fk.table = "Orders".into();
        fk.columns = vec!["CustomerId".into()];
        let slowed = [&snapshot.queries()[0]];
        let (mssql, sqlite) = crate::i18n::scope("en", || {
            (
                fk_verify(
                    &crate::analysis::checks::indexes::wording::between_scans(&snapshot),
                    &fk,
                    &slowed,
                    access(crate::engine_ids::MSSQL).profile(),
                ),
                fk_verify(
                    &crate::analysis::checks::indexes::wording::between_scans(&snapshot),
                    &fk,
                    &slowed,
                    access(crate::engine_ids::SQLITE).profile(),
                ),
            )
        });
        assert!(mssql[0].contains("IX_Orders_CustomerId"), "{}", mssql[0]);
        assert!(!mssql[0].contains("USING INDEX"));
        assert!(sqlite[0].contains("USING INDEX ix_orders_customerid"), "{}", sqlite[0]);
    }

    #[test]
    fn small_key_pattern_uses_the_admitted_caveat_and_online_build_advice() {
        let snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::POSTGRES);
        let small: Vec<_> = snapshot.foreign_keys.iter().map(|fk| (fk, Some(100.0))).collect();
        let (postgres, sqlite) = crate::i18n::scope("en", || {
            let finding = |engine| {
                unindexed_fk_finding(
                    &snapshot,
                    UnindexedFk::Pattern(unindexed_fk_pattern(&snapshot, &small, access(engine)).unwrap()),
                )
            };
            (finding(crate::engine_ids::POSTGRES), finding(crate::engine_ids::SQLITE))
        });
        let caveat = t!("check.unindexed_fk.caveat.sqlite_keys");
        assert!(!postgres.caveats.contains(&caveat));
        assert!(sqlite.caveats.contains(&caveat));
        let online = t!("check.unindexed_fk.fix.pattern_postgres");
        assert!(postgres.fix.as_ref().unwrap().summary.contains(&online));
        assert!(!sqlite.fix.as_ref().unwrap().summary.contains(&online));
    }
}
