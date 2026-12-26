//! Interpret finite sequence bounds and qualified 32-bit catalog keys using the recorded values.

use culprit_check_kit::evidence::requirements::{Observation, Requirement, TableMeasure};
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan,
    SharedCheck, Verdict, Wording, Words,
    outlook::SoonFull,
    partition_tail::{ExpiringPartition, expiring_partition_words},
    workload_finding::number,
};
use culprit_model::catalog::{ColumnInfo, IndexStat, TableStat};
use culprit_model::cause::CauseSubject;
use culprit_model::finding::{
    CatalogObjectRef, Category, Confidence, DashboardSignalSlot, FindingFacts, FindingRole, Subject, SubjectKind,
};
use culprit_model::outlook::{Goes, LimitReading};
use culprit_model::resources::{LowSequenceHeadroom, SequenceCapacity};
use culprit_model::snapshot::SnapshotBaseFields;
use culprit_model::{CheckId, Engine, EngineOwners, Fix, Result, Severity, Unit, format, key, t};

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CapacityEvidence {
    pub sequences: Vec<SequenceCapacity>,
    pub partitions: Vec<ExpiringPartition>,
    pub index_catalog: bool,
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::SequenceCapacity,
        Category::Maintenance,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Separate(&[
            Requirement::Observed(Observation::Sequences, &[culprit_model::coverage::sources::SEQUENCE_CAPACITY]),
            Requirement::IndexCatalog,
            Requirement::Tables(TableMeasure::Capacity),
        ])],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.sequence_capacity.info.title"),
            description: culprit_model::t!("check.sequence_capacity.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration
});

pub struct SequenceCapacityDiagnosis {
    evidence: Contributed<CapacityEvidence>,
}

impl SequenceCapacityDiagnosis {
    pub fn bind(evidence: Contributed<CapacityEvidence>) -> Self {
        Self { evidence }
    }
}

pub enum NearLimit<'s> {
    Sequence { sequence: Box<SequenceCapacity>, remaining: u128, severity: Severity, soon: Option<SoonFull> },
    Partition(ExpiringPartition),
    Int32Key { table: &'s TableStat, column: &'s ColumnInfo, index: &'s IndexStat, rows: f64, severity: Severity },
}

impl Diagnosis for SequenceCapacityDiagnosis {
    type Case<'s> = NearLimit<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn finding_family<'a>(&'a self, case: &NearLimit<'_>) -> &'a CheckId {
        if matches!(case, NearLimit::Partition(_)) {
            &culprit_check_kit::partition_tail::TABLE_CAPACITY_FAMILY
        } else {
            &DECLARATION.id
        }
    }

    fn limits(&self, scan: &Scan<'_>) -> Result<Vec<LimitReading>> {
        Ok(scan.contribution(&self.evidence)?.sequences.iter().filter_map(reading).collect())
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let evidence = scan.contribution(&self.evidence)?;
        let mut cases: Vec<_> = evidence
            .sequences
            .iter()
            .filter_map(|seq| {
                let low = seq.low_headroom().map(|low| match low {
                    LowSequenceHeadroom::FewSteps(_) => Severity::Medium,
                    LowSequenceHeadroom::SmallFraction(_) => Severity::Low,
                });
                let soon = reading(seq).and_then(|reading| scan.soon_full(&reading));
                let severity = low.max(soon.as_ref().map(|soon| soon.severity))?;
                let (remaining, _) = seq.remaining()?;
                Some(NearLimit::Sequence { sequence: Box::new(seq.clone()), remaining, severity, soon })
            })
            .collect();
        if !scan.engine().spec().supports_vacuum_and_not_valid_constraints() {
            cases.extend(evidence.partitions.iter().cloned().map(NearLimit::Partition));
        }
        cases.extend(int32_primary_keys_near_limit(
            scan.base().fields(),
            &evidence.sequences,
            scan.engine(),
            evidence.index_catalog,
        ));
        Ok(cases.into_iter().map(decision).collect())
    }

    fn verdict(&self, case: &NearLimit<'_>) -> Verdict {
        let severity = match case {
            NearLimit::Sequence { severity, .. } | NearLimit::Int32Key { severity, .. } => *severity,
            NearLimit::Partition(partition) => partition.severity,
        };
        Verdict {
            severity,
            confidence: Confidence::High,
            actionability: Default::default(),
            category: Category::Maintenance,
        }
    }

    fn word(&self, _: &Wording<'_>, case: &NearLimit<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(SequenceCapacityDiagnosis);

/// A key needs another type, in its table and in all that refer to it. Nobody does that in a week.
const WARN_DAYS: u16 = 90;

fn reading(sequence: &SequenceCapacity) -> Option<LimitReading> {
    let (remaining, room) = sequence.remaining()?;
    Some(LimitReading {
        limit: CauseSubject::Limit { limit: "sequence".into(), of: Some(sequence.name.clone()) },
        used: room.saturating_sub(remaining) as f64,
        room: room as f64,
        goes: Goes::Up,
        warn_days: WARN_DAYS,
    })
}

/// Large tables (`>= 100M` rows) whose single-column primary key is a 32-bit signed integer (`int`, `integer`, `int4`,
/// `serial`), when not already covered by an explicit `operations.sequences` entry.
fn int32_primary_keys_near_limit<'s>(
    fields: &'s SnapshotBaseFields,
    sequences: &[SequenceCapacity],
    engine: Engine,
    index_catalog: bool,
) -> Vec<NearLimit<'s>> {
    if !engine.spec().enforces_integer_column_bounds() || !index_catalog || fields.columns.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for t in &fields.tables {
        if t.partition_of.is_some() {
            continue;
        }
        let Some(rows) =
            t.rows.or_else(|| t.storage.as_ref().and_then(|st| st.planner_rows)).filter(|r| *r >= 100_000_000.0)
        else {
            continue;
        };
        let qual = t.qualified();
        let covered_by_sequence = sequences.iter().any(|seq| {
            seq.table.as_deref().is_some_and(|tbl| {
                tbl.eq_ignore_ascii_case(&qual) || tbl.rsplit('.').next().unwrap_or(tbl).eq_ignore_ascii_case(&t.name)
            })
        });
        if covered_by_sequence {
            continue;
        }
        let Some(pk) = fields.indexes.iter().find(|ix| {
            ix.schema.eq_ignore_ascii_case(&t.schema)
                && ix.table.eq_ignore_ascii_case(&t.name)
                && ix.is_primary_key
                && ix.columns.len() == 1
        }) else {
            continue;
        };
        let pk_col_name = culprit_model::dialect::grammar::strip_direction(&pk.columns[0]);
        let Some(col) = fields.columns.iter().find(|c| {
            c.schema.eq_ignore_ascii_case(&t.schema)
                && c.table.eq_ignore_ascii_case(&t.name)
                && c.name.eq_ignore_ascii_case(pk_col_name)
                && is_signed_int32(&c.data_type)
        }) else {
            continue;
        };
        let severity = if rows >= 500_000_000.0 { Severity::High } else { Severity::Medium };
        out.push(NearLimit::Int32Key { table: t, column: col, index: pk, rows, severity });
    }
    out
}

fn is_signed_int32(data_type: &str) -> bool {
    let lower = data_type.trim().to_ascii_lowercase();
    if lower.contains("unsigned") {
        return false;
    }
    let base = lower.split('(').next().unwrap_or(&lower).trim();
    matches!(base, "int" | "integer" | "int4" | "serial" | "serial4")
}

fn text(key: &str, value: impl Into<String>) -> MetricEvidence {
    MetricEvidence {
        key: Some(culprit_model::MetricKey::parse(key).expect("declared check metric")),
        value: MetricValue::Text(value.into()),
    }
}

fn metrics(case: &NearLimit<'_>) -> Vec<MetricEvidence> {
    match case {
        NearLimit::Sequence { sequence: seq, remaining, .. } => {
            let mut rows = vec![
                text(key!("check.sequence_capacity.metric.recorded"), &seq.current),
                text(key!("check.sequence_capacity.metric.minimum"), &seq.minimum),
                text(key!("check.sequence_capacity.metric.maximum"), &seq.maximum),
                number(key!("check.sequence_capacity.metric.steps"), *remaining as f64, Unit::Count),
            ];
            if let Some(table) = &seq.table {
                let key = culprit_model::MetricKey::parse(key!("check.sequence_capacity.metric.table"));
                let key = Some(key.expect("declared check metric"));
                rows.push(MetricEvidence { key, value: MetricValue::Name(table.to_string()) });
            }
            rows
        }
        NearLimit::Partition(row) => vec![
            number(key!("check.table_bloat.partition.metric.partitions"), row.parts as f64, Unit::Count),
            number(key!("check.table_bloat.partition.metric.days"), row.days_remaining.max(0.0), Unit::Days),
        ],
        NearLimit::Int32Key { table, column, rows, .. } => vec![
            number(key!("check.sequence_capacity.int32.metric.rows"), *rows, Unit::Rows),
            text(
                key!("check.sequence_capacity.int32.metric.column"),
                format!("{}.{} ({})", table.name, column.name, column.data_type),
            ),
            text(key!("check.sequence_capacity.int32.metric.limit"), "2,147,483,647"),
        ],
    }
}

fn decision(case: NearLimit<'_>) -> Decision<NearLimit<'_>> {
    let (subject_key, kind, name, catalog_refs) = match &case {
        NearLimit::Sequence { sequence: seq, .. } => {
            let mut refs = vec![CatalogObjectRef::Sequence { name: seq.name.clone() }];
            if let Some((schema, table)) = seq.table.as_deref().and_then(|table| table.split_once('.')) {
                refs.push(CatalogObjectRef::Table { schema: schema.to_owned(), table: table.to_owned() });
            }
            (seq.name.clone(), SubjectKind::Database, seq.name.clone(), refs)
        }
        NearLimit::Partition(p) => {
            (format!("expiring-partition:{}", p.parent), SubjectKind::Table, p.parent.clone(), Vec::new())
        }
        NearLimit::Int32Key { table, column, index, .. } => {
            let name = table.qualified();
            (
                format!("int32-pk:{name}.{}", column.name),
                SubjectKind::Table,
                name,
                vec![
                    CatalogObjectRef::Table { schema: table.schema.clone(), table: table.name.clone() },
                    CatalogObjectRef::Column {
                        schema: column.schema.clone(),
                        table: column.table.clone(),
                        column: column.name.clone(),
                    },
                    CatalogObjectRef::Index {
                        schema: index.schema.clone(),
                        table: index.table.clone(),
                        index: index.name.clone(),
                    },
                ],
            )
        }
    };
    Decision {
        subject_key,
        subject: Subject { kind, name },
        evidence: Evidence { metrics: metrics(&case), ..Default::default() },
        facts: FindingFacts {
            catalog_refs,
            outlook: match &case {
                NearLimit::Sequence { soon, .. } => soon.as_ref().map(|soon| soon.outlook.clone()),
                NearLimit::Partition(_) | NearLimit::Int32Key { .. } => None,
            },
            refine_role: matches!(&case, NearLimit::Partition(_)).then_some(FindingRole::TableBloat),
            signal_slot: (!matches!(&case, NearLimit::Partition(_))).then_some(DashboardSignalSlot::OperationalHealth),
            ..Default::default()
        },
        case,
        rate_basis: Default::default(),
        tense: Default::default(),
    }
}

fn words(case: &NearLimit<'_>) -> Words {
    let mut words = match case {
        NearLimit::Sequence { sequence: seq, remaining, soon, .. } => {
            let steps = format::count(*remaining as f64);
            Words {
                title: match soon {
                    Some(soon) => t!("check.sequence_capacity.title.course", name = &seq.name, days = soon.days()),
                    None => t!("check.sequence_capacity.title", name = &seq.name, steps = &steps),
                },
                summary: [
                    t!(
                        "check.sequence_capacity.summary.recorded",
                        current = format::digits(seq.current.clone()),
                        increment = format::digits(seq.increment.clone()),
                        minimum = format::digits(seq.minimum.clone()),
                        maximum = format::digits(seq.maximum.clone())
                    ),
                    if seq.allocated {
                        t!("check.sequence_capacity.summary.allocated")
                    } else {
                        t!("check.sequence_capacity.summary.observed")
                    },
                    match soon {
                        Some(soon) => soon.sentence(),
                        None => t!("check.sequence_capacity.summary.not_a_forecast"),
                    },
                ]
                .join(" "),
                impact_label: t!("check.sequence_capacity.impact", steps = &steps),
                fix: Some(Fix {
                    summary: t!("check.sequence_capacity.fix"),
                    sql: None,
                    cost: Some(t!("check.sequence_capacity.fix_cost")),
                }),
                verify: vec![t!("check.sequence_capacity.verify")],
                ..Default::default()
            }
        }
        NearLimit::Partition(partition) => return expiring_partition_words(partition),
        NearLimit::Int32Key { table, column, rows, .. } => {
            let qual = table.qualified();
            let count = format::count(*rows);
            Words {
                impact_label: t!("check.sequence_capacity.int32.impact", rows = &count),
                title: t!(
                    "check.sequence_capacity.int32.title",
                    table = &table.name,
                    column = &column.name,
                    rows = &count
                ),
                summary: t!(
                    "check.sequence_capacity.int32.summary",
                    table = &qual,
                    column = &column.name,
                    data_type = &column.data_type,
                    rows = &count
                ),
                fix: Some(Fix {
                    summary: t!("check.sequence_capacity.int32.fix", table = &qual, column = &column.name),
                    sql: None,
                    cost: Some(t!("check.sequence_capacity.int32.fix_cost")),
                }),
                verify: vec![t!("check.sequence_capacity.int32.verify", table = &qual, column = &column.name)],
                ..Default::default()
            }
        }
    };
    words.metric_labels = metrics(case)
        .iter()
        .filter_map(|metric| metric.key.as_ref())
        .map(|key| culprit_model::i18n::t(key.as_str(), &[]))
        .collect();
    words
}

#[cfg(test)]
mod tests;
