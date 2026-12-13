//! Attach writes, reads, and enforced parent relationships to one measured table.

use super::{BulkWrite, EscalationRead, ParentForeignKey, ReadLockEvidence, TableEscalations, TableReading};
use crate::catalog::index_operations::contention::{
    IndexContention,
    history::{EscalationBaseline, IndexPopulation},
};
use culprit_check_kit::{
    Scan,
    index_findings::enforced_foreign_keys,
    statement_handle::{TableTarget, first_verb, write_destination},
};
use culprit_model::{ResetMarker, catalog::ForeignKey, plan::PortablePlan, sql::main_statement};
use std::collections::BTreeMap;

impl TableEscalations {
    fn add(&mut self, index: &str, counters: &IndexContention) {
        self.members.push(index.to_owned());
        self.reset = Some(match self.reset.take() {
            None => counters.reset.clone(),
            Some(reset) if reset == counters.reset => reset,
            _ => ResetMarker::Unknown,
        });
        self.escalations += counters.lock_escalations;
        if counters.valid_lock_counts() {
            self.lock_waits += counters.lock_waits();
            self.lock_wait_ms += counters.lock_wait_ms();
        }
    }
}

impl BulkWrite {
    fn for_statement(statement: &str) -> Self {
        match first_verb(main_statement(statement)).map(|(_, verb)| verb) {
            Some("delete") => Self::Delete,
            Some("update") => Self::Update,
            _ => Self::Other,
        }
    }
}

impl EscalationRead {
    pub fn observe<'a>(
        scan: &Scan<'_>,
        current: &IndexPopulation<'_>,
        before: Option<&EscalationBaseline>,
        minutes: Option<u32>,
        admitted_plan: impl Fn(usize) -> Option<&'a PortablePlan>,
        reads: impl Fn(&str, &str) -> Vec<(usize, Option<ReadLockEvidence>)>,
        indexed: impl Fn(&ForeignKey) -> bool,
    ) -> Self {
        let mut by_table = BTreeMap::<(&str, &str), TableEscalations>::new();
        for (index, counters) in current.observed() {
            if counters.lock_escalations.is_finite() && counters.lock_escalations > 0.0 {
                by_table.entry((&index.schema, &index.table)).or_default().add(&index.name, counters);
            }
        }
        let tables = if by_table.is_empty() {
            Vec::new()
        } else {
            let statements = TableWrites::collect(scan, admitted_plan);
            let fields = scan.base().fields();
            let foreign_keys = enforced_foreign_keys(&fields.foreign_keys, &fields.constraints)
                .filter(|key| by_table.contains_key(&(key.schema.as_str(), key.table.as_str())) && !indexed(key))
                .collect::<Vec<_>>();
            by_table
                .into_iter()
                .filter(|(_, counts)| counts.escalations.is_finite())
                .map(|((schema, table), counts)| {
                    let parents = foreign_keys
                        .iter()
                        .filter(|fk| fk.schema == schema && fk.table == table)
                        .map(|fk| ParentForeignKey {
                            columns: fk.columns.clone(),
                            parent: format!("{}.{}", fk.ref_schema, fk.ref_table),
                            parent_writes: statements
                                .on(&fk.ref_schema, &fk.ref_table)
                                .map(|(position, _)| position)
                                .collect(),
                        })
                        .collect();
                    TableReading {
                        schema: schema.to_owned(),
                        table: table.to_owned(),
                        counts,
                        delta: before.and_then(|before| before.since(current, schema, table)),
                        writes: statements.on(schema, table).collect(),
                        reads: reads(schema, table),
                        foreign_keys: parents,
                    }
                })
                .collect()
        };
        Self {
            earlier: before.map(|earlier| earlier.taken_at.clone()),
            saved_baseline: before
                .and_then(|before| before.reference.as_ref())
                .and_then(|reference| reference.id.as_ref())
                .is_some(),
            minutes,
            tables,
        }
    }
}

/// Keep positions in the original workload. A reference in another catalog, a joined
/// input, or a label on a plan node cannot supply a missing destination.
struct TableWrites<'a> {
    database: &'a str,
    tables: &'a [culprit_model::catalog::TableStat],
    writes: Vec<(usize, culprit_model::PlanRelationName, BulkWrite)>,
}

impl<'a> TableWrites<'a> {
    fn collect<'p>(scan: &Scan<'a>, admitted_plan: impl Fn(usize) -> Option<&'p PortablePlan>) -> Self {
        let grammar = scan.engine().spec().grammar();
        let writes = scan
            .application_queries()
            .filter_map(|(position, query)| {
                let target =
                    write_destination(&query.text, admitted_plan(position), grammar, |name| Some(name.clone()))?;
                Some((position, target, BulkWrite::for_statement(&query.text)))
            })
            .collect();
        let fields = scan.base().fields();
        Self { database: &fields.server.database, tables: &fields.tables, writes }
    }

    fn on(&self, schema: &str, table: &str) -> impl Iterator<Item = (usize, BulkWrite)> + '_ {
        let target = TableTarget::from_catalog(
            self.database,
            schema,
            table,
            self.tables.iter().map(|row| (row.schema.as_str(), row.name.as_str())),
        );
        self.writes
            .iter()
            .filter_map(move |(position, name, verb)| target.matches_relation(name).then_some((*position, *verb)))
    }
}
