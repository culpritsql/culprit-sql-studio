//! A native interpretation of one admitted table and its columns.

use culprit_model::{
    catalog::{ColumnInfo, TableStat},
    finding::{CatalogObjectRef, Subject},
};

use crate::{Evidence, Wording, Words};

pub struct TableAdvice<'s> {
    pub subject_key: String,
    pub subject: Subject,
    pub table: &'s TableStat,
    pub columns: Vec<&'s ColumnInfo>,
    pub rows: f64,
    pub evidence: Evidence,
}

impl TableAdvice<'_> {
    pub fn catalog_refs(&self) -> Vec<CatalogObjectRef> {
        std::iter::once(self.table.into()).chain(self.columns.iter().copied().map(CatalogObjectRef::from)).collect()
    }
}

pub struct NativeTableAdvice {
    pub decide: for<'s> fn(&'s TableStat, f64, &'s [ColumnInfo]) -> Option<TableAdvice<'s>>,
    pub word: fn(&Wording<'_>, &TableAdvice<'_>) -> Words,
}

pub fn dead_share(dead_rows: Option<f64>, live_rows: Option<f64>) -> Option<f64> {
    let dead = dead_rows.filter(|dead| *dead > 0.0)?;
    Some(dead / (dead + live_rows.unwrap_or(0.0).max(0.0)))
}
