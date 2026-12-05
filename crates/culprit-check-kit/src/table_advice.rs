//! A native interpretation of one admitted table and its columns.

use culprit_model::{
    catalog::{ColumnInfo, TableStat},
    finding::Subject,
};

use crate::{Evidence, Wording, Words};

pub struct TableAdvice {
    pub subject_key: String,
    pub subject: Subject,
    pub schema: String,
    pub table: String,
    pub columns: Vec<String>,
    pub rows: f64,
    pub evidence: Evidence,
}

pub struct NativeTableAdvice {
    pub decide: fn(&TableStat, f64, &[ColumnInfo]) -> Option<TableAdvice>,
    pub word: fn(&Wording<'_>, &TableAdvice) -> Words,
}

pub fn dead_share(dead_rows: Option<f64>, live_rows: Option<f64>) -> Option<f64> {
    let dead = dead_rows.filter(|dead| *dead > 0.0)?;
    Some(dead / (dead + live_rows.unwrap_or(0.0).max(0.0)))
}
