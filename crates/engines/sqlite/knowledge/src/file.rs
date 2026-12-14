//! Interpretation and budgets for a main database file. Opening and retaining file handles stays with the provider.

use culprit_model::{
    Counter, EngineOwners, Result, UtcInstant,
    i18n::{Message, MessageValue},
    message,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::invalid;

pub const VERSION_SQL: &str = "/* culprit */ SELECT sqlite_version()";
pub const CLOCK_SQL: &str = "/* culprit */ SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')";
pub const DBSTAT_PROBE: &str = "/* culprit */ SELECT 1 FROM dbstat LIMIT 0";
pub const DBSTAT: &str = "/* culprit */ SELECT name, sum(pgsize),
    sum(CASE WHEN pagetype = 'leaf' THEN ncell ELSE 0 END),
    sum(CASE WHEN pagetype <> 'overflow' THEN ncell ELSE 0 END) FROM dbstat GROUP BY name";
/// Explicitly requested only, with the same file deadline and interruption handling as other large reads.
pub const INTEGRITY: &str = "/* culprit */ PRAGMA main.quick_check(1)";
pub(crate) const WHOLE_FILE_TIMEOUT_MS: u32 = 3_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum FilePragma {
    JournalMode,
    AutoVacuum,
    PageSize,
    PageCount,
    FreelistCount,
    Encoding,
}

pub fn recognizes_public_setting(scope: &str, name: &str) -> bool {
    matches!(scope, "file" | "database") && FilePragma::from_name(name).is_some()
}

impl FilePragma {
    pub const ALL: [Self; 6] =
        [Self::JournalMode, Self::AutoVacuum, Self::PageSize, Self::PageCount, Self::FreelistCount, Self::Encoding];

    pub const fn name(self) -> &'static str {
        match self {
            Self::JournalMode => "journal_mode",
            Self::AutoVacuum => "auto_vacuum",
            Self::PageSize => "page_size",
            Self::PageCount => "page_count",
            Self::FreelistCount => "freelist_count",
            Self::Encoding => "encoding",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|pragma| pragma.name() == name)
    }

    pub fn setting(self, value: String) -> Result<culprit_model::catalog::Setting> {
        self.parse(&value)?;
        Ok(culprit_model::catalog::Setting {
            name: self.name().into(),
            value,
            default_value: None,
            scope: "file".into(),
        })
    }

    pub fn sql(self) -> String {
        format!("/* culprit */ PRAGMA main.{}", self.name())
    }

    pub fn parse(self, value: &str) -> Result<PragmaValue> {
        let count = || value.parse::<u64>().map(Counter::new).map_err(|_| invalid());
        match self {
            Self::JournalMode => JournalMode::parse(value).map(PragmaValue::JournalMode),
            Self::AutoVacuum => {
                value.parse::<u8>().ok().filter(|mode| *mode <= 2).map(PragmaValue::AutoVacuum).ok_or_else(invalid)
            }
            Self::PageSize => count().and_then(|size| {
                let bytes = size.get();
                ((512..=65_536).contains(&bytes) && bytes.is_power_of_two())
                    .then_some(PragmaValue::Count(size))
                    .ok_or_else(invalid)
            }),
            Self::PageCount | Self::FreelistCount => count().map(PragmaValue::Count),
            Self::Encoding => match value {
                "UTF-8" | "UTF-16le" | "UTF-16be" => Ok(PragmaValue::Encoding(value.into())),
                _ => Err(invalid()),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum JournalMode {
    Wal,
    Delete,
    Truncate,
    Persist,
    Memory,
    Off,
}
impl JournalMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "wal" => Ok(Self::Wal),
            "delete" => Ok(Self::Delete),
            "truncate" => Ok(Self::Truncate),
            "persist" => Ok(Self::Persist),
            "memory" => Ok(Self::Memory),
            "off" => Ok(Self::Off),
            _ => Err(invalid()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum PragmaValue {
    Count(Counter),
    AutoVacuum(u8),
    JournalMode(JournalMode),
    Encoding(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct PragmaRow {
    pub pragma: FilePragma,
    pub raw: String,
}
impl PragmaRow {
    pub fn value(&self) -> Result<PragmaValue> {
        self.pragma.parse(&self.raw)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct FileHealth {
    pub journal_mode: JournalMode,
    pub page_size: Counter,
    pub pages: Counter,
    pub free_pages: Counter,
    /// Absent outside a proven WAL measurement. An observed empty WAL is Some(0).
    pub wal_bytes: Option<Counter>,
}

impl FileHealth {
    pub fn is_valid(&self) -> bool {
        let bytes = self.page_size.get();
        (512..=65_536).contains(&bytes)
            && bytes.is_power_of_two()
            && self.free_pages <= self.pages
            && (self.journal_mode == JournalMode::Wal || self.wal_bytes.is_none())
            && self.pages.get().checked_mul(bytes).is_some()
    }

    pub fn bytes(&self) -> Option<Counter> {
        self.is_valid().then(|| Counter::new(self.pages.get() * self.page_size.get()))
    }
}

/// dbstat visits every page. Rollback mode has a smaller size cap and a shorter writer-blocking deadline.
pub fn full_file_budget_ms(
    dbstat: bool,
    bytes: Option<Counter>,
    mode: JournalMode,
) -> std::result::Result<u32, Message> {
    if !dbstat {
        return Err(message!("provider.sqlite.sizes.no_dbstat"));
    }
    let bytes = bytes.ok_or_else(|| message!("provider.sqlite.sizes.file_size_unknown"))?.get();
    let (cap, timeout) =
        if mode == JournalMode::Wal { (4_u64 << 30, WHOLE_FILE_TIMEOUT_MS) } else { (128_u64 << 20, 500) };
    if bytes > cap {
        let size = MessageValue::Bytes(bytes as f64);
        return Err(if mode == JournalMode::Wal {
            message!("provider.sqlite.sizes.too_large", size = size)
        } else {
            message!("provider.sqlite.sizes.too_large_rollback", size = size)
        });
    }
    Ok(timeout)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum IntegrityRow {
    Passed,
    ProblemsReported,
}
impl IntegrityRow {
    /// Record the verdict without sharing SQLite's diagnostic line, which can contain object names.
    pub fn from_native(value: &str) -> Result<Self> {
        if value.trim().is_empty() {
            return Err(invalid());
        }
        Ok(if value == "ok" { Self::Passed } else { Self::ProblemsReported })
    }
}

/// The app's query-log adapter supplies this row after its own target and parser checks.
/// A file catalog cannot infer it and the exact statement never enters this projection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct QueryLogRow {
    pub query_id: String,
    pub observed_at: UtcInstant,
    pub calls: Counter,
    pub elapsed_ms: Option<f64>,
    pub rows: Option<Counter>,
}
impl QueryLogRow {
    pub fn is_valid(&self) -> bool {
        crate::label(&self.query_id) && self.elapsed_ms.is_none_or(|ms| ms.is_finite() && ms >= 0.0)
    }
}

pub fn explain_statement(statement: &str) -> String {
    format!("/* culprit */ EXPLAIN QUERY PLAN {statement}")
}

pub fn record_explain_parameters(plan: &mut culprit_model::plan::PortablePlan, parameters: usize) {
    if parameters > 0 {
        let reason = culprit_model::t!("provider.sqlite.plan.without_values");
        plan.facts.generic_plan_reason = Some(reason.clone());
        plan.props.insert("Generic Plan".into(), reason);
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[ts(export)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct SqliteFileHealth {
    pub wal_bytes: Option<f64>,
    pub before: Option<culprit_model::measurement::CounterReading>,
}

impl SqliteFileHealth {
    pub fn record_baseline(&mut self, earlier: Option<&Self>, reference: culprit_model::ScanReference) {
        self.before =
            earlier.and_then(|sample| sample.wal_bytes).map(|count| culprit_model::measurement::CounterReading {
                at: reference.taken_at.clone(),
                count,
                reference: Some(reference),
            });
    }
}
