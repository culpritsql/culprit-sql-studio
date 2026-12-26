//! Source semantics exposed to consumers. Every engine explicitly supplies these facts; there is no fallback engine.
#[cfg(not(culprit_browser_catalog))]
pub mod section;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(doc)]
use crate::Engine;
use crate::i18n::{self, Arg, CatalogKey, StoredCatalogKey};

#[derive(Clone, Copy, Debug)]
pub struct TextSpec {
    pub key: CatalogKey<'static>,
    pub args: &'static [(&'static str, &'static str)],
}

impl TextSpec {
    pub fn render(&self) -> String {
        let args: Vec<_> = self.args.iter().map(|&(name, value)| (name, Arg::from(value))).collect();
        i18n::t(self.key, &args)
    }

    pub fn to_message(&self) -> i18n::Message {
        let args: Vec<_> =
            self.args.iter().map(|&(name, value)| (name, i18n::MessageValue::Text(value.to_owned()))).collect();
        i18n::Message::catalog(self.key, &args)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum StatisticsFreshness {
    PerObject,
    PerTable,
    Unavailable,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct EvidencePresentation {
    pub storage_about: String,
    pub health_empty: String,
    pub generic_plan_context: String,
    pub statistics_freshness: StatisticsFreshness,
    pub statistics_absence_known: bool,
    /// The history in which a scan reads one period of the workload.
    pub windowed_history: Option<String>,
    pub spill_hint: Option<String>,
    pub reads_hint: Option<String>,
    pub large_values_hint: Option<String>,
    pub deadlock_source: String,
    pub wait_history: String,
    pub deadlock_time_window: bool,
    pub retained_actual_plans: bool,
}

/// Why an engine can't do something: the message and, when there's one, what to do instead, as message keys. Each is
/// said with the engine's label as `{engine}` and the ability's id as `{ability}` ([`Engine::refused`]).
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
pub struct Refusal {
    #[ts(as = "String")]
    pub message: StoredCatalogKey,
    #[ts(as = "Option<String>")]
    pub hint: Option<StoredCatalogKey>,
}

impl Refusal {
    pub(super) fn new(message: CatalogKey<'static>, hint: Option<CatalogKey<'static>>) -> Refusal {
        Refusal { message: i18n::store_catalog_key(message), hint: hint.map(i18n::store_catalog_key) }
    }
}

/// How a person connects to an engine: the file they choose, or what they paste and how Culprit reads it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
pub struct Connect {
    /// The engine where a person picks it, with what else it serves: "MySQL / MariaDB".
    pub choice: String,
    /// The database is a file on this computer (SQLite), chosen rather than pasted.
    pub file: bool,
    /// Whether Culprit can forward this connection over an SSH jump host.
    pub ssh: bool,
    /// What to paste, or the path to type, as an example.
    pub example: String,
    /// Message key: what Culprit reads, in a sentence.
    pub accepts: String,
}
