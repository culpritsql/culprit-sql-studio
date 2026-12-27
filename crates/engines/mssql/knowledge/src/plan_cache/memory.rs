//! Whole native cache objects are independent of statement execution, grant and compilation memory.

pub mod report;
pub use report::{
    CacheEntryContextDifference, CacheEntryMemoryExplanation, CacheEntryMemoryReport, CacheEntryPopulationComparison,
    CacheEntryRetainedChange,
};

use super::runtime::CachedStatementContext;
use culprit_model::redact::public;
use culprit_model::{
    Counter, NativeValue, OriginalName, Result,
    ids::valid_evidence_key as valid_key,
    plan::DefinitionPayload,
    time::{ObservationBounds, canonical_time},
};
use culprit_mssql_portable::Handle;
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, SourcePartition, capture_id};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use std::collections::{BTreeMap, BTreeSet};

pub const MAX_CACHE_ENTRY_STATEMENTS: usize = 8;
pub const MAX_CACHE_KEY_ATTRIBUTES: usize = 64;
pub const MAX_CACHE_KEY_VALUE_BYTES: usize = 512;

/// A held reader's original selected entries. The final binding check uses the same native selectors.
pub struct CacheEntryFrame {
    pub focus: CacheEntryMemoryFocus,
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub at: String,
    pub entries: Vec<MssqlCacheEntryMemory>,
}

impl CacheEntryFrame {
    /// Selected cache objects never attest the whole plan cache population.
    pub fn observed_coverage(records: u32) -> culprit_model::StateSourceCoverage {
        culprit_model::StateSourceCoverage::observed(
            crate::read_sources::query_store::CACHE_ENTRY_MEMORY.id.into(),
            records,
            false,
        )
    }
}

/// Exact already-observed statements select a bounded cache investigation. No hash discovers another entry.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CacheEntryMemoryFocus {
    pub context: NativeReadContext,
    pub statements: Vec<CachedStatementContext>,
}

impl CacheEntryMemoryFocus {
    /// Cache entry memory investigations always apply to a writable connected database.
    pub const fn investigation_database_writable(&self) -> Option<bool> {
        Some(true)
    }

    pub fn is_valid(&self) -> bool {
        let mut statements = BTreeSet::new();
        let mut entries = BTreeMap::new();
        self.context.has_qualified_local_owner()
            && matches!(self.context.target, CollectionTarget::Database(_))
            && self.context.target.engine() == crate::ID
            && !self.statements.is_empty()
            && self.statements.len() <= MAX_CACHE_ENTRY_STATEMENTS
            && self.statements.iter().all(|statement| {
                statement.is_valid()
                    && statement.identity.has_plan_handle()
                    && statement.identity.has_sql_handle()
                    && statement.database_id <= i32::MAX as u32
                    && statement.identity.statement_start_bytes <= i32::MAX as u32
                    && statement.identity.plan_generation.parse::<i64>().is_ok()
                    && statement.database_id == self.statements[0].database_id
                    && statement.identity.proof().is_ok_and(|key| statements.insert(key))
                    && match entries
                        .insert(statement.identity.plan_handle.canonical(), statement.identity.sql_handle.canonical())
                    {
                        Some(previous) => previous.is_same(&statement.identity.sql_handle),
                        None => true,
                    }
            })
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let mut statements = self
            .statements
            .iter()
            .map(|statement| Ok((statement.identity.row_name()?.into_text(), statement)))
            .collect::<Result<Vec<_>>>()?;
        statements.sort_by(|left, right| left.0.cmp(&right.0));
        let statements = statements.into_iter().map(|(_, statement)| statement).collect::<Vec<_>>();
        capture_id(&(&self.context.target, &self.context.partition, self.context.database_writable, statements))
    }

    pub(crate) fn matches_capture(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        observed_from: &str,
    ) -> bool {
        *target == self.context.target
            && *partition == self.context.partition
            && ObservationBounds::new(&self.context.observed_until, observed_from).is_some()
    }

    /// The enclosing source must separately bind this focus's target/member/epoch. Within that source, only
    /// exact original statement incarnations are admissible. Newly measured text availability/provenance and a
    /// previously unknown query hash are current observations; they never rewrite this retained original focus.
    pub fn accepts_entry(&self, entry: &MssqlCacheEntryMemory) -> bool {
        self.is_valid() && self.matches_entry(entry)
    }

    fn matches_entry(&self, entry: &MssqlCacheEntryMemory) -> bool {
        entry.is_valid()
            && ObservationBounds::new(&self.context.observed_until, &entry.observed_at).is_some()
            && entry.statements.iter().all(|current| {
                self.statements.iter().any(|original| {
                    original.identity.same_statement(&current.context.identity)
                        && original.database_id == current.context.database_id
                        && (original.source_text_bytes.is_none()
                            || original.source_text_bytes == current.context.source_text_bytes)
                        && original.query_hash.as_deref().is_none_or(|hash| {
                            current
                                .context
                                .query_hash
                                .as_deref()
                                .is_some_and(|current| hash.eq_ignore_ascii_case(current))
                        })
                })
            })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CacheEntryStatement {
    pub context: CachedStatementContext,
    pub statement: DefinitionPayload,
}

impl CacheEntryStatement {
    pub fn is_valid(&self) -> bool {
        self.context.is_valid()
            && self.context.identity.has_plan_handle()
            && self.context.identity.has_sql_handle()
            && self.statement.is_valid()
            && (!self.statement.is_available()
                || self.context.source_text_complete
                    && self.context.source_text_bytes.is_some_and(|bytes| bytes.get() > 0))
    }
}

/// A setting or an ID in whose value one entry differs from another one: `is_cache_key` says so. A type that isn't read
/// has no value, which never proves that two entries are equal or that they differ.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CacheKeyAttribute {
    pub name: String,
    pub native_type: Option<String>,
    pub value: Option<NativeValue>,
}

/// What the server documents as settings, IDs and states. `objectid` isn't here: for a batch it's a hash of the text.
const SHOWN_ATTRIBUTES: [&str; 16] = [
    "set_options",
    "dbid",
    "dbid_execute",
    "user_id",
    "language_id",
    "date_format",
    "date_first",
    "compat_level",
    "status",
    "required_cursor_options",
    "acceptable_cursor_options",
    "merge_action_type",
    "is_replication_specific",
    "optional_spid",
    "optional_clr_trigger_dbid",
    "optional_clr_trigger_objid",
];

impl CacheKeyAttribute {
    /// `code` is the handle of the entry's text. If it's a module, `objectid` is the ID that the catalog has for it.
    pub fn of(code: &Handle, name: String, native_type: Option<String>, value: Option<String>) -> Self {
        let is_shown = SHOWN_ATTRIBUTES.contains(&name.as_str()) || name == "objectid" && code.is_of_a_module();
        let value = value.map(|value| {
            if is_shown {
                NativeValue::Shown(value)
            } else {
                NativeValue::Withheld { original: OriginalName::new(value) }
            }
        });
        Self { name, native_type, value }
    }

    pub fn is_valid(&self) -> bool {
        valid_key(&self.name)
            && self.name.len() <= 128
            && self.native_type.as_deref().is_none_or(|kind| valid_key(kind) && kind.len() <= 128)
            && (self.value.is_none() || self.native_type.is_some())
            && self
                .value
                .as_ref()
                .map(NativeValue::to_compare)
                .is_none_or(|value| value.len() <= MAX_CACHE_KEY_VALUE_BYTES && !value.contains('\0'))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlCacheEntryMemory {
    pub observed_at: String,
    pub plan_handle: Handle,
    pub sql_handle: Handle,
    /// sys.dm_exec_cached_plans.size_in_bytes for the whole object, counted once for all selected statements.
    pub size_bytes: Counter,
    pub cache_object_type: String,
    pub object_type: String,
    /// Native cache lookups. Not executions, compilations or a count of successful plan reuse.
    pub lookup_count: Counter,
    pub reference_count: Counter,
    pub cache_keys: Vec<CacheKeyAttribute>,
    pub statements: Vec<CacheEntryStatement>,
}

impl MssqlCacheEntryMemory {
    pub fn is_valid(&self) -> bool {
        let mut statements = BTreeSet::new();
        let mut attributes = BTreeSet::new();
        canonical_time(&self.observed_at).is_ok()
            && valid_key(&self.cache_object_type)
            && valid_key(&self.object_type)
            && self.cache_keys.len() <= MAX_CACHE_KEY_ATTRIBUTES
            && self.cache_keys.iter().all(|attribute| attribute.is_valid() && attributes.insert(&attribute.name))
            && !self.statements.is_empty()
            && self.statements.len() <= MAX_CACHE_ENTRY_STATEMENTS
            && self.statements.iter().all(|statement| {
                statement.is_valid()
                    && statement.context.identity.plan_handle.is_same(&self.plan_handle)
                    && statement.context.identity.sql_handle.is_same(&self.sql_handle)
                    && statement.context.database_id == self.statements[0].context.database_id
                    && statement.context.identity.proof().is_ok_and(|key| statements.insert(key))
            })
    }

    /// A whole-entry point reference. Handles do not authorize cross-capture continuity or a counter delta.
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let point = canonical_time(&self.observed_at)?;
        let statements = self.statements.iter().map(|statement| Ok(statement.context.identity.row_name()?.into_text()));
        capture_id(&(point, statements.collect::<Result<Vec<_>>>()?))
    }

    pub fn redact(&mut self, grammar: &culprit_model::GrammarProfile) {
        let Self {
            observed_at,
            plan_handle,
            sql_handle,
            size_bytes,
            cache_object_type,
            object_type,
            lookup_count,
            reference_count,
            cache_keys,
            statements,
        } = self;
        public((observed_at, plan_handle, sql_handle, size_bytes, cache_object_type, object_type, lookup_count));
        // An attribute that covers a value withholds itself, as the handles do.
        public((reference_count, cache_keys));
        for CacheEntryStatement { context, statement } in statements {
            public(context);
            statement.redact_for_grammar(grammar);
        }
    }
}

#[cfg(test)]
mod entry_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_entry_coverage_tracks_record_count_and_never_claims_complete_scope() {
        let coverage = CacheEntryFrame::observed_coverage(3);
        assert_eq!(coverage.source, crate::read_sources::query_store::CACHE_ENTRY_MEMORY.id);
        assert_eq!(coverage.records, 3);
        assert_eq!(coverage.state, culprit_model::SourceState::Partial);
        assert!(!coverage.complete_scope);
    }
}
