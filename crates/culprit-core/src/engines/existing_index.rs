use crate::{Dialect, Fix, IndexStat, ResolvedServer, ServerInfo, format, t};

pub enum ExistingIndexAdvice {
    /// Advice for the existing index, with a runnable statement when the engine permits one.
    Applicable(Fix),
    /// No statement can do it in place without changing what the index is; the sentence says why, so the caller can
    /// suggest a separate index instead.
    Refused(String),
}

/// The original definition and the subset of requested columns it still lacks.
pub struct ExistingIndexChange<'a> {
    server: ResolvedServer<'a>,
    pub index: &'a IndexStat,
    pub requested: &'a [String],
    missing: Vec<String>,
}

impl<'a> ExistingIndexChange<'a> {
    pub fn new(server: ResolvedServer<'a>, index: &'a IndexStat, requested: &'a [String]) -> Self {
        Self { server, index, requested, missing: index.missing_includes(requested) }
    }

    pub fn server(&self) -> &'a ServerInfo {
        self.server.wire()
    }

    pub(super) fn admitted_server(&self) -> ResolvedServer<'a> {
        self.server
    }

    pub fn missing(&self) -> &[String] {
        &self.missing
    }

    pub(super) fn definition_refusal(&self) -> Option<String> {
        if self.missing.is_empty() {
            return Some(t!(
                "common.widen_index.held",
                index = &self.index.name,
                columns = format::list(self.requested)
            ));
        }
        if self.index.is_clustered {
            return Some(t!("common.widen_index.clustered", index = &self.index.name));
        }
        if self.index.is_primary_key {
            return Some(t!("common.widen_index.primary_key", index = &self.index.name));
        }
        None
    }

    pub(super) fn restore(&self, sql: Option<String>, mut summary: String) -> ExistingIndexAdvice {
        if !self.missing.is_empty() {
            summary.push(' ');
            summary.push_str(&t!(
                "common.bring_back.wanted",
                n = self.missing.len(),
                columns = format::list(&self.missing)
            ));
        }
        ExistingIndexAdvice::Applicable(Fix { summary, sql, cost: None })
    }

    pub(super) fn separate_index(&self, reason: impl FnOnce() -> String) -> ExistingIndexAdvice {
        ExistingIndexAdvice::Refused(self.definition_refusal().unwrap_or_else(reason))
    }

    pub(super) fn qualified_name(&self, dialect: &dyn Dialect) -> String {
        dialect.qualified(&[&self.index.schema, &self.index.name]).unwrap_or_else(|_| "…".to_owned())
    }
}
