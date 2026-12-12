//! Statement selection inputs after the caller has checked their native capture's identity.

use super::{LocalName, children};
use culprit_model::plan_facts::{RelationalInput, RelationalInputKind, RelationalInputProvenance};
use roxmltree::Node;
use std::collections::BTreeMap;

pub struct StatementInput<'a> {
    pub query_hash: Option<&'a str>,
    pub text: Option<&'a str>,
    pub table_parameters: Option<&'a BTreeMap<String, Vec<String>>>,
    pub origin: StatementOrigin<'a>,
}

pub enum StatementOrigin<'a> {
    Original { namespace: Option<OriginalNamespace<'a>> },
    StoredRedacted { bindings: Option<ExpectedBindings> },
}

pub struct OriginalNamespace<'a> {
    pub database: &'a str,
    pub batch_slice: Option<BatchSlice>,
}

pub enum ExpectedBindings {
    /// Carry the failed check to the point where the parsed operator bindings are compared.
    Invalid,
    Checked(Vec<(u32, RelationalInput)>),
}

impl StatementInput<'_> {
    pub(super) fn matches_original_statement(&self, statement: Node<'_, '_>) -> bool {
        statement.has_tag_name_local("StmtSimple")
            && children(statement, "QueryPlan").take(2).count() == 1
            && statement.attribute("StatementText").is_some_and(|native| self.matches_original_text(native))
            && statement
                .attribute("QueryHash")
                .zip(self.query_hash)
                .is_some_and(|(native, observed)| native.eq_ignore_ascii_case(observed))
    }

    pub(super) fn matches_original_text(&self, native: &str) -> bool {
        let Some(original) = self.text else {
            return false;
        };
        if native.trim() == original.trim() {
            return true;
        }
        // Only a qualified original namespace may supply a full-batch fallback.
        matches!(
            self.origin,
            StatementOrigin::Original { namespace: Some(OriginalNamespace { batch_slice: Some(slice), .. }) }
                if slice.statement(native).is_ok_and(|selected| selected == original)
        )
    }

    pub(super) fn module_parameter(&self, statement: Node<'_, '_>, name: &str) -> Option<RelationalInput> {
        (self.table_parameters.is_some_and(|table_parameters| table_parameters.contains_key(name))
            && self.matches_original_statement(statement))
        .then_some(RelationalInput {
            kind: RelationalInputKind::TableValuedParameter,
            provenance: RelationalInputProvenance::NativeParameterMetadata,
        })
    }

    /// Whether any table-valued parameter of the module could be `name`. Variable names compare by the server's
    /// collation, which a stored plan does not carry, so any case-insensitive match counts (fails closed).
    pub(super) fn may_name_table_parameter(&self, name: &str) -> bool {
        let folded = |text: &str| text.chars().flat_map(char::to_lowercase).collect::<Vec<_>>();
        self.table_parameters.is_some_and(|table_parameters| {
            let name = folded(name);
            table_parameters.keys().any(|parameter| folded(parameter) == name)
        })
    }

    pub(super) fn is_original(&self) -> bool {
        matches!(self.origin, StatementOrigin::Original { .. })
    }
}

#[derive(Clone, Copy)]
pub struct BatchSlice {
    pub source_bytes: usize,
    pub start_bytes: u32,
    pub end_bytes: i32,
}

pub enum BatchSliceError {
    Empty,
    Invalid,
}

impl BatchSlice {
    pub fn statement(self, text: &str) -> Result<String, BatchSliceError> {
        let utf16 = text.encode_utf16().collect::<Vec<_>>();
        let bytes = utf16.len() * 2;
        if self.source_bytes != bytes {
            return Err(BatchSliceError::Invalid);
        }
        let start = self.start_bytes as usize / 2;
        let end = match self.end_bytes {
            -1 => utf16.len(),
            offset if offset >= 0 && offset as usize <= bytes => (offset as usize / 2 + 1).min(utf16.len()),
            _ => return Err(BatchSliceError::Invalid),
        };
        let selected = utf16.get(start..end).ok_or(BatchSliceError::Invalid)?;
        let statement = String::from_utf16(selected).map_err(|_| BatchSliceError::Invalid)?;
        if statement.trim().is_empty() { Err(BatchSliceError::Empty) } else { Ok(statement) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_slice_uses_utf16_and_checks_the_complete_prefix() {
        let text = "SELECT N'😀';SELECT 1";
        let prefix = "SELECT N'😀';";
        let slice = BatchSlice {
            source_bytes: text.encode_utf16().count() * 2,
            start_bytes: (prefix.encode_utf16().count() * 2) as u32,
            end_bytes: -1,
        };
        assert_eq!(slice.statement(text).ok().as_deref(), Some("SELECT 1"));
        assert!(slice.statement(prefix).is_err());
    }
}
