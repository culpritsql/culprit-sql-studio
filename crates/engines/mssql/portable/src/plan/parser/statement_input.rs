//! Statement selection inputs after the caller has checked their native capture's identity.

use super::{LocalName, children};
use crate::plan::BatchSlice;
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
    Original {
        namespace: Option<OriginalNamespace<'a>>,
    },
    #[cfg(any(feature = "native-profile", test))]
    StoredRedacted {
        bindings: Option<ExpectedBindings>,
    },
}

pub struct OriginalNamespace<'a> {
    pub database: &'a str,
    pub batch_slice: Option<BatchSlice>,
}

#[cfg(any(feature = "native-profile", test))]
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
    #[cfg(any(feature = "native-profile", test))]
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
