//! What T-SQL has in front of a statement or instead of one.

use culprit_model::dialect::CallSyntax;

pub(crate) struct TransactSql;

impl CallSyntax for TransactSql {
    fn declares_parameters(&self, text: &str) -> bool {
        crate::parameter_list::declares_parameters(text)
    }
}
