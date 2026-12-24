use crate::{
    resources::test_support::replace,
    value::{Rec, Val},
};
use culprit_mssql_knowledge::operations::reads::fixture::space_row;
pub(crate) fn temp_space_row() -> Rec {
    replace(&space_row(), &[("database_name", Val::Null)])
}
