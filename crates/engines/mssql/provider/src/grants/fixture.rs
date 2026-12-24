//! Native result rows shared by the decoder and scripted cache reader.
use super::COLUMNS;
use crate::value::Rec;
use culprit_mssql_knowledge::plan_cache::reads::grants::fixture::layout_row;

pub(crate) fn columns(available: bool) -> Rec {
    layout_row(true, if available { &COLUMNS } else { &[] })
}
