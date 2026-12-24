use crate::row::NativeRow;
use crate::statement_origin::{Provenance, read_in};

pub fn read(row: &NativeRow, text: Option<&str>) -> Provenance {
    read_in(row, text, crate::test_support::engine().grammar())
}
