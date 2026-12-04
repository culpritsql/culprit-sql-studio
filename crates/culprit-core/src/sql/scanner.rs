//! Shared lossless scanner from Model.

pub(crate) use culprit_model::sql::scanner::{
    RawSpan, ScanOptions, has_apparent_inner_block_opener, number_end_bytes, scan_spans,
};
