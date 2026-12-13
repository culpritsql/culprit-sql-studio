//! Index-set shape: indexes that overlap a better-used one, tables carrying many indexes under heavy writes, and tables
//! read in full over and over. Every engine where the statistics exist.

use crate::{Finding, IndexStat, QueryStat};
use culprit_model::Capability;
use culprit_model::finding::{Category, CheckInfo};

use crate::analysis::indexes::scan_groups_in;

use crate::analysis::support::*;

mod over_indexed;
mod overlapping_index;
mod scan_heavy;

pub(crate) use over_indexed::{OverIndexedCheck, over_indexed_declaration};
pub(crate) use overlapping_index::{
    OverlappingIndexCheck, overlapping_index_declaration, overlapping_index_finding_id,
};
pub(crate) use scan_heavy::{ScanHeavyCheck, bind};

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &[&OverlappingIndexCheck, &OverIndexedCheck, &ScanHeavyCheck];
