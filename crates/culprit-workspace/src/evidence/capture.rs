//! Native binding of the source-free primary and companion reader.
pub use culprit_warehouse::evidence::{CompanionReadPlan, DefinitionRead, ReadPlan};
pub use culprit_warehouse::replay::capture::read_captures;
pub type ReadCaptures = culprit_warehouse::replay::capture::ReadCaptures<culprit_core::evidence::NativeRange>;
