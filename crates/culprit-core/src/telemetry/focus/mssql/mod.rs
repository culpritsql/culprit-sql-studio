//! SQL Server focused request follow-ups.
use super::*;

mod compiler_admission;
pub use compiler_admission::{ActivityCompilationAdmissionFocusResult, CompilationAdmissionMembership};
mod question;
pub use question::MssqlDiagnosticFocus;
mod recipes;
pub use recipes::MssqlFocusedRecipeKind;

mod page_tasks;
pub use page_tasks::ActivityRequestSelector;
