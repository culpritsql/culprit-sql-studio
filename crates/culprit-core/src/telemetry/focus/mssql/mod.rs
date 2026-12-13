//! SQL Server focused request follow-ups.

mod compiler_admission;
pub use compiler_admission::ActivityCompilationAdmissionFocusResult;
mod question;
pub use question::MssqlDiagnosticFocus;

mod page_tasks;
