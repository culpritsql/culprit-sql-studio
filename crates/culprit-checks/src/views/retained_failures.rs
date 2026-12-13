//! Coverage and reporting shared by retained native log families.
use culprit_check_kit::sections::{SectionTitle, failures::NativeFailureBuffer};
use culprit_model::{Error, Result, SourceOutcome, format, locate_error, message, t};
use culprit_protocol::{DiagnosticInputQualification, reports::retained_failure_report::RetainedFailureReport};

pub const REPORT_TITLE: SectionTitle = SectionTitle::new(culprit_model::catalog_key!("view.native_failures.title"));

pub fn explain<Source>(
    evidence: &dyn NativeFailureBuffer,
    source: Option<&SourceOutcome>,
    input: DiagnosticInputQualification<Source>,
) -> Result<RetainedFailureReport<Source>> {
    let buffer = evidence.source();
    if !evidence.is_valid() || !buffer.accepts(source) {
        return Err(locate_error!(Error::invalid(t!("view.native_failures.invalid_capture"))));
    }
    let limitations = buffer.limitations(
        vec![
            message!("view.native_failures.limit.coverage").into(),
            message!("view.native_failures.limit.attribution").into(),
            message!("view.native_failures.limit.messages").into(),
        ],
        evidence.limitations(),
        source,
    );
    let summary = if buffer.count == 0 {
        t!("view.native_failures.summary.empty")
    } else {
        t!("view.native_failures.summary.retained", n = buffer.count, count = format::count(buffer.count as f64))
    };
    Ok(RetainedFailureReport::new(input, source, REPORT_TITLE.display(), summary, limitations, evidence.entries()))
}
