//! Bound original selection before running the registered analysis backend.
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{MAX_SYNTHESIS_CAPTURES, SynthesisBackend, verify_originals};

pub use culprit_protocol::SynthesisRequest;

pub fn analyze_originals_in<Original: ?Sized, Display, Issue, Backend>(
    backend: &Backend,
    request: SynthesisRequest<'_, Original, Display, Issue>,
) -> Result<Backend::Reply>
where
    Backend: SynthesisBackend<Original, Display, Issue>,
{
    if request.originals.is_empty() || request.originals.len() > MAX_SYNTHESIS_CAPTURES {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    backend.analyze(request)
}

pub fn synthesize_captures_in<'a, Capture, Proof, Reply>(
    primary: &'a Capture,
    context: &[&'a Capture],
    verify: impl Fn(&'a Capture) -> Result<Proof>,
    analyze: impl FnOnce(&[Proof]) -> Result<Reply>,
) -> Result<Reply> {
    let originals = verify_originals(primary, context, MAX_SYNTHESIS_CAPTURES, verify)?;
    analyze(&originals)
}
