//! Bound original selection before running the registered analysis backend.
use culprit_evidence::original_projection::{OriginalProjection, OriginalProjectionTypes, borrow_originals};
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

/// Replay a bounded set of immutable originals. Only the reader can produce a proof.
/// Resolve the primary first, then its supplied context, before running any analysis.
pub fn replay_captures_in<'a, D, Capture, Proof, Reply>(
    primary: &'a Capture,
    context: &[&'a Capture],
    verify: impl Fn(&'a Capture) -> Result<Proof>,
    analyze: impl FnOnce(&[&dyn OriginalProjection<D>]) -> Result<Reply>,
) -> Result<Reply>
where
    D: OriginalProjectionTypes,
    Proof: OriginalProjection<D>,
{
    synthesize_captures_in(primary, context, verify, |proofs| analyze(&borrow_originals(proofs)))
}

#[cfg(test)]
mod tests {
    use super::{MAX_SYNTHESIS_CAPTURES, synthesize_captures_in};
    use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
    use std::cell::RefCell;

    #[test]
    fn replay_keeps_caller_order_and_qualifies_every_original_before_analysis() {
        let visits = RefCell::new(Vec::new());
        let reply = synthesize_captures_in(
            &7,
            &[&42, &11],
            |item| {
                visits.borrow_mut().push(*item);
                Ok(*item)
            },
            |proofs| {
                assert_eq!(visits.borrow().as_slice(), [7, 42, 11]);
                assert_eq!(proofs, visits.borrow().as_slice());
                Ok(proofs.len())
            },
        )
        .unwrap();
        assert_eq!(reply, 3);
    }

    #[test]
    fn failed_or_cancelled_originals_never_reach_an_observer_or_reveal_their_body() {
        let private = "PRIVATE-RETAINED-ORIGINAL-925";
        for failure in [CollectionStop::Cancelled.error(), DeliveryProblem::Integrity.error()] {
            let visits = RefCell::new(Vec::new());
            let result = synthesize_captures_in(
                &"primary",
                &[&private, &"later"],
                |item| {
                    visits.borrow_mut().push(*item);
                    if *item == private {
                        return Err(failure.clone());
                    }
                    Ok(*item)
                },
                |_| -> culprit_model::Result<()> { panic!("failed selection entered analysis") },
            );
            let error = result.unwrap_err();
            assert_eq!(error.detail, failure.detail);
            assert!(!error.message.contains(private));
            assert_eq!(visits.borrow().as_slice(), ["primary", private]);
        }
    }

    #[test]
    fn the_primary_counts_toward_capacity_before_proofs_are_requested() {
        let context = vec![&1; MAX_SYNTHESIS_CAPTURES];
        let error = synthesize_captures_in(
            &1,
            &context,
            |_| -> culprit_model::Result<()> { panic!("read past budget") },
            |_| Ok(()),
        )
        .unwrap_err();
        assert_eq!(error.detail, DeliveryProblem::Capacity.error().detail);
        assert_eq!(
            synthesize_captures_in(&1, &context[1..], |item| Ok(*item), |proofs| Ok(proofs.len())).unwrap(),
            MAX_SYNTHESIS_CAPTURES
        );
    }
}
