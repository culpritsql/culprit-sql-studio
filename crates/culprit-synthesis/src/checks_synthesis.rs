//! Select eligible originals and publish one bounded replay over the registered native projection.
use culprit_evidence::original_projection::{
    OriginalProjection, SelectedOriginals, references::RefusedOriginal, usable,
};
use culprit_model::{
    AnalysisOrigin, ComponentVersion, Error, Result, Roster, UtcInstant,
    derived_diagnosis::{
        DerivedCatalogProvenance, DerivedCatalogTime, DerivedContextIssue, DerivedDiagnosisCounts,
        DerivedDisplayContext, DerivedInputRole, DerivedOutputCoverage, DerivedOutputCoverageSet, DerivedOutputGap,
        valid_derived_label,
    },
    error_detail::DeliveryProblem,
    locate_error,
    time::canonical_time,
};
use culprit_protocol::{
    AnalyzedHour, MAX_SYNTHESIS_CAPTURES, ProjectedFindings, RefusedEvidence, ReplayOrigin, ReplaySource,
    SynthesisProjection,
    derived_diagnosis::{
        DerivedDiagnosis, DerivedDiagnosisDescription, DerivedFinding, DerivedInputReference, DerivedLeftOut,
    },
    synthesis_output_budget::OutputBudget,
};

pub type SynthesisOutput<P> =
    DerivedDiagnosis<<P as SynthesisProjection>::Finding, <P as SynthesisProjection>::JobIdentity>;

/// The diagnosis, and what a later one has to know of these originals.
pub struct Replayed<P: SynthesisProjection> {
    pub diagnosis: SynthesisOutput<P>,
    pub hours: Vec<AnalyzedHour>,
    pub refused: Vec<RefusedEvidence>,
}

pub struct SynthesisRequest<'a, D: culprit_protocol::RetainedRecord> {
    pub originals: &'a [&'a OriginalProjection<'a, D>],
    /// Those that belong to this analysis and that can't be among the originals.
    pub refused: &'a [RefusedOriginal],
    pub recorded_at: &'a str,
    pub display: &'a DerivedDisplayContext,
    pub context_issues: Vec<DerivedContextIssue>,
    pub roster: &'a Roster,
    pub analyzer: ComponentVersion,
    pub rules_version: &'a str,
}

/// Resolve original clocks and membership before any native interpretation. Keep the saved diagnosis
/// language independent of the caller's current presentation language.
pub fn analyze_originals_in<'a, D, P>(
    request: SynthesisRequest<'a, D>,
    prepare: impl FnOnce(SelectedOriginals<'a, D>, &'a Roster) -> Result<P>,
) -> Result<Replayed<P>>
where
    D: culprit_protocol::RetainedRecord + 'a,
    D::Source: ReplaySource,
    P: SynthesisProjection,
{
    culprit_model::i18n::scope("en", || {
        if !request.display.is_valid() || !valid_derived_label(request.rules_version) {
            return Err(locate_error!(invalid()));
        }
        let selection = SelectedOriginals::check(request.originals)?.with_refused(request.refused)?;
        let (judged, roster) = (selection.primary(), request.roster);
        let mut description = description(request, judged)?;
        let lacks_one = !selection.refused().is_empty();
        if lacks_one && !description.context_issues.contains(&DerivedContextIssue::UnavailableOriginal) {
            description.context_issues.push(DerivedContextIssue::UnavailableOriginal);
        }
        let projection = prepare(selection, roster)?;
        set_time(&mut description, judged.source().server_time(), projection.incidents_seen())?;
        for issue in projection.context_issues() {
            if !description.context_issues.contains(&issue) {
                description.context_issues.push(issue);
            }
        }
        description.change_evaluations = projection.change_evaluations()?;
        if !description.change_evaluations.is_empty() {
            description.output_coverage.changes = DerivedOutputCoverage::Evaluated;
        }
        description.analysis_id = description.expected_analysis_id()?;
        publish(description, projection)
    })
}

fn publish<P: SynthesisProjection>(mut description: DerivedDiagnosisDescription, projection: P) -> Result<Replayed<P>> {
    let mut output = SynthesisOutput::<P>::empty(description.clone());
    let mut budget = OutputBudget::for_replay(&output)?;
    let mut evaluations = crate::evaluation::Evaluations::default();
    let projected = projection.project(&description, &mut evaluations)?;
    description.finding_evaluations = evaluations.finish();
    if projected.incidents.is_some() {
        description.output_coverage.incidents = DerivedOutputCoverage::Evaluated;
    }
    let (coverage, findings) = match projected.findings {
        ProjectedFindings::Evaluated(findings) => (DerivedOutputCoverage::Evaluated, findings),
        ProjectedFindings::Unavailable(reason) => (DerivedOutputCoverage::ContextUnavailable { reason }, Vec::new()),
        ProjectedFindings::EvidenceOnly(used_for) => (DerivedOutputCoverage::EvidenceOnly { used_for }, Vec::new()),
        ProjectedFindings::AwaitsCheck(checks) => (DerivedOutputCoverage::AwaitsCheck { checks }, Vec::new()),
    };
    description.output_coverage.findings = coverage;
    let incidents = projected.incidents.unwrap_or_default();
    // The header needs its room in any case, even if it had to name every row as left out.
    let checks = |findings: &[DerivedFinding<P::Finding>]| {
        findings.iter().map(|row| row.finding.check.to_string()).collect::<Vec<_>>()
    };
    let every_check = checks(&findings);
    description.left_out = DerivedLeftOut::new(incidents.len(), every_check.iter().map(String::as_str));
    budget.admit_header_growth(&output.description, &description)?;
    // Their sources deliver at most some hundred small ones, and a reply has to have all of them.
    for change in &projected.changes {
        budget.admit(change)?;
    }
    let (incidents, other_incidents) = budget.fit(incidents);
    let (findings, unsaved) = findings.into_iter().partition::<Vec<_>, _>(|row| row.finding.has_finite_numbers());
    let (findings, other_findings) = budget.fit(findings);
    let other_checks = [checks(&other_findings), checks(&unsaved)].concat();
    description.left_out = DerivedLeftOut::new(other_incidents.len(), other_checks.iter().map(String::as_str));
    (output.incidents, output.findings, output.changes) = (incidents, findings, projected.changes);
    description.counts = output.counts().ok_or_else(|| DeliveryProblem::Capacity.error())?;
    output.description = description;
    output.validate()?;
    Ok(Replayed { diagnosis: output, hours: projected.hours, refused: projected.refused })
}

/// When it happened, by the server's clock: the time of the capture that was judged, or that of its incidents. An hour that
/// is collected late stays the hour that it was. Whoever knows only the clock of the collector says so.
fn set_time(
    description: &mut DerivedDiagnosisDescription,
    server_time: Option<(&str, &str)>,
    incidents: Option<[UtcInstant; 2]>,
) -> Result<()> {
    let incidents = incidents.as_ref().map(|[first, last]| (first.as_str(), last.as_str()));
    match server_time.or(incidents) {
        Some((from, until)) => {
            description.observed_from = canonical_time(from)?;
            description.observed_until = canonical_time(until)?;
        }
        None => description.context_issues.push(DerivedContextIssue::UnknownServerTime),
    }
    Ok(())
}

fn description<D: culprit_protocol::RetainedRecord>(
    request: SynthesisRequest<'_, D>,
    judged: &OriginalProjection<'_, D>,
) -> Result<DerivedDiagnosisDescription>
where
    D::Source: ReplaySource,
{
    let SynthesisRequest { originals, recorded_at, analyzer, rules_version, display, context_issues, .. } = request;
    let mut inputs = Vec::with_capacity(originals.len());
    for original in originals {
        let start =
            culprit_model::parse_utc_instant(original.collected_from()).map_err(|_| locate_error!(invalid()))?;
        let end = culprit_model::parse_utc_instant(original.collected_until()).map_err(|_| locate_error!(invalid()))?;
        if start > end {
            return Err(locate_error!(invalid()));
        }
        let (role, catalog) = match original.source().replay_origin().ok_or_else(|| locate_error!(invalid()))? {
            ReplayOrigin::Revision => (DerivedInputRole::Revision, None),
            ReplayOrigin::Observation => (DerivedInputRole::Observation, None),
            ReplayOrigin::Catalog { observed_until } => (
                DerivedInputRole::Catalog,
                Some(DerivedCatalogProvenance {
                    observed_from: original.collected_from().into(),
                    observed_until: original.collected_until().into(),
                    native_time: Some(DerivedCatalogTime::Utc { at: canonical_time(observed_until)? }),
                }),
            ),
        };
        inputs.push(DerivedInputReference { capture: original.original().clone(), role, catalog });
    }
    let read_from = canonical_time(judged.collected_from())?;
    let read_until = canonical_time(judged.collected_until())?;
    let unavailable = |reason| DerivedOutputCoverage::ContextUnavailable { reason };
    Ok(DerivedDiagnosisDescription {
        analysis_id: String::new(),
        analyzer,
        rules_version: rules_version.into(),
        language: "en".into(),
        display: display.clone(),
        recorded_at: canonical_time(recorded_at)?,
        observed_from: read_from.clone(),
        observed_until: read_until.clone(),
        judged_read_from: read_from,
        judged_read_until: read_until,
        inputs,
        origin: AnalysisOrigin::RetainedInput,
        input_read_complete: originals.iter().all(|original| original.is_read_complete()),
        finding_evaluations: Default::default(),
        change_evaluations: vec![],
        context_issues,
        counts: DerivedDiagnosisCounts::default(),
        left_out: None,
        output_coverage: DerivedOutputCoverageSet {
            incidents: unavailable(DerivedOutputGap::NoDiagnosticRevisions),
            findings: unavailable(DerivedOutputGap::AnalysisSourceUnavailable),
            changes: unavailable(DerivedOutputGap::CatalogComparisonUnavailable),
        },
    })
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

/// What an analysis says, and the captures that it had to go without.
#[derive(Debug)]
pub struct Replay<Reply> {
    pub reply: Reply,
    pub unusable: Vec<RefusedOriginal>,
}

/// Resolves the judged capture first, then those beside it, and analyzes them together.
///
/// One beside it that can't be used costs only what rests on it. Which rule it breaks doesn't matter, so no rule can be
/// forgotten here: if the analysis fails, the capture with which it begins to fail is the one to go. `analyze` is asked
/// again without it, and gets it among the refused ones, so that an answer can say what it misses. Only an analysis that
/// fails with the judged capture alone fails, and one that the store or a stop ends.
pub fn replay_captures_in<'a, Capture, Proof, Reply>(
    primary: &'a Capture,
    context: &[&'a Capture],
    refused: &[RefusedOriginal],
    verify: impl Fn(&'a Capture) -> Result<Proof>,
    refuse: impl Fn(&'a Capture, Error) -> Result<RefusedOriginal>,
    analyze: impl Fn(&[&Proof], &[RefusedOriginal]) -> Result<Reply>,
) -> Result<Replay<Reply>> {
    if context.len() >= MAX_SYNTHESIS_CAPTURES {
        return Err(DeliveryProblem::Capacity.error());
    }
    let mut originals = vec![(primary, verify(primary)?)];
    let mut unusable = Vec::new();
    for &capture in context {
        match usable(verify(capture))? {
            Ok(proof) => originals.push((capture, proof)),
            Err(why) => unusable.push(refuse(capture, why)?),
        }
    }
    loop {
        let missing = [refused, unusable.as_slice()].concat();
        let first = |count: usize| {
            let proofs = originals.iter().take(count).map(|(_, proof)| proof).collect::<Vec<_>>();
            usable(analyze(&proofs, &missing))
        };
        let why = match first(originals.len())? {
            Ok(reply) => return Ok(Replay { reply, unusable }),
            Err(why) => why,
        };
        let (last, why) = begins_to_fail(originals.len(), why, |count| first(count).map(Result::err))?;
        if last == 1 {
            return Err(why);
        }
        let (capture, _) = originals.remove(last - 1);
        unusable.push(refuse(capture, why)?);
    }
}

/// With how many of them, the judged one first, an analysis begins to fail that fails with all of them. It halves the
/// distance each time, because each try is a whole analysis.
fn begins_to_fail(
    all: usize,
    why: Error,
    fails_with: impl Fn(usize) -> Result<Option<Error>>,
) -> Result<(usize, Error)> {
    let (mut works, mut fails, mut why) = (0, all, why);
    while fails - works > 1 {
        // The judged one alone comes first. If that fails, no other one has to be looked at.
        let count = if works == 0 { 1 } else { usize::midpoint(works, fails) };
        match fails_with(count)? {
            None => works = count,
            Some(reason) => (fails, why) = (count, reason),
        }
    }
    Ok((fails, why))
}

#[cfg(test)]
mod tests {
    use super::{MAX_SYNTHESIS_CAPTURES, replay_captures_in};
    use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
    use std::cell::RefCell;

    #[test]
    fn replay_keeps_caller_order_and_qualifies_every_original_before_analysis() {
        let visits = RefCell::new(Vec::new());
        let reply = replay_captures_in(
            &7,
            &[&42, &11],
            |item| {
                visits.borrow_mut().push(*item);
                Ok(*item)
            },
            |proofs| {
                assert_eq!(visits.borrow().as_slice(), [7, 42, 11]);
                assert_eq!(proofs, [&7, &42, &11]);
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
            let result = replay_captures_in(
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
        let error = replay_captures_in(
            &1,
            &context,
            |_| -> culprit_model::Result<()> { panic!("read past budget") },
            |_| Ok(()),
        )
        .unwrap_err();
        assert_eq!(error.detail, DeliveryProblem::Capacity.error().detail);
        assert_eq!(
            replay_captures_in(&1, &context[1..], |item| Ok(*item), |proofs| Ok(proofs.len())).unwrap(),
            MAX_SYNTHESIS_CAPTURES
        );
    }
}
