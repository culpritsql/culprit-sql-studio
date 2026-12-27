//! A selected window owns the entire ordered series. Neither comparison nor
//! the final report can substitute a different set of receipts after selection.
use super::super::{
    history::{HistoryPlan, HistoryPopulation, HistoryWorkload, index::HistoryOriginal},
    identity::{RULES_VERSION, SectionIdentity},
    invalid,
};
use super::{HistoryDomain, QueryHistory, SelectedWindow, StatementRanking, WindowCatalog, WindowPart};
use crate::original_projection::analysis::fit_output;
use culprit_model::{
    Engine, Result, derived_diagnosis::DerivedContextIssue, engine_access::EngineAccess, locate_error,
};
use culprit_protocol::{
    CollectedWindowGap, DiagnosticEvidenceRef, MAX_DERIVED_OUTPUT_BYTES, PublishedResourceWindow,
    collected_analysis::CollectedQueryAnalysisResult,
    collected_window::{CollectedQueryWindowAnalysis, CollectedWindowSection},
};
use serde::Serialize;
use std::collections::BTreeMap;

type Checked<Workload, Finding> = (CollectedQueryAnalysisResult<Workload, Finding>, Vec<DerivedContextIssue>);

impl<'a, D: HistoryDomain> SelectedWindow<'a, D> {
    /// Index only the chosen revisions. Split incompatible populations before
    /// checking any section, then enforce one output budget over the whole reply.
    pub fn analyze<Context, Finding, Identity>(
        self,
        check: &dyn Fn() -> Result<()>,
        bind: impl Fn(HistoryOriginal<'a, D>) -> Result<WindowCatalog<Context>>,
        parse: impl Fn(Engine, &str) -> Result<Option<HistoryPlan<D>>>,
        ranking: &impl StatementRanking,
        analyze: impl Fn(
            &QueryHistory<'a, D>,
            &Context,
            &str,
            HistoryPopulation<D>,
        ) -> Result<Checked<HistoryWorkload<D>, Finding>>,
    ) -> Result<CollectedQueryWindowAnalysis<HistoryWorkload<D>, Finding, Identity>>
    where
        Finding: Serialize,
        Identity: Serialize,
    {
        let mut output = CollectedQueryWindowAnalysis {
            rules_version: RULES_VERSION.into(),
            requested: self.requested,
            sections: Vec::new(),
            superseded: self.superseded,
            gaps: self.gaps,
        };
        let mut groups = BTreeMap::new();
        for input in self.inputs {
            check()?;
            let catalog = bind(input.original())?;
            let engine = catalog.engine;
            WindowPart::include(
                &mut groups,
                input.index(None)?,
                catalog,
                |text| parse(engine, text),
                ranking,
                &mut output.gaps,
            )?;
        }
        for group in groups.into_values() {
            for chain in WindowPart::chains(group, &mut output.gaps) {
                check()?;
                output.sections.push(WindowPart::section(
                    chain,
                    &output.requested,
                    &mut output.gaps,
                    check,
                    &parse,
                    ranking,
                    &analyze,
                )?);
            }
        }
        if output.sections.is_empty() {
            output.gaps.push(CollectedWindowGap::NoNativeIntervals);
        }
        check()?;
        fit_output(&mut output, MAX_DERIVED_OUTPUT_BYTES, |window| window.defer_referenced_plans())?;
        Ok(output)
    }
}

impl<'a, D: HistoryDomain, Context> WindowPart<'a, D, Context> {
    /// Only a plan with measurements in this exact input can provide its detail
    /// receipt. Follow the same interval order as the workload merger.
    fn link_plans(&self, references: &mut BTreeMap<String, DiagnosticEvidenceRef>) -> Result<()> {
        let Some(workload) = &self.prepared.workload else { return Ok(()) };
        for variant in workload.queries.iter().flat_map(|query| &query.plans) {
            if !references.contains_key(&variant.id)
                && let Some(reference) = self.source.history.plan_reference(variant)?
            {
                references.insert(variant.id.clone(), reference);
            }
        }
        Ok(())
    }

    fn section<Finding, Identity>(
        mut parts: Vec<Self>,
        requested: &PublishedResourceWindow,
        gaps: &mut Vec<CollectedWindowGap>,
        check: &dyn Fn() -> Result<()>,
        parse: &impl Fn(Engine, &str) -> Result<Option<HistoryPlan<D>>>,
        ranking: &impl StatementRanking,
        analyze: &impl Fn(
            &QueryHistory<'a, D>,
            &Context,
            &str,
            HistoryPopulation<D>,
        ) -> Result<Checked<HistoryWorkload<D>, Finding>>,
    ) -> Result<CollectedWindowSection<HistoryWorkload<D>, Finding, Identity>> {
        let first = parts.first().ok_or_else(|| locate_error!(invalid()))?;
        let source = first.source.clone();
        let owner = EngineAccess::admitted(source.catalog.engine);
        let mut inputs = Vec::with_capacity(parts.len());
        let mut plan_references = BTreeMap::new();
        for part in &parts {
            check()?;
            owner.require_owner(&part.source.history.database().engine)?;
            part.link_plans(&mut plan_references)?;
            inputs.push(part.input());
        }
        let identity =
            SectionIdentity::from_inputs(first.prepared.population.clone(), &inputs, &source.catalog.inputs)?;
        let native_scope_qualified = source.history.source().qualifies_population(&identity.population);
        let statements = Self::take_statements(&mut parts);
        let (mut prepared, comparison) =
            Self::compare(parts, &identity.observed, &inputs, |text| parse(source.catalog.engine, text), check)?;
        if let (Some(workload), Some(statements)) = (&mut prepared.workload, statements) {
            workload.contributors = ranking.rank(statements)?;
        }
        let (analysis, context_issues) =
            analyze(&source.history, &source.catalog.context, &identity.analysis_key, prepared)?;
        check()?;
        if analysis.population != identity.population {
            return Err(locate_error!(invalid()));
        }
        let analysis_id = identity.analysis_id(&analysis.provenance, &comparison.rules_version, requested, gaps)?;
        Ok(CollectedWindowSection {
            engine: source.catalog.engine.id(),
            analysis_id,
            scope_id: identity.scope_id,
            native_scope_qualified,
            population: identity.population,
            observed: identity.observed,
            inputs,
            catalog_inputs: source.catalog.inputs.clone(),
            context_issues,
            plan_references,
            analysis,
            comparison,
        })
    }
}
