use super::{CaptureView, EvidencePresenter, Result, native, resources, wire};
use super::{EvidenceCapture, NativeIdentity, ReportPartsBuilder, resolve_population};
use crate::presentation::query_history::Fragment;

impl<P: EvidencePresenter> CaptureView<'_, P> {
    pub(super) fn queries(
        &mut self,
        population: Option<&NativeIdentity>,
        pipeline: &dyn ReportPartsBuilder,
    ) -> Result<()> {
        let catalog = self.capture.source().query_history().and_then(|history| history.population_catalog.as_ref());
        let population = resolve_population(catalog, population)?;
        let analysis = crate::collected_evidence::analyze_in(self.capture, population.as_ref(), pipeline, self.roster)?;
        self.output.emit(&analysis, || native::queries(&analysis))
    }

    pub(super) fn statement_work(&mut self) -> Result<()> {
        let analysis = resources::statement_work_in(self.capture, self.roster)?;
        self.output
            .emit_projected(|| wire::statement_work::collected(&analysis), || native::statement_work(&analysis.report))
    }

    pub(super) fn completed_spills(&mut self, definitions: Option<&EvidenceCapture>) -> Result<()> {
        let analysis = resources::completed_spills_in(self.capture, definitions, self.roster)?;
        self.redacted_projection(
            &analysis.context,
            |policy| {
                let report = wire::completed_spills::value(&analysis.report, policy)?;
                let mut reply = wire::collected_section(&analysis.context, report);
                if let Some(context) = &analysis.definition_context {
                    reply["definition_context"] = wire::collected_context(context);
                }
                Ok(reply)
            },
            || native::completed_spills(&analysis.report),
        )
    }

    pub(super) fn runtime_fragments(&mut self) -> Result<()> {
        let report = resources::query_runtime_fragments_in(self.capture, self.roster)?;
        self.query_fragment(|| Fragment::Runtime(&report))
    }

    pub(super) fn query_wait_fragments(&mut self) -> Result<()> {
        let report = resources::query_wait_fragments_in(self.capture, self.roster)?;
        self.query_fragment(|| Fragment::Waits(&report))
    }

    pub(super) fn page_server_reads(&mut self, definitions: Option<&EvidenceCapture>) -> Result<()> {
        let analysis = resources::page_server_reads_in(self.capture, definitions, self.roster)?;
        self.redacted_projection(
            &analysis.context,
            |policy| wire::page_server_reads::collected(&analysis, policy),
            || native::collected_page_server_reads(&analysis),
        )
    }

    pub(super) fn statement_grants(&mut self) -> Result<()> {
        let analysis = resources::statement_grants_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::statement_grants(&analysis.report))
    }

    pub(super) fn cache_entry_memory(&mut self, baseline: Option<&EvidenceCapture>) -> Result<()> {
        let analysis = resources::cache_entry_memory_in(self.capture, baseline, self.roster)?;
        self.output.emit(&analysis, || native::cache_entry_memory(&analysis.report))
    }

    pub(super) fn runtime_distributions(&mut self) -> Result<()> {
        let analysis = resources::runtime_distributions_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::runtime_distributions(&analysis.report))
    }

    pub(super) fn cached_plans(&mut self) -> Result<()> {
        let analysis = resources::cached_plans_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::cached_plans(&analysis.report))
    }

    pub(super) fn compilation(
        &mut self,
        baseline: Option<&EvidenceCapture>,
        definitions: Option<&EvidenceCapture>,
    ) -> Result<()> {
        let analysis = resources::compilation_in(self.capture, baseline, definitions, self.roster)?;
        self.redacted_projection(
            &analysis.context,
            |policy| {
                let report = wire::compilation_value(&analysis.report, policy)?;
                let mut reply = wire::collected_section(&analysis.context, report);
                if let Some(context) = &analysis.baseline_context {
                    reply["baseline_context"] = wire::collected_context(context);
                }
                if let Some(context) = &analysis.definition_context {
                    reply["definition_context"] = wire::collected_context(context);
                }
                Ok(reply)
            },
            || native::collected_compilation(&analysis),
        )
    }

    pub(super) fn compiler_admission(&mut self) -> Result<()> {
        let analysis = resources::compiler_admission_in(self.capture, self.roster)?;
        self.redacted_section(
            &analysis.context,
            |policy| wire::compiler_admission_value(&analysis.report, policy),
            || native::compiler_admission(&analysis.report),
        )
    }

    fn query_fragment<'a>(&mut self, fragment: impl Fn() -> Fragment<'a>) -> Result<()> {
        self.output.emit_projected(|| fragment().public_json(), || native::query_history_fragment(fragment()))
    }
}
