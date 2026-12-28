use super::{
    CaptureView, EvidencePresenter, NativeIdentity, ReportPartsBuilder, Result, native, resolve_population, resources,
    wire,
};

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

    pub(super) fn cached_plans(&mut self) -> Result<()> {
        let analysis = resources::cached_plans_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::cached_plans(&analysis.report))
    }
}
