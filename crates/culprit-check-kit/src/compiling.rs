//! What an engine that compiles its statements says about it, beside the time that every engine measures.
use culprit_model::i18n::CatalogKey;

/// The engine's own texts, for the shared check about statements that spend their time being planned.
#[derive(Clone, Copy, Debug)]
pub struct CompilingWords {
    pub asked_each_run: AskedEachRun,
    pub memory: CompileMemoryWords,
    /// What its counts of compilations leave out.
    pub counts: CatalogKey<'static>,
}

/// For a statement whose own text asks for a new plan on every run.
#[derive(Clone, Copy, Debug)]
pub struct AskedEachRun {
    pub summary: CatalogKey<'static>,
    pub fix: CatalogKey<'static>,
    pub verify: CatalogKey<'static>,
}

/// For a statement whose compilations have a measured size.
#[derive(Clone, Copy, Debug)]
pub struct CompileMemoryWords {
    /// The names of the three figures, by which a saved finding knows them again.
    pub average: &'static str,
    pub last: &'static str,
    pub maximum: &'static str,
    pub caveat: CatalogKey<'static>,
}
