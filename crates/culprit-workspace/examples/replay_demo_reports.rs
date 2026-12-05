//! Replay the checked-in demo inputs for the fixture generator.
use std::io;
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let roster = culprit_portable_roster::builtin_roster();
    let reports = culprit_core::i18n::scope("en", || {
        std::env::args_os()
            .skip(1)
            .map(|path| culprit_workspace::reading::open_in(Path::new(&path), &roster))
            .collect::<culprit_core::Result<Vec<_>>>()
    })?;
    serde_json::to_writer(io::stdout().lock(), &reports)?;
    Ok(())
}
