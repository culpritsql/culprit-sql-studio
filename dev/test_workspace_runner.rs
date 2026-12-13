//! Standalone entry used by Python development scripts. It has no Cargo dependencies.
#[path = "../crates/culprit-process/src/fixture/launcher.rs"]
mod launcher;

fn main() -> std::io::Result<()> {
    launcher::run()
}
