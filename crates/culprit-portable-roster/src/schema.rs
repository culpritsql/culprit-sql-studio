//! The canonical schema writer, independent of recursive TypeScript exports.

use super::{builtin_roster, entries::TYPESCRIPT_SCHEMAS};
use culprit_model::{Ability, Roster};
use serde::{Serialize, Serializer, ser::SerializeMap};
use std::{fs, io, path::Path};

struct OrderedFacts<'a>(&'a Roster);

impl Serialize for OrderedFacts<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let engines = self.0.engines();
        let mut map = serializer.serialize_map(Some(engines.len()))?;
        for engine in engines {
            map.serialize_entry(&engine.id(), &engine.facts())?;
        }
        map.end()
    }
}

fn write_schemas(directory: &Path, facts: &str) -> io::Result<()> {
    fs::create_dir_all(directory)?;
    for (filename, contents) in TYPESCRIPT_SCHEMAS {
        fs::write(directory.join(filename), contents)?;
    }
    fs::write(directory.join("engines.json"), facts)
}

fn engine_facts_json(roster: &Roster) -> String {
    serde_json::to_string_pretty(&OrderedFacts(roster)).expect("serialize built-in engine facts") + "\n"
}

#[test]
fn engine_facts_are_exported_for_the_app() {
    let roster = builtin_roster();
    for engine in roster.engines() {
        for ability in Ability::ALL {
            if !engine.spec().abilities().has(ability) {
                assert!(!engine.spec().refusal(ability).message.is_empty(), "{engine} {ability:?}");
            }
        }
    }

    let generated = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../app/src/gen/engines.json");
    assert_eq!(engine_facts_json(&roster), fs::read_to_string(generated).unwrap());
}

#[test]
fn export_roster_bindings() {
    if let Some(directory) = std::env::var_os("CULPRIT_ROSTER_EXPORT_DIR") {
        write_schemas(Path::new(&directory), &engine_facts_json(&builtin_roster())).expect("write roster schemas");
    }
}
