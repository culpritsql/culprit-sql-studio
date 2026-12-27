//! The sources of this package as a test reads them, to hold every statement in them to one rule.
use std::{collections::BTreeMap, path::Path};

/// Each file under `src` without its comments and its own tests. Files with tests or fixtures are left out.
pub(crate) fn shipped_sources() -> BTreeMap<String, String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = BTreeMap::new();
    add(&root, &root, &mut found);
    assert!(found.len() > 100, "the sources of this package");
    found
}

fn add(directory: &Path, root: &Path, found: &mut BTreeMap<String, String>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.strip_prefix(root).unwrap().to_str().unwrap().replace('\\', "/");
        if name.contains("test") || name.contains("fixture") {
            continue;
        }
        if path.is_dir() {
            add(&path, root, found);
        } else if name.ends_with(".rs") || name.ends_with(".sql") {
            let source = std::fs::read_to_string(&path).unwrap();
            let shipped = source.split("#[cfg(test)]\nmod tests {").next().unwrap();
            let lines = shipped.lines().filter(|line| !line.trim_start().starts_with("//"));
            found.insert(name, lines.collect::<Vec<_>>().join("\n"));
        }
    }
}
