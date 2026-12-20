use culprit_model::{EngineId, Roster};

fn project(roster: &Roster, engine: EngineId) {
    let projected: serde_json::Value = serde_json::json!({"engine": engine});
    let _ = roster.admit_value(&projected); //~ ERROR
}

fn main() {}
