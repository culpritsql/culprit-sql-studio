use culprit_core::{Engine, Roster};

fn main() {
    let roster = Roster::new([Engine::Sqlite]).unwrap();
    let projected: serde_json::Value = serde_json::json!({"engine": Engine::Mysql});
    let _ = roster.admit_value(&projected);
}
