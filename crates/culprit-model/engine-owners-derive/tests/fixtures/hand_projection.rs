use culprit_core::{Engine, Roster};
use serde::{Serialize, Serializer};

struct ProjectedReply(Engine);

impl Serialize for ProjectedReply {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&culprit_core::wire_name(&self.0))
    }
}

fn main() {
    let roster = Roster::new([Engine::Sqlite]).unwrap();
    let _ = roster.admit_value(&ProjectedReply(Engine::Mysql));
}
