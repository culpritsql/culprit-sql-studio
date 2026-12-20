use culprit_model::{EngineId, Roster};
use serde::{Serialize, Serializer};

struct ProjectedReply(EngineId);

impl Serialize for ProjectedReply {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&culprit_model::wire_name(&self.0))
    }
}

fn project(roster: &Roster, engine: EngineId) {
    let _ = roster.admit_value(&ProjectedReply(engine)); //~ ERROR
}

fn main() {}
