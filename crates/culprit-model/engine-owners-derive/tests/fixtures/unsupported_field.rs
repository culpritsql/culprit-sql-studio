use culprit_model::EngineOwners;

struct Unsupported;

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = u8)]
struct Record {
    hidden: Option<Unsupported>,
}

fn main() {}
