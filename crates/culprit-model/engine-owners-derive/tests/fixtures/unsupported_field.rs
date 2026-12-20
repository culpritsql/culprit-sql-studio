use culprit_model::EngineOwners;

struct Unsupported;

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = u8)]
struct Record {
    hidden: Option<Unsupported>, //~ ERROR
}

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = u8)]
struct Row(Unsupported); //~ ERROR

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = u8)]
enum Entry {
    Named {
        contents: Option<Unsupported>, //~ ERROR
    },
    Value(Unsupported), //~ ERROR
}

fn main() {}
