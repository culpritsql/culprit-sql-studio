use culprit_model::EngineOwners;

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = u8, owner = Self::owner)]
enum Tagged {
    Recorded,
    AdditionalFormat,
}

impl Tagged {
    fn owner(&self) -> Option<u8> {
        match self { //~ ERROR
            Self::Recorded => Some(1),
        }
    }
}

fn main() {}
