use culprit_model::{EngineOwners, OwnerVisitor};

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, generic_id)]
enum Form<T> {
    Next(Box<Self>),
    Leaf(T),
}

fn main() {
    OwnerVisitor::walk(&Form::Next(Box::new(Form::Leaf(1u8))), &mut |_: &u8| true).unwrap();
}
