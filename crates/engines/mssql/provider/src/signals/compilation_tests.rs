use crate::read::NativeRead;
use crate::resources::test_support::FakeRead;

impl NativeRead for &mut FakeRead {}
