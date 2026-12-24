use super::*;
use crate::read::NativeRead;
use culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::{
    Io, MAX_REQUEST_CAPTURE_FUTURE_BYTES,
};

impl NativeRead for Io {}
#[test]
fn actual_native_request_future_and_output_are_bounded_without_constructing_or_polling_a_client() {
    fn future_bytes<Arguments, Function, Future>(_: Function) -> usize
    where
        Function: FnOnce(Arguments) -> Future,
    {
        std::mem::size_of::<Future>()
    }
    let bytes = future_bytes(
        |(reader, origin): (&'static mut ActivityReader<crate::read::ReadSession>, RequestOrigin<'static>)| {
            reader.read_current_request_work(origin)
        },
    );
    assert!(bytes <= MAX_REQUEST_CAPTURE_FUTURE_BYTES, "actual NativeRead request future: {bytes} bytes");
    const MAX_REQUEST_CAPTURE_OUTPUT_BYTES: usize = 4 * 1024;
    let output_bytes = std::mem::size_of::<Result<NativeCurrentWorkRead>>();
    assert!(output_bytes <= MAX_REQUEST_CAPTURE_OUTPUT_BYTES, "actual request output: {output_bytes} bytes");
}
