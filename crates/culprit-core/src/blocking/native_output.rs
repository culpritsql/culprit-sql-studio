pub use culprit_protocol::activity::NativeBlockingOwnerContext;

#[cfg(test)]
mod tests {
    #[test]
    fn native_output_meaning_is_explicit_per_engine_and_never_a_generic_elapsed_or_client_read_inference() {
        let roster = culprit_portable_roster::builtin_roster();
        assert_eq!(
            crate::engines::native_spec_for_id(&crate::engine_ids::MSSQL).native_wait_mechanism("ASYNC_NETWORK_IO"),
            Some(crate::telemetry::WaitMechanism::ClientResultOutput)
        );
        for engine in roster.engines().map(|owner| owner.id()) {
            let expected =
                (engine == crate::engine_ids::POSTGRES).then_some(crate::telemetry::WaitMechanism::ClientResultOutput);
            assert_eq!(
                crate::engines::native_spec_for_id(&engine).native_wait_mechanism("Client: ClientWrite"),
                expected,
                "{engine:?}"
            );
            assert_eq!(
                crate::engines::native_spec_for_id(&engine).native_wait_mechanism("Client: ClientRead"),
                None,
                "{engine:?}"
            );
        }
    }
}
