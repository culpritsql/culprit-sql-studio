#[cfg(test)]
mod tests {
    #[test]
    fn native_output_meaning_is_explicit_per_engine_and_never_a_generic_elapsed_or_client_read_inference() {
        let roster = culprit_portable_roster::builtin_roster();
        assert_eq!(
            crate::engines::native_spec_for_id(&culprit_portable_roster::engine_ids::MSSQL)
                .waits()
                .rules
                .mechanism("ASYNC_NETWORK_IO"),
            Some(culprit_model::waits::WaitMechanism::ClientResultOutput)
        );
        for engine in roster.engines().map(|owner| owner.id()) {
            let expected = (engine == culprit_portable_roster::engine_ids::POSTGRES)
                .then_some(culprit_model::waits::WaitMechanism::ClientResultOutput);
            assert_eq!(
                crate::engines::native_spec_for_id(&engine).waits().rules.mechanism("Client: ClientWrite"),
                expected,
                "{engine:?}"
            );
            assert_eq!(
                crate::engines::native_spec_for_id(&engine).waits().rules.mechanism("Client: ClientRead"),
                None,
                "{engine:?}"
            );
        }
    }
}
