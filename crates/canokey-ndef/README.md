# canokey-ndef

Read or replace the single NDEF message on a CanoKey. Most applications
can use [`canokey::ndef`](https://docs.rs/canokey)
with a probed device profile. Use this crate directly for standalone NDEF access.

Use `read_capability_with_profile` to check capacity and write access.
`read_message_with_profile` and `write_message_with_profile` handle file
selection and chunking. Your application exchanges the APDUs.

An empty write clears the message. If a write loses its response, read the
message again before deciding whether to retry.

- [API and read example](https://docs.rs/canokey-ndef)
- [NDEF limits and errors](https://github.com/canokeys/libcanokey/blob/main/docs/design/api-design.md#ndef)

License: Apache-2.0
