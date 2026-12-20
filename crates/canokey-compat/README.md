# canokey-compat

CanoKey firmware compatibility rules and immutable capability profiles.

Build a `DeviceProfile` from Admin firmware and model text, PIV version and
algorithm configuration. Query `kind()` and `capabilities()` for hardware,
`medium()` for the caller-reported link, and `applet_enabled()` for switch
observations. Use it to resolve PIV algorithm IDs and query
capabilities on supported historical firmware and the 3.1.x and 4.0.x series.
Each `CapabilityStatus` reports `Supported`, `Unsupported` or `Unknown` along
with the evidence behind the decision.

Most applications should depend on the
[`canokey`](https://crates.io/crates/canokey) facade crate instead, which
probes a device and builds a profile for you. Depend on `canokey-compat`
directly only when you construct a `DeviceProfile` manually from observations
you obtained yourself, or when you need to inspect capability evidence without
the facade.

- Documentation: <https://docs.rs/canokey-compat>
- Repository: <https://github.com/canokeys/libcanokey>

The full compatibility model lives in
[`docs/design/api-design.md`](https://github.com/canokeys/libcanokey/blob/main/docs/design/api-design.md#profiles-and-probing)
in the repository.

License: Apache-2.0
