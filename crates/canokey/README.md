# canokey

Use [CanoKey](https://canokeys.org) over your own PC/SC, USB or NFC transport.
Probe the device, then pass its profile to applet operations. Your application
sends each command and returns the complete response, including SW1/SW2.

```rust,ignore
use canokey::{probe_device, ProbeMode, ProbeOptions, Step};

let mut op = probe_device(ProbeOptions {
    mode: ProbeMode::Piv, ..Default::default()
})?;
let mut step = op.start()?;
while step == Step::Exchange {
    let response = my_card_transmit(op.command()?.as_bytes())?; // your raw transport call
    step = op.advance(&response)?; // response data including SW1/SW2
}
let profile = op.take_result()?;
```

## Features

The default features are `piv`, `openpgp`, `oath` and `ctap`. CTAP includes
ClientPIN, credential management, authenticator configuration and large blobs.
The legacy `clientpin` feature enables `ctap`. Use `x509` for certificate
inspection or `serde` to serialize inspection results.

For PIV with the base API, disable the other default features.

```toml
[dependencies]
canokey = { version = "0.3", default-features = false, features = ["piv"] }
```

Device probing, Admin, NDEF, APDU/TLV codecs and firmware compatibility
remain available with all default features disabled.

- [API documentation](https://docs.rs/canokey)
- [Examples and integration guides](https://github.com/canokeys/libcanokey)
- [Upgrading to 0.3](https://github.com/canokeys/libcanokey/blob/main/docs/design/api-design.md#upgrading-to-03)

License: Apache-2.0
