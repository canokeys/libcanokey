# canokey-c

Experimental C ABI (version 0.1) for the CanoKey host protocol library. It
exposes the `canokey` Rust API to C consumers through opaque caller-owned profile
and operation handles, query-size/copy getters, and caller-owned POD errors.
The library performs no I/O: the caller owns the transport and feeds complete
APDU exchanges to each operation.

## Building and linking

The crate builds as a `cdylib`, `staticlib`, and `rlib`. Build the shared or
static library with Cargo:

```sh
cargo build -p canokey-c --locked
```

The C header `include/canokey.h` is the authoritative interface. A runnable,
offline example lives at `examples/probe.c`; from the repository root, run
`bash scripts/run-c-example.sh` to build the library, compile the example
against the header, and execute it.

## Feature flags

The default build exports PIV, Admin, OATH and OpenPGP. Device probing
and PIV are always available. With defaults disabled, enable `admin`,
`oath` or `openpgp` to add their entry points. The common header declares
all functions, so link a build that includes every applet you use.

Build a PIV-only library with this command.

```sh
cargo build -p canokey-c --no-default-features --features piv --locked
```

## Integration

The [PKCS#11 guide](https://github.com/canokeys/libcanokey/blob/main/docs/guides/pkcs11-integration.md)
covers transaction ownership, signing and error mapping.

License: Apache-2.0
