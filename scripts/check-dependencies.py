#!/usr/bin/env python3
"""Check transport independence and optional dependencies in packaged APIs."""
import subprocess


def dependencies(package, *features, edges="normal"):
    tree = subprocess.check_output([
        "cargo", "tree", "--locked", "--package", package, "--prefix", "none",
        "--edges", edges, "--target", "all", "--format", "{p}", *features,
    ], text=True)
    return {line.split()[0] for line in tree.splitlines() if line}


def exclude(label, packages, unwanted):
    unexpected = sorted(packages & unwanted)
    if unexpected:
        raise SystemExit(f"{label} includes unexpected dependencies: {unexpected}")


forbidden = {"pcsc", "pcsc-sys", "rusb", "libusb1-sys", "hidapi", "tokio", "async-std",
             "flutter_rust_bridge", "pyo3", "getrandom"}
exclude("canokey", dependencies("canokey", "--all-features", edges="normal,build,dev"), forbidden)

# Separate invocations prevent workspace feature unification from masking leaks.
base = dependencies("canokey", "--no-default-features")
piv = dependencies("canokey-c", "--no-default-features", "--features", "piv")
exclude("base API", base, {"p256", "der", "des", "flate2", "hmac", "pbkdf2", "x509-info"})
exclude("PIV-only C API", piv, {"cbc", "hkdf", "pbkdf2", "sha1", "x509-info"})
exclude("C API", dependencies("canokey-c"), {"cbc", "hkdf", "x509-info"})

# Applications choose the serializer for certificate inspection results.
serde = dependencies("canokey", "--no-default-features", "--features", "serde")
exclude("certificate inspection", serde, {
    "clap", "serde_json", "ciborium", "toml", "uuid", "schemars", "serde_yaml_ng", "rmp-serde",
})
print("Rust and C dependency boundaries verified")
