# Contributing

- `cargo test` runs the unit tests against the mock firmware in `src/mock.rs`, and the examples.
- `cargo xtask qemu` runs the program and the driver in `qemu/` on EDK II. It needs QEMU, from `PATH`
  or from the directory in `QEMU_DIR`, and downloads EDK II once.
- `cargo +nightly miri test --lib` with `MIRIFLAGS=-Zmiri-permissive-provenance` checks the `unsafe`
  code.

What the firmware does belongs into `qemu/`, what the crate does with an odd answer of the firmware
belongs into a unit test. An `unsafe` block holds one unsafe operation and says why it is allowed.

A release is a commit on `main` that raises the version and has a section in `CHANGELOG.md`, and a
tag `v` plus the version on it. The workflow does the rest.
