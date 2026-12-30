# Changelog

This project follows [Semantic Versioning](https://semver.org). A release that needs a newer Rust is
not a breaking change, one that needs a newer `uefi` is.

## 0.1.1 - 2026-12-30

- The documentation of `controller::open_shared` says which protocols it suits.
- The first release that GitHub Actions publishes, without a stored token.

## 0.1.0 - 2026-12-30

First release, for `uefi` 0.42.

- `pool`: `PoolBox` and `PoolVec`, owned pool memory whose allocations report failure.
- `pages`: `Pages`, owned and zeroed pages.
- `tpl`: the current task priority level, and `with_raised`.
- `sync`: `ExclusiveCell`, `TplCell` and `BspOnly`, for state in a `static` that callbacks reach.
- `event`: `NotifyEvent`, an event with a closure, and `ProtocolWatch`.
- `controller`: `open_shared`, which disturbs no driver, who has a protocol open, and
  `DetachedController`.
- `hook`: `ProtocolHook`, one replaced function in every instance of a protocol.
- `pci`: `PciIo` with BAR access, attributes and DMA, and the `ConfigSpace` trait with headers,
  capabilities, BARs, bridge windows and the Resizable BAR capability.
- `dxe`: the DXE services table, with the maps of memory and I/O space and reservations in them.
- `s3`: `S3SaveState` with a typed function per boot script operation, and `RecordedConfig`.
- `host_bridge`: `on_controller`, which hears of PCI functions before they get their addresses.
- `variable`: reading and listing variables in pool memory, and the state of Secure Boot.
- `load_option`: reading and writing `Boot####`, `Driver####` and `SysPrep####` options.
