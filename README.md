# uefi-extras

[![crates.io](https://img.shields.io/crates/v/uefi-extras.svg)](https://crates.io/crates/uefi-extras)
[![docs.rs](https://img.shields.io/docsrs/uefi-extras)](https://docs.rs/uefi-extras)
[![CI](https://github.com/115dkk/uefi-extras/actions/workflows/ci.yml/badge.svg)](https://github.com/115dkk/uefi-extras/actions/workflows/ci.yml)

The [`uefi`] crate is what UEFI programs in Rust are built on. Some services it exposes only as raw
pointers and `unsafe` calls, and some interfaces of the firmware it does not cover. This crate fills
those gaps on top of it, with its types. It needs no global allocator.

It is independent of the `uefi` project.

| You want to | `uefi` 0.42 offers | This crate |
|---|---|---|
| own pool memory and see an allocation fail | raw `allocate_pool`, or a global allocator that aborts | [`pool`]: `PoolBox`, `PoolVec` |
| own pages | raw `allocate_pages` | [`pages`] |
| share a `static` with a callback | unsafe `raise_tpl` | [`sync`]: `ExclusiveCell`, `TplCell` |
| know the current task priority level | nothing | [`tpl`] |
| run a closure on an event or a timer | an `extern "efiapi"` function and a raw context | [`event`]: `NotifyEvent` |
| wait for a protocol another driver installs | the raw registration | [`event`]: `ProtocolWatch` |
| see who uses a device, take it, give it back | connect and disconnect | [`controller`] |
| replace a function of an installed protocol | nothing | [`hook`] |
| drive a PCI device (`EFI_PCI_IO_PROTOCOL`) | raw bindings in `uefi-raw` | [`pci`]: `PciIo`, with DMA |
| read capabilities, BARs, bridge windows, resize a BAR | nothing | [`pci`] |
| find and reserve MMIO space (GCD) | the GUID of the table | [`dxe`] |
| repeat register writes after S3 sleep | nothing | [`s3`] |
| act on a PCI device before it gets its addresses | nothing | [`host_bridge`] |
| read variables of any size without `alloc` | `get_variable` into your own buffer | [`variable`] |
| read and create `Boot####` options | nothing | [`load_option`] |

## Example

Look at every NVMe controller and count timer ticks meanwhile, without a global allocator and
without a data race:

```rust,no_run
use core::time::Duration;
use uefi::boot::{self, SearchType, TimerTrigger};
use uefi_extras::controller::open_shared;
use uefi_extras::event::NotifyEvent;
use uefi_extras::pci::{PciIo, Space, read_header};
use uefi_extras::sync::TplCell;
use uefi_extras::tpl::NotifyTpl;

static TICKS: TplCell<u32> = TplCell::new(NotifyTpl::Callback, 0);

fn run() -> uefi::Result {
    // SAFETY: the event is dropped before this function returns.
    let timer = unsafe {
        NotifyEvent::timer(NotifyTpl::Callback, |_| {
            let _ = TICKS.with(|ticks| *ticks += 1);
        })
    }?;
    timer.set_timer(TimerTrigger::Periodic(Duration::from_millis(10)))?;

    for &handle in boot::locate_handle_buffer(SearchType::from_proto::<PciIo>())?.iter() {
        // SAFETY: nobody stops the PCI bus driver meanwhile.
        let device = unsafe { open_shared::<PciIo>(handle) }?;
        let nvme = read_header(&*device)?.is_some_and(|header| header.class == 0x01_08_02);
        if !nvme {
            continue;
        }
        // The firmware may number BARs differently from the registers they are in.
        if let Some(bar) = device.bar_region_at(0)? {
            let version: u32 = device.read(Space::Memory, bar.number, 8)?;
            uefi::println!("NVMe {}.{} at {}", version >> 16, version >> 8 & 0xff, device.location()?);
        }
    }
    uefi::println!("{:?} ticks", TICKS.with(|ticks| *ticks));
    Ok(())
}
```

## What it takes care of

Things that are easy to get wrong by hand:

* EDK II numbers BARs, not registers, so after a 64-bit BAR the number in `Mem.Read` is not the
  register. `PciIo::bar_region` finds the right one under either numbering.
* `GetBarAttributes` may answer with DWORD or WORD descriptors. `uefi` panics on them for a root
  bridge, and hand-written readers usually expect only QWORD.
* A capability list can loop, and some chipsets repeat the first 256 bytes of a conventional PCI
  function where extended capabilities would be.
* An event may be closed from inside its own callback. The closure is freed after it returned, and
  a protocol registration that ended with the event is not used again.
* A guard for the task priority level that is dropped out of order leaves the machine at a wrong
  level. The functions here take closures, which cannot be nested wrongly.
* The S3 boot script takes C variable arguments that differ per operation, and encodes configuration
  registers above 255 differently from those below.
* `GetNextVariableName` may overwrite the name it was given when the buffer is too small, and some
  firmware returns the same variable forever.
* `Boot####` numbers may be in use without being listed in `BootOrder`.

## What it does not do

* ACPI tables: use [`acpi`](https://crates.io/crates/acpi). SMBIOS: use
  [`dmidecode`](https://crates.io/crates/dmidecode).
* Reading variable stores, signature lists and firmware volumes from files: use
  [`efikit`](https://crates.io/crates/efikit).
* Writing the firmware itself in Rust: that is [Patina](https://crates.io/crates/patina).

## Safety

`unsafe` marks what the type system cannot see: that the image stays in memory while the firmware
can call into it, that a device has finished before its DMA buffer goes away, and that memory
written on resume is really left alone by the operating system. Register accesses are safe, as in
`uefi`, although a device can be told to overwrite memory.

`ProtocolHook` and `host_bridge::on_controller` change interfaces that belong to other drivers.
That is a last resort, for things the firmware announces in no other way.

## How it is tested

Every change runs

* the unit tests on Linux and Windows against a mock of the boot and runtime services, and the same
  tests under [Miri], which checks the `unsafe` code for undefined behavior;
* a program without an allocator on EDK II in QEMU, on x86-64 and AArch64, in debug and release
  builds. It drives a real (emulated) device with DMA, detaches its driver, and creates boot options.
  A second image is built into the firmware, where it hears the PCI bus driver enumerate devices and
  records a boot script. On x86-64 the machine then goes to sleep, wakes up, and the test reads what
  the script did.

QEMU has no device with a resizable BAR, so that part is tested against register images only.

Run it with `cargo test` and `cargo xtask qemu`. The second needs QEMU and downloads EDK II.

## Versions

The types of `uefi` appear in the functions of this crate, so each release belongs to one version of
it. `uefi_extras::uefi` is that version.

| `uefi-extras` | `uefi` | `uefi-raw` | Rust |
|---|---|---|---|
| 0.1 | 0.42 | 0.18 | 1.95 |

New versions of `uefi` and of Rust are adopted soon after they appear. A release that needs a newer
Rust is not treated as a breaking change. One that needs a newer `uefi` is.

## License

Either of [Apache License, Version 2.0](https://github.com/115dkk/uefi-extras/blob/main/LICENSE-APACHE)
or [MIT license](https://github.com/115dkk/uefi-extras/blob/main/LICENSE-MIT), at your option.
Contributions are accepted under the same terms.

Much of this was first needed by the DXE driver of
[NvStrapsReBar-Tauri](https://github.com/115dkk/NvStrapsReBar-Tauri), which runs on real mainboards.

[`uefi`]: https://crates.io/crates/uefi
[Miri]: https://github.com/rust-lang/miri
[`pool`]: https://docs.rs/uefi-extras/latest/uefi_extras/pool/
[`pages`]: https://docs.rs/uefi-extras/latest/uefi_extras/pages/
[`sync`]: https://docs.rs/uefi-extras/latest/uefi_extras/sync/
[`tpl`]: https://docs.rs/uefi-extras/latest/uefi_extras/tpl/
[`event`]: https://docs.rs/uefi-extras/latest/uefi_extras/event/
[`controller`]: https://docs.rs/uefi-extras/latest/uefi_extras/controller/
[`hook`]: https://docs.rs/uefi-extras/latest/uefi_extras/hook/
[`pci`]: https://docs.rs/uefi-extras/latest/uefi_extras/pci/
[`dxe`]: https://docs.rs/uefi-extras/latest/uefi_extras/dxe/
[`s3`]: https://docs.rs/uefi-extras/latest/uefi_extras/s3/
[`host_bridge`]: https://docs.rs/uefi-extras/latest/uefi_extras/host_bridge/
[`variable`]: https://docs.rs/uefi-extras/latest/uefi_extras/variable/
[`load_option`]: https://docs.rs/uefi-extras/latest/uefi_extras/load_option/
