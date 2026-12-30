//! Tests that need a real firmware. `cargo xtask qemu` builds this image, boots it on EDK II in
//! QEMU and checks what it prints. It has no global allocator, as a user of the crate may not.
#![cfg_attr(target_os = "uefi", no_main, no_std)]

#[cfg(target_os = "uefi")]
mod firmware;
#[cfg(target_os = "uefi")]
mod pci;
#[cfg(target_os = "uefi")]
mod report;
#[cfg(all(target_os = "uefi", target_arch = "x86_64"))]
mod s3;

#[cfg(target_os = "uefi")]
#[uefi::entry]
fn main() -> uefi::Status {
    if let Err(error) = uefi::helpers::init() {
        return error.status();
    }
    for (name, test) in firmware::TESTS.iter().chain(pci::TESTS) {
        uefi::println!("QEMU-TEST: {name}");
        if let Err(error) = test() {
            panic!("{name}: {error}");
        }
    }
    uefi::println!("QEMU-TEST: firmware tests passed");
    #[cfg(target_arch = "x86_64")]
    {
        uefi::println!("QEMU-TEST: suspending");
        let error = s3::suspend();
        panic!("suspend: {error}");
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        uefi::runtime::reset(
            uefi::runtime::ResetType::SHUTDOWN,
            uefi::Status::SUCCESS,
            None,
        );
        uefi::Status::ABORTED
    }
}

#[cfg(not(target_os = "uefi"))]
fn main() {
    eprintln!("run `cargo xtask qemu` instead");
    std::process::exit(1);
}
