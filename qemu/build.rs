fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("uefi") {
        // The firmware keeps a driver in memory after its entry point has returned.
        println!(
            "cargo::rustc-link-arg-bin=uefi-extras-qemu-driver=/SUBSYSTEM:EFI_BOOT_SERVICE_DRIVER"
        );
    }
}
