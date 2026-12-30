//! A driver that `cargo xtask qemu` puts into the firmware image, where it starts before PCI
//! enumeration and before the boot script is locked.
#![cfg_attr(target_os = "uefi", no_main, no_std)]

#[cfg(target_os = "uefi")]
mod report;
#[cfg(all(target_os = "uefi", target_arch = "x86_64"))]
mod s3_script;

#[cfg(target_os = "uefi")]
mod driver {
    use core::mem;

    use uefi::Result;
    use uefi_extras::event::{NotifyEvent, ProtocolWatch};
    use uefi_extras::host_bridge::{
        self, Controller, ControllerPhase, HostBridgeResourceAllocation,
    };
    use uefi_extras::sync::TplCell;
    use uefi_extras::tpl::NotifyTpl;
    use uefi_raw::table::boot::event_group;

    use crate::report::Report;

    static REPORT: TplCell<Report> = TplCell::new(
        NotifyTpl::Notify,
        Report {
            controllers: 0,
            late: 0,
            waking_page: 0,
        },
    );

    pub fn start() -> Result {
        // The host bridge driver may start after this one.
        // SAFETY: the image is a driver, which stays in memory, here and below.
        let watch = unsafe {
            ProtocolWatch::<HostBridgeResourceAllocation, _>::new(NotifyTpl::Callback, |_| {
                host_bridge::on_controller(announced).expect("one host bridge");
            })
        }?;
        // SAFETY: as above.
        let ready = unsafe {
            NotifyEvent::on_group(&event_group::READY_TO_BOOT, NotifyTpl::Callback, |_| {
                let report = REPORT.with(|report| *report).unwrap();
                report.publish().expect("a variable");
            })
        }?;
        mem::forget((watch, ready));
        Ok(())
    }

    fn announced(controller: &Controller) {
        if controller.phase != ControllerPhase::BeforeResourceCollection {
            return;
        }
        let late = host_bridge::is_enumeration_complete().unwrap();
        REPORT
            .with(|report| {
                report.controllers += 1;
                report.late += u64::from(late);
            })
            .unwrap();
        #[cfg(target_arch = "x86_64")]
        if let Some(page) = crate::s3_script::record_for(controller).unwrap() {
            REPORT.with(|report| report.waking_page = page).unwrap();
        }
    }
}

#[cfg(target_os = "uefi")]
#[uefi::entry]
fn main() -> uefi::Status {
    match driver::start() {
        Ok(()) => uefi::Status::SUCCESS,
        Err(error) => error.status(),
    }
}

#[cfg(not(target_os = "uefi"))]
fn main() {
    eprintln!("run `cargo xtask qemu` instead");
    std::process::exit(1);
}
