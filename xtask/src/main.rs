//! `cargo xtask qemu [x86_64|aarch64] [--release]` boots the tests in `qemu/` on EDK II and checks
//! the result.

mod image;

use std::error::Error;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs, thread};

use ovmf_prebuilt::{FileType, Prebuilt, Source};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Emulation is slow on a shared runner. A run takes well under a minute on a desktop.
const TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, PartialEq)]
enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    fn boot_file(self) -> &'static str {
        match self {
            Self::X86_64 => "BOOTX64.EFI",
            Self::Aarch64 => "BOOTAA64.EFI",
        }
    }

    fn machine(self) -> &'static [&'static str] {
        match self {
            Self::X86_64 => &["-machine", "q35", "-global", "ICH9-LPC.disable_s3=0"],
            Self::Aarch64 => &["-machine", "virt", "-cpu", "cortex-a72"],
        }
    }

    /// What the serial log has to contain for the run to count.
    fn evidence(self) -> &'static [&'static str] {
        match self {
            Self::Aarch64 => &["QEMU-TEST: firmware tests passed"],
            Self::X86_64 => &[
                "QEMU-TEST: firmware tests passed",
                concat!(
                    "QEMU-S3: script ",
                    "============================================================",
                    "============================================================",
                    "============================================================",
                    "============================================================",
                    "============================================================\r\n",
                ),
                "QEMU-S3: memory PASS, masked memory PASS, registers PASSPASSPASS",
                "QEMU-TEST: resumed",
            ],
        }
    }
}

fn main() -> ExitCode {
    let mut arguments: Vec<_> = env::args().skip(1).collect();
    let release = arguments.iter().any(|argument| argument == "--release");
    arguments.retain(|argument| argument != "--release");
    let arguments: Vec<_> = arguments.iter().map(String::as_str).collect();
    let result = match arguments[..] {
        ["qemu"] => qemu(Arch::X86_64, release).and_then(|()| qemu(Arch::Aarch64, release)),
        ["qemu", "x86_64"] => qemu(Arch::X86_64, release),
        ["qemu", "aarch64"] => qemu(Arch::Aarch64, release),
        _ => Err("usage: cargo xtask qemu [x86_64|aarch64] [--release]".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask: {error}");
            ExitCode::FAILURE
        }
    }
}

fn qemu(arch: Arch, release: bool) -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let target = format!("{}-unknown-uefi", arch.name());
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let profile = if release { "release" } else { "dev" };
    run(Command::new(cargo).current_dir(root).args([
        "build",
        "--package",
        "uefi-extras-qemu",
        "--target",
        &target,
        "--profile",
        profile,
    ]))?;

    let build = env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);
    let directory = build.join("qemu").join(arch.name());
    let system = directory.join("esp");
    let boot = system.join("EFI").join("BOOT");
    fs::create_dir_all(&boot)?;
    let images = build
        .join(&target)
        .join(if release { "release" } else { "debug" });
    fs::copy(
        images.join("uefi-extras-qemu.efi"),
        boot.join(arch.boot_file()),
    )?;

    let firmware = Prebuilt::fetch(Source::LATEST, build.join("ovmf"))
        .map_err(|error| format!("cannot fetch the firmware: {error}"))?;
    let ovmf_arch = match arch {
        Arch::X86_64 => ovmf_prebuilt::Arch::X64,
        Arch::Aarch64 => ovmf_prebuilt::Arch::Aarch64,
    };
    let code = directory.join("code.fd");
    let driver = fs::read(images.join("uefi-extras-qemu-driver.efi"))?;
    let stock = fs::read(firmware.get_file(ovmf_arch, FileType::Code))?;
    fs::write(&code, image::with_driver(&stock, &driver)?)?;
    let variables = directory.join("vars.fd");
    fs::copy(firmware.get_file(ovmf_arch, FileType::Vars), &variables)?;

    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port();
    let mut command = Command::new(emulator(arch));
    command.args(arch.machine());
    command.args(["-m", "256", "-net", "none", "-display", "none"]);
    command.args(["-monitor", "none", "-serial", "stdio", "-no-reboot"]);
    command.args(["-drive", &drive("if=pflash,format=raw,readonly=on", &code)]);
    command.args(["-drive", &drive("if=pflash,format=raw", &variables)]);
    command.args([
        "-drive",
        &format!(
            "if=none,id=system,format=raw,file=fat:rw:{}",
            system.display()
        ),
        "-device",
        "virtio-blk-pci,drive=system,bootindex=0",
    ]);
    // By default the educational device reaches only the first 256 MiB of memory.
    command.args(["-device", "edu,dma_mask=0xffffffffffff"]);
    command.args(["-device", "pcie-root-port,id=rp0"]);
    command.args([
        "-blockdev",
        "driver=null-co,node-name=empty,size=1048576,read-zeroes=on",
    ]);
    command.args([
        "-device",
        "nvme,bus=rp0,serial=test,drive=empty,cmb_size_mb=2",
    ]);
    command.args(["-qmp", &format!("tcp:127.0.0.1:{port},server=on,wait=off")]);

    println!("xtask: {command:?}");
    let mut emulator = Emulator(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let serial = emulator.0.stdout.take().unwrap();
    let reader = thread::spawn(move || echo(serial));
    if arch == Arch::X86_64 {
        thread::spawn(move || {
            if let Err(error) = wake_when_suspended(port) {
                eprintln!("xtask: machine protocol: {error}");
            }
        });
    }

    let deadline = Instant::now() + TIMEOUT;
    let status = loop {
        if let Some(status) = emulator.0.try_wait()? {
            break Some(status);
        }
        if Instant::now() > deadline {
            emulator.0.kill()?;
            break None;
        }
        thread::sleep(Duration::from_millis(100));
    };
    let log = reader.join().expect("the reader does not panic");
    fs::write(directory.join("serial.log"), &log)?;
    match status {
        None => return Err(format!("{} did not finish in time", arch.name()).into()),
        Some(status) if !status.success() => return Err(format!("QEMU ended with {status}").into()),
        Some(_) => {}
    }
    for line in arch.evidence() {
        if !log.contains(line) {
            return Err(format!("the serial log lacks {line:?}").into());
        }
    }
    println!("xtask: {} passed", arch.name());
    Ok(())
}

/// Ends QEMU when a step fails.
struct Emulator(Child);

impl Drop for Emulator {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run(command: &mut Command) -> Result<()> {
    let status = command.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{command:?} ended with {status}").into())
    }
}

/// QEMU from the environment, from the default directory of its Windows installer, or from `PATH`.
fn emulator(arch: Arch) -> OsString {
    if let Some(directory) = env::var_os("QEMU_DIR") {
        return Path::new(&directory)
            .join(format!("qemu-system-{}", arch.name()))
            .into();
    }
    let installed = PathBuf::from(format!(
        r"C:\Program Files\qemu\qemu-system-{}.exe",
        arch.name()
    ));
    if installed.exists() {
        return installed.into();
    }
    format!("qemu-system-{}", arch.name()).into()
}

fn drive(options: &str, file: &Path) -> String {
    format!("{options},file={}", file.display())
}

/// Prints the serial output while it arrives and returns all of it.
fn echo(mut serial: impl Read) -> String {
    let mut log = Vec::new();
    let mut buffer = [0; 4096];
    while let Ok(length @ 1..) = serial.read(&mut buffer) {
        log.extend_from_slice(&buffer[..length]);
        let mut output = std::io::stdout().lock();
        let _ = output.write_all(&buffer[..length]);
        let _ = output.flush();
    }
    String::from_utf8_lossy(&log).into_owned()
}

/// Waits until the guest sleeps and wakes it through the QEMU machine protocol.
fn wake_when_suspended(port: u16) -> Result<()> {
    let stream = loop {
        match TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
            Ok(stream) => break stream,
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    };
    let mut commands = stream.try_clone()?;
    commands.write_all(b"{\"execute\": \"qmp_capabilities\"}\n")?;
    for line in BufReader::new(stream).lines() {
        if line?.contains("\"SUSPEND\"") {
            println!("xtask: the machine sleeps, waking it");
            commands.write_all(b"{\"execute\": \"system_wakeup\"}\n")?;
            return Ok(());
        }
    }
    Err("the machine ended without sleeping".into())
}
