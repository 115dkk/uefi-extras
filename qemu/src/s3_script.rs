//! Records a boot script that leaves traces, and prepares the code that shows them.
//!
//! After a resume nothing is left but one page of ACPI NVS memory. The firmware runs the boot
//! script and then jumps to the waking vector, which points to the code below. It prints a text
//! from the page, which the script has changed, and the contents of registers the script has
//! written, and turns the machine off. This knows the registers of QEMU's Q35 machine.

use core::arch::global_asm;
use core::slice;
use core::time::Duration;

use uefi::Result;
use uefi::boot::{AllocateType, MemoryType};
use uefi_extras::host_bridge::Controller;
use uefi_extras::pages::Pages;
use uefi_extras::pci::ConfigSpace;
use uefi_extras::s3::{RecordedConfig, S3SaveState};

const EDU: u32 = 0x11e8_1234;
const COM1: u16 = 0x3f8;
/// Configuration registers of the educational device that keep what is written to them.
const SCRATCH: u16 = 0xc0;

// The firmware enters the 32-bit waking vector in protected mode without paging and with flat
// segments.
global_asm!(
    ".pushsection .text",
    ".code32",
    ".globl wake_start",
    "wake_start:",
    "cli",
    "cld",
    "call wake_here",
    "wake_here: pop ebp",
    // Copy three configuration registers into the text.
    "xor ecx, ecx",
    "3: mov eax, [ebp + wake_register_at]",
    "lea eax, [eax + ecx * 4]",
    "mov dx, 0xcf8",
    "out dx, eax",
    "mov dx, 0xcfc",
    "in eax, dx",
    "mov [ebp + ecx * 4 + wake_registers_at], eax",
    "inc ecx",
    "cmp ecx, 3",
    "jne 3b",
    // Print the text.
    "lea esi, [ebp + wake_text_at]",
    "4: lodsb",
    "test al, al",
    "jz 6f",
    "mov bl, al",
    "5: mov dx, 0x3fd",
    "in al, dx",
    "test al, 0x20",
    "jz 5b",
    "mov dx, 0x3f8",
    "mov al, bl",
    "out dx, al",
    "jmp 4b",
    // Turn the machine off.
    "6: mov dx, 0x604",
    "mov ax, 0x2000",
    "out dx, ax",
    "7: hlt",
    "jmp 7b",
    ".globl wake_register",
    "wake_register: .long 0",
    "wake_text:",
    ".ascii \"QEMU-S3: memory \"",
    ".globl wake_memory",
    "wake_memory: .ascii \"FAIL\"",
    ".ascii \", masked memory \"",
    ".globl wake_masked",
    "wake_masked: .ascii \"paxS\"",
    ".ascii \", registers \"",
    "wake_registers: .ascii \"FAILFAILFAIL\"",
    ".ascii \"\\r\\nQEMU-TEST: resumed\\r\\n\\0\"",
    ".globl wake_end",
    "wake_end:",
    ".set wake_register_at, wake_register - wake_here",
    ".set wake_registers_at, wake_registers - wake_here",
    ".set wake_text_at, wake_text - wake_here",
    ".code64",
    ".popsection",
);

unsafe extern "C" {
    static wake_start: u8;
    static wake_register: u8;
    static wake_memory: u8;
    static wake_masked: u8;
    static wake_end: u8;
}

/// Where a label lies in the code that is copied.
fn offset(label: *const u8) -> usize {
    label.addr() - (&raw const wake_start).addr()
}

/// Records the script when the controller is the educational device, and returns the address of the
/// waking code.
pub fn record_for(controller: &Controller) -> Result<Option<u64>> {
    let config = controller.config()?;
    let address = config.address();
    if config.read_u32(0)? != EDU {
        return Ok(None);
    }

    let mut page = Pages::allocate(
        AllocateType::MaxAddress(0x9_ffff),
        MemoryType::ACPI_NON_VOLATILE,
        1,
    )?;
    let length = offset(&raw const wake_end);
    // SAFETY: the code lies between the two labels.
    let code = unsafe { slice::from_raw_parts(&raw const wake_start, length) };
    page[..length].copy_from_slice(code);
    // The address as the configuration mechanism of the PC takes it.
    let function = u32::from(address.device()) << 3 | u32::from(address.function());
    let register = 1 << 31 | u32::from(address.bus()) << 16 | function << 8 | u32::from(SCRATCH);
    page[offset(&raw const wake_register)..][..4].copy_from_slice(&register.to_le_bytes());

    let script = S3SaveState::open()?;
    script.label(c"uefi-extras")?;
    script.information(b"uefi-extras test")?;
    script.stall(Duration::from_micros(5))?;
    // The script itself speaks through the serial port.
    script.io_write_fifo(COM1, b"QEMU-S3: ")?;
    script.io_write_fifo(COM1, b"script ")?;
    // More than one entry can hold.
    script.io_write_fifo(COM1, &[b'='; 300])?;
    script.io_write_fifo(COM1, b"\r\n")?;
    // The line status register shows an empty transmitter, so this does not wait.
    script.io_poll(COM1 + 5, 0x20_u8, 0x20, Duration::from_millis(100))?;
    // The scratch register of the serial port.
    script.io_write(COM1 + 7, &[0x5a_u8])?;
    script.io_read_write(COM1 + 7, 0x01_u8, 0xf0)?;

    let base = page.physical_address();
    let memory = base + offset(&raw const wake_memory) as u64;
    // SAFETY: the page is ACPI NVS memory, which the operating system leaves alone.
    unsafe { script.memory_write(memory, b"PASS") }?;
    // Clears bit 5 of the first two letters, and then replaces the third.
    let masked = base + offset(&raw const wake_masked) as u64;
    // SAFETY: as above.
    unsafe { script.memory_read_write(masked, 0_u16, !0x2020) }?;
    // SAFETY: as above.
    unsafe { script.memory_read_write(masked + 2, b'S', 0) }?;
    script.memory_poll(memory, b'P', 0xff, Duration::from_millis(1))?;

    let pass = u32::from_le_bytes(*b"PASS");
    // From 0x78 on, so that an entry ends at 0x80 and the last value lands in the first register.
    let mut values = [0; 19];
    values[18] = pass;
    script.pci_write(address, SCRATCH - 18 * 4, &values)?;
    let recorded = RecordedConfig::new(config, address, &script);
    recorded.write_u32(SCRATCH + 4, pass)?;
    assert_eq!(config.read_u32(SCRATCH + 4)?, pass);
    assert_ne!(config.read_u32(SCRATCH)?, pass);
    script.pci_write(address, SCRATCH + 8, &[u32::from_le_bytes(*b"pass")])?;
    script.pci_read_write(address, SCRATCH + 8, 0_u32, !0x2020_2020)?;
    script.pci_poll(address, SCRATCH, pass, u32::MAX, Duration::from_millis(1))?;
    page.leak();
    Ok(Some(base))
}
