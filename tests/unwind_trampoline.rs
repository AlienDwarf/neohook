// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(all(windows, target_arch = "x86_64"))]

//! Unwinding through a trampoline must reach the caller.
//!
//! The trampoline runs the target's relocated prologue. While a call inside
//! the stolen bytes is running, the return address on the stack points into
//! the trampoline. x64 unwinding needs a `RUNTIME_FUNCTION` for every frame;
//! without one the unwinder treats the trampoline frame as a leaf, reads the
//! wrong return address, and an exception raised below it can never reach a
//! handler above it - the process is torn down instead.
//!
//! The target is generated code with its own unwind data, so its prologue is
//! known exactly: `sub rsp, 0x28; call [rip + slot]; add rsp, 0x28; ret`. The
//! trampoline is called by generated code as well, which first fills the
//! slots of the frame to come with an address that sends a leaf-style unwind
//! astray. The
//! call goes to `callee`, which either walks the stack with
//! `RtlVirtualUnwind` or panics (a Rust panic is an SEH exception on Windows).

mod common;

use neohook::DetourTransaction;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, IMAGE_RUNTIME_FUNCTION_ENTRY, RtlAddFunctionTable, RtlCaptureContext,
    RtlDeleteFunctionTable, RtlLookupFunctionEntry, RtlVirtualUnwind, UNW_FLAG_NHANDLER,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc, VirtualFree,
};

const CHILD_ENV: &str = "NEOHOOK_UNWIND_TRAMPOLINE_CHILD";
const PANIC_TEST: &str = "a_panic_unwinds_through_a_trampoline";
const TIMEOUT: Duration = Duration::from_secs(30);

const FRAMES: usize = 8;
static WALKED: [AtomicUsize; FRAMES] = [const { AtomicUsize::new(0) }; FRAMES];
static PANIC: AtomicBool = AtomicBool::new(false);

/// Called from the stolen prologue. Records the instruction pointers of the
/// frames above it as the unwinder computes them, or panics.
extern "C-unwind" fn callee() {
    if PANIC.load(Ordering::Relaxed) {
        panic!("unwinding through the trampoline");
    }
    #[repr(align(16))]
    struct Aligned(CONTEXT);
    let mut ctx: Aligned = unsafe { std::mem::zeroed() };
    unsafe { RtlCaptureContext(&mut ctx.0) };
    for slot in &WALKED {
        let mut base = 0u64;
        let function =
            unsafe { RtlLookupFunctionEntry(ctx.0.Rip, &mut base, std::ptr::null_mut()) };
        if function.is_null() {
            // A leaf: the return address is on top of the stack.
            ctx.0.Rip = unsafe { *(ctx.0.Rsp as *const u64) };
            ctx.0.Rsp += 8;
        } else {
            let mut handler_data = std::ptr::null_mut();
            let mut establisher = 0u64;
            unsafe {
                RtlVirtualUnwind(
                    UNW_FLAG_NHANDLER,
                    base,
                    ctx.0.Rip,
                    function,
                    &mut ctx.0,
                    &mut handler_data,
                    &mut establisher,
                    std::ptr::null_mut(),
                )
            };
        }
        slot.store(ctx.0.Rip as usize, Ordering::Relaxed);
    }
}

extern "C-unwind" fn detour() {}

/// Has `caller` (generated code) call `f` (the trampoline), below a frame of
/// this test binary. Returns whether a panic was caught.
#[inline(never)]
fn driver(caller: extern "C-unwind" fn(extern "C-unwind" fn()), f: extern "C-unwind" fn()) -> bool {
    let caught = std::panic::catch_unwind(|| caller(f)).is_err();
    std::hint::black_box(caught)
}

/// Start of the function containing `address`, from its unwind data.
fn function_start(address: usize) -> Option<usize> {
    let mut base = 0u64;
    let function =
        unsafe { RtlLookupFunctionEntry(address as u64, &mut base, std::ptr::null_mut()) };
    (!function.is_null()).then(|| base as usize + unsafe { (*function).BeginAddress } as usize)
}

/// Offset of the generated caller in the page, and of the return address of
/// its call in it.
const CALLER: usize = 0x100;
const CALLER_RETURN: usize = 41;

/// A function with a frame much larger than anything on the test's stack.
#[inline(never)]
fn large_frame() -> u8 {
    let mut buffer = [0u8; 0x8000];
    std::hint::black_box(&mut buffer);
    buffer[0]
}

/// An address right behind the prologue of [`large_frame`]. Unwinding from it
/// skips a frame of that size, far past the caller of the trampoline.
///
/// An unwinder without unwind data for the trampoline takes its frame for a
/// leaf and reads the return address from the frame's own slots. Filled with
/// this address, they send it astray instead of letting it step slot by slot
/// to the real return address.
fn misleading_return_address() -> u64 {
    std::hint::black_box(large_frame());
    let mut base = 0u64;
    let function = unsafe {
        RtlLookupFunctionEntry(
            large_frame as *const () as u64,
            &mut base,
            std::ptr::null_mut(),
        )
    };
    assert!(!function.is_null(), "large_frame has no unwind data");
    let unwind_info = (base + unsafe { (*function).Anonymous.UnwindData } as u64) as *const u8;
    let prologue_len = unsafe { *unwind_info.add(1) } as u64;
    assert!(prologue_len > 0, "large_frame has no prologue");
    base + unsafe { (*function).BeginAddress } as u64 + prologue_len
}

/// Generated code plus its dynamic unwind data, released on drop.
struct Generated {
    page: *mut u8,
    table: *mut IMAGE_RUNTIME_FUNCTION_ENTRY,
}

impl Generated {
    fn new() -> Self {
        let page = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        } as *mut u8;
        assert!(!page.is_null());
        let code: [u8; 20] = [
            0x48, 0x83, 0xEC, 0x28, // sub rsp, 0x28
            0xFF, 0x15, 0x36, 0x00, 0x00, 0x00, // call [rip + 0x36] -> page + 0x40
            0x48, 0x83, 0xC4, 0x28, // add rsp, 0x28
            0xC3, // ret
            0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
        ];
        // The caller of the trampoline: fills the five slots the trampoline's
        // frame is about to occupy, then calls the function in rcx.
        let mut caller = vec![0x48, 0x83, 0xEC, 0x28]; // sub rsp, 0x28
        caller.extend([0x48, 0xB8]); // mov rax, imm64
        caller.extend(misleading_return_address().to_le_bytes());
        for offset in [-0x30i8, -0x28, -0x20, -0x18, -0x10] {
            caller.extend([0x48, 0x89, 0x44, 0x24, offset as u8]); // mov [rsp + offset], rax
        }
        caller.extend([0xFF, 0xD1]); // call rcx
        assert_eq!(caller.len(), CALLER_RETURN);
        caller.extend([0x48, 0x83, 0xC4, 0x28]); // add rsp, 0x28
        caller.push(0xC3); // ret
        // UNWIND_INFO: version 1, prologue 4 bytes, one code: at offset 4,
        // UWOP_ALLOC_SMALL of (4 + 1) * 8 = 0x28 bytes. Both functions start
        // with the same `sub rsp, 0x28` and share it.
        let unwind_info: [u8; 8] = [0x01, 0x04, 0x01, 0x00, 0x04, 0x42, 0x00, 0x00];
        unsafe {
            std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len());
            std::ptr::copy_nonoverlapping(caller.as_ptr(), page.add(CALLER), caller.len());
            (page.add(0x40) as *mut usize).write(callee as *const () as usize);
            std::ptr::copy_nonoverlapping(unwind_info.as_ptr(), page.add(0x80), 8);
        }
        let table = unsafe { page.add(0xC0) } as *mut IMAGE_RUNTIME_FUNCTION_ENTRY;
        unsafe {
            table.write(std::mem::zeroed());
            (*table).BeginAddress = 0;
            (*table).EndAddress = 15;
            (*table).Anonymous.UnwindData = 0x80;
            let second = table.add(1);
            second.write(std::mem::zeroed());
            (*second).BeginAddress = CALLER as u32;
            (*second).EndAddress = (CALLER + caller.len()) as u32;
            (*second).Anonymous.UnwindData = 0x80;
            assert!(RtlAddFunctionTable(table, 2, page as u64));
        }
        Self { page, table }
    }
}

impl Drop for Generated {
    fn drop(&mut self) {
        unsafe {
            RtlDeleteFunctionTable(self.table);
            VirtualFree(self.page.cast(), 0, MEM_RELEASE);
        }
    }
}

/// Hooks the generated function and calls its trampoline through `driver`.
/// Returns whether a panic was caught, the trampoline's address and the
/// return address of the generated call into it.
fn through_trampoline() -> (bool, usize, usize) {
    let generated = Generated::new();
    let mut tx = DetourTransaction::begin();
    let trampoline = tx
        .attach(generated.page, detour as *const u8)
        .expect("attach the generated function");
    let hooks = tx.commit().expect("commit");

    let original: extern "C-unwind" fn() = unsafe { std::mem::transmute(trampoline) };
    let caller: extern "C-unwind" fn(extern "C-unwind" fn()) =
        unsafe { std::mem::transmute(generated.page.add(CALLER)) };
    let caught = driver(caller, original);
    drop(hooks);
    neohook::reclaim();
    (
        caught,
        trampoline as usize,
        generated.page as usize + CALLER + CALLER_RETURN,
    )
}

#[test]
fn virtual_unwind_through_a_trampoline_reaches_the_caller() {
    if std::env::var(CHILD_ENV).is_ok() {
        return;
    }
    let (_, trampoline, call_return) = through_trampoline();
    let frames: Vec<usize> = WALKED.iter().map(|f| f.load(Ordering::Relaxed)).collect();
    let in_trampoline = frames
        .iter()
        .position(|&f| f > trampoline && f < trampoline + 0x100)
        .unwrap_or_else(|| panic!("no frame in the trampoline: {frames:x?}"));
    // The frame above the trampoline is the generated call into it.
    assert_eq!(
        frames[in_trampoline + 1],
        call_return,
        "the walk did not get past the trampoline: {frames:x?}"
    );
    // The call comes from `driver`, directly or through the `catch_unwind`
    // frames in it, so the walk has to pass through that function.
    let driver_entry = unsafe { neohook::detour_code_from_pointer(driver as *const u8) };
    let driver_start = function_start(driver_entry as usize).expect("driver has unwind data");
    assert!(
        frames[in_trampoline + 1..]
            .iter()
            .any(|&frame| function_start(frame) == Some(driver_start)),
        "the walk did not reach `driver` ({driver_start:x}): {frames:x?}"
    );
}

#[test]
fn a_panic_unwinds_through_a_trampoline() {
    if std::env::var(CHILD_ENV).is_ok() {
        PANIC.store(true, Ordering::Relaxed);
        // Silence the panic message; the test checks that it was caught.
        std::panic::set_hook(Box::new(|_| {}));
        let (caught, _, _) = through_trampoline();
        assert!(caught, "the panic was not caught above the trampoline");
        return;
    }

    // A child the unwind tore down fails here with its exit status.
    common::run_test_in_child(PANIC_TEST, CHILD_ENV, "1", TIMEOUT, "timeout");
}
