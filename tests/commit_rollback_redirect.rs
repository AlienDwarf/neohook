// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

//! A commit that fails after it already moved a thread out of the bytes of an
//! earlier hook has to move that thread back.
//!
//! A worker is parked in a callee called from the target's first instruction,
//! so its return address lies in the stolen bytes. The parked callee records
//! where that return address sits on the worker's stack, which lets the test
//! read it without neohook.

use neohook::{DetourError, DetourTransaction, HookKind};
use std::arch::naked_asm;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_DECOMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc, VirtualFree,
};

static PARKED: AtomicBool = AtomicBool::new(false);
static RELEASE: AtomicBool = AtomicBool::new(false);
/// Address of the stack slot holding the worker's return address into the
/// target.
static RETURN_SLOT: AtomicUsize = AtomicUsize::new(0);

extern "C" fn park() {
    PARKED.store(true, Ordering::Release);
    while !RELEASE.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Called by the target with the stack one slot off the ABI alignment: notes
/// the slot of its own return address, then parks.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn park_shim() {
    naked_asm!(
        "mov qword ptr [rip + {slot}], rsp",
        "sub rsp, 32",
        "call {park}",
        "add rsp, 32",
        "ret",
        slot = sym RETURN_SLOT,
        park = sym park,
    );
}

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
unsafe extern "C" fn park_shim() {
    naked_asm!(
        "mov dword ptr [{slot}], esp",
        "sub esp, 8",
        "call {park}",
        "add esp, 8",
        "ret",
        slot = sym RETURN_SLOT,
        park = sym park,
    );
}

/// `target(callee)`: calls `callee` with its very first instruction, then
/// returns 1.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn target(_callee: unsafe extern "C" fn()) -> u32 {
    naked_asm!("call rcx", "mov eax, 1", "ret", "int3", "int3");
}

/// Length of the call at the start of `target`.
#[cfg(target_arch = "x86_64")]
const CALL_LEN: usize = 2;

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
unsafe extern "C" fn target(_callee: unsafe extern "C" fn()) -> u32 {
    naked_asm!(
        "call dword ptr [esp + 4]",
        "mov eax, 1",
        "ret",
        "int3",
        "int3"
    );
}

#[cfg(target_arch = "x86")]
const CALL_LEN: usize = 4;

unsafe extern "C" fn noop() {}

extern "C" fn detour(_callee: unsafe extern "C" fn()) -> u32 {
    2
}

/// Starts a worker and waits until it is parked below `target`. Returns the
/// worker and the slot of its return address.
fn park_a_worker() -> (std::thread::JoinHandle<u32>, *const usize) {
    PARKED.store(false, Ordering::Release);
    RELEASE.store(false, Ordering::Release);
    RETURN_SLOT.store(0, Ordering::Release);

    let worker = std::thread::spawn(|| unsafe { target(park_shim) });
    let start = Instant::now();
    while !PARKED.load(Ordering::Acquire) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the worker never parked"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let slot = RETURN_SLOT.load(Ordering::Acquire) as *const usize;
    assert!(!slot.is_null());
    (worker, slot)
}

/// The return address the worker pushed: right behind the call in `target`.
fn original_return_address() -> usize {
    target as *const () as usize + CALL_LEN
}

#[test]
fn failed_commit_puts_a_redirected_return_address_back() {
    // What a commit that goes through does to the parked worker: without
    // this, an untouched slot below would prove nothing.
    let (worker, slot) = park_a_worker();
    assert_eq!(unsafe { slot.read_volatile() }, original_return_address());

    let mut tx = DetourTransaction::begin();
    tx.attach(target as *const () as *mut u8, detour as *const u8)
        .expect("attach");
    let hooks = tx.commit().expect("commit");
    assert_ne!(
        unsafe { slot.read_volatile() },
        original_return_address(),
        "the commit left the return address in the overwritten bytes"
    );
    RELEASE.store(true, Ordering::Release);
    assert_eq!(worker.join().expect("worker thread"), 1);
    assert_eq!(unsafe { target(noop) }, 2);
    drop(hooks);
    assert_eq!(unsafe { target(noop) }, 1);

    // The same hook, followed by one that cannot be written.
    let (worker, slot) = park_a_worker();
    assert_eq!(unsafe { slot.read_volatile() }, original_return_address());

    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        )
    } as *mut u8;
    assert!(!page.is_null(), "allocate scratch page");
    unsafe {
        std::ptr::write_bytes(page, 0x90, 32);
        *page.add(32) = 0xC3;
    }

    let mut tx = DetourTransaction::begin();
    tx.attach(target as *const () as *mut u8, detour as *const u8)
        .expect("attach the target");
    tx.attach(page, detour as *const u8)
        .expect("attach the scratch page");
    unsafe { VirtualFree(page.cast(), 0x1000, MEM_DECOMMIT) };
    let error = tx
        .commit()
        .expect_err("patching a decommitted page must fail");
    // Index 1: the target was hooked, and the worker moved, before the failure.
    assert!(
        matches!(
            error,
            DetourError::CommitFailed {
                index: 1,
                kind: HookKind::Inline,
                ..
            }
        ),
        "{error:?}"
    );

    assert_eq!(
        unsafe { slot.read_volatile() },
        original_return_address(),
        "the rollback left the worker's return address in the trampoline"
    );
    RELEASE.store(true, Ordering::Release);
    assert_eq!(worker.join().expect("worker thread"), 1);
    assert_eq!(
        unsafe { target(noop) },
        1,
        "the failed commit left its hook"
    );

    unsafe {
        VirtualFree(
            page.cast(),
            0,
            windows_sys::Win32::System::Memory::MEM_RELEASE,
        )
    };
}
