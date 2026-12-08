// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

//! A commit that cannot read a suspended thread's stack must fail.
//!
//! The commit looks for return addresses into the bytes it is about to
//! overwrite. A thread whose stack pointer leads to no readable memory may
//! hold one that was never seen, so patching anyway would be a guess.

use neohook::{DetourError, DetourTransaction};
use std::arch::naked_asm;
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use windows_sys::Win32::System::Threading::GetCurrentThreadId;

static STOP: AtomicBool = AtomicBool::new(false);

/// Spins until `*stop` is set, with the stack pointer outside user memory.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn spin_off_stack(_stop: *const u8) {
    naked_asm!(
        "mov rax, rsp",
        "mov rsp, 0xFFFF800000000000",
        "2:",
        "pause",
        "cmp byte ptr [rcx], 0",
        "je 2b",
        "mov rsp, rax",
        "ret"
    );
}

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
unsafe extern "C" fn spin_off_stack(_stop: *const u8) {
    naked_asm!(
        "mov ecx, [esp + 4]",
        "mov eax, esp",
        "mov esp, 0xFFFF0000",
        "2:",
        "pause",
        "cmp byte ptr [ecx], 0",
        "je 2b",
        "mov esp, eax",
        "ret"
    );
}

#[inline(never)]
extern "system" fn target(x: u32) -> u32 {
    black_box(x).wrapping_mul(3).wrapping_add(1)
}

#[inline(never)]
extern "system" fn detour(x: u32) -> u32 {
    black_box(x).wrapping_add(100)
}

#[test]
fn commit_fails_when_a_stack_cannot_be_read() {
    let (tid_tx, tid_rx) = std::sync::mpsc::channel();
    let spinner = std::thread::spawn(move || {
        tid_tx.send(unsafe { GetCurrentThreadId() }).unwrap();
        unsafe { spin_off_stack(STOP.as_ptr() as *const u8) };
    });
    let spinner_tid = tid_rx.recv().unwrap();
    // Let it reach the loop.
    std::thread::sleep(Duration::from_millis(50));

    let mut tx = DetourTransaction::begin();
    tx.attach(target as *mut u8, detour as *const u8)
        .expect("attach");
    let result = tx.commit();
    let hooked = target(1) == 101;

    STOP.store(true, Ordering::Release);
    spinner.join().unwrap();

    let Err(DetourError::CommitFailed { source, .. }) = result else {
        panic!("the commit patched without reading the stack");
    };
    assert!(
        matches!(*source, DetourError::ThreadContextUnavailable { thread_id } if thread_id == spinner_tid),
        "unexpected cause: {source:?}"
    );
    assert!(!hooked, "the failed commit left its hook");

    // With the thread back on its stack the same hook goes in.
    let mut tx = DetourTransaction::begin();
    tx.attach(target as *mut u8, detour as *const u8)
        .expect("attach");
    let hooks = tx.commit().expect("commit");
    assert_eq!(target(1), 101);
    drop(hooks);
    assert_eq!(target(1), 4);
}
