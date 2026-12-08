// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

//! A thread that faulted on an instruction in the target's stolen bytes and is
//! still inside the exception dispatch must resume in the trampoline.
//!
//! While the exception is dispatched, the thread's `CONTEXT` lies on its stack
//! and its instruction pointer is the faulting instruction. A handler that
//! repairs the cause and continues sends the thread back there. If a commit
//! overwrote the stolen bytes in between, that is the middle of the jump.
//!
//! The scenario runs in a child process so the fault is reported as a test
//! failure instead of taking the test runner down with it.

use neohook::DetourTransaction;
use std::arch::naked_asm;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, EXCEPTION_POINTERS, RemoveVectoredExceptionHandler,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
    VirtualAlloc, VirtualFree, VirtualProtect,
};

const CHILD_ENV: &str = "NEOHOOK_COMMIT_FAULT_IN_FLIGHT_CHILD";
const TEST_NAME: &str = "install_redirects_a_fault_that_is_still_dispatched";
const TIMEOUT: Duration = Duration::from_secs(30);

const ACCESS_VIOLATION: i32 = 0xC000_0005_u32 as i32;
const CONTINUE_EXECUTION: i32 = -1;
const CONTINUE_SEARCH: i32 = 0;
const STORED: u32 = 0x1234;

static PAGE: AtomicUsize = AtomicUsize::new(0);
static PARKED: AtomicBool = AtomicBool::new(false);
static RELEASE: AtomicBool = AtomicBool::new(false);
static RESULT: AtomicU32 = AtomicU32::new(0);

/// `target(p)`: reads `*p` with its second instruction, which lies inside the
/// stolen bytes, and returns the value.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn faulting_target(_p: *const u32) -> u32 {
    naked_asm!(
        "mov rax, rcx",
        "mov eax, [rax]",
        "ret",
        "int3",
        "int3",
        "int3",
        "int3"
    );
}

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
unsafe extern "C" fn faulting_target(_p: *const u32) -> u32 {
    naked_asm!(
        "mov eax, [esp + 4]",
        "mov eax, [eax]",
        "ret",
        "int3",
        "int3",
        "int3",
        "int3"
    );
}

extern "C" fn fault_detour(_p: *const u32) -> u32 {
    99
}

/// Parks the faulting thread inside the dispatch, then makes the page readable
/// and lets the instruction run again.
unsafe extern "system" fn repair_handler(info: *mut EXCEPTION_POINTERS) -> i32 {
    let record = unsafe { &*(*info).ExceptionRecord };
    let page = PAGE.load(Ordering::Acquire);
    if record.ExceptionCode != ACCESS_VIOLATION || record.ExceptionInformation[1] != page {
        return CONTINUE_SEARCH;
    }
    PARKED.store(true, Ordering::Release);
    while !RELEASE.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(2));
    }
    let mut old = 0;
    unsafe { VirtualProtect(page as *const _, 0x1000, PAGE_READONLY, &mut old) };
    CONTINUE_EXECUTION
}

fn scenario() {
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as *mut u32;
    assert!(!page.is_null(), "allocate the data page");
    let mut old = 0;
    unsafe {
        page.write(STORED);
        assert_ne!(
            VirtualProtect(page.cast(), 0x1000, PAGE_NOACCESS, &mut old),
            0
        );
    }
    PAGE.store(page as usize, Ordering::Release);

    let handler = unsafe { AddVectoredExceptionHandler(1, Some(repair_handler)) };
    assert!(!handler.is_null());

    let worker = std::thread::spawn(|| {
        let page = PAGE.load(Ordering::Acquire) as *const u32;
        RESULT.store(unsafe { faulting_target(page) }, Ordering::Release);
    });

    let start = Instant::now();
    while !PARKED.load(Ordering::Acquire) {
        assert!(start.elapsed() < TIMEOUT, "the worker never faulted");
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut tx = DetourTransaction::begin();
    tx.attach(
        faulting_target as *const () as *mut u8,
        fault_detour as *const () as *const u8,
    )
    .expect("attach");
    let hooks = tx.commit().expect("commit");

    // Continuing into the overwritten bytes faults and kills the child.
    RELEASE.store(true, Ordering::Release);
    worker.join().expect("worker thread");
    assert_eq!(
        RESULT.load(Ordering::Acquire),
        STORED,
        "the worker must finish the original call"
    );

    assert_eq!(unsafe { faulting_target(page) }, 99);
    drop(hooks);
    assert_eq!(unsafe { faulting_target(page) }, STORED);

    unsafe {
        RemoveVectoredExceptionHandler(handler);
        VirtualFree(page.cast(), 0, MEM_RELEASE);
    }
}

#[test]
fn install_redirects_a_fault_that_is_still_dispatched() {
    if std::env::var(CHILD_ENV).is_ok() {
        scenario();
        return;
    }

    let exe = std::env::current_exe().expect("current_exe");
    let mut child = Command::new(exe)
        .args([TEST_NAME, "--exact", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn child test process");

    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait for child") {
            assert!(status.success(), "child scenario failed: {status}");
            return;
        }
        if start.elapsed() > TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child did not finish within {TIMEOUT:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
