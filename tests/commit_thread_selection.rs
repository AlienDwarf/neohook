// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A commit suspends the other threads of the process on its own, lists them
//! when it runs rather than when the transaction was set up, and can be told
//! to suspend only some threads or none.

#![cfg(windows)]

use neohook::api::*;
use neohook::{DetourTransaction, Threads};
use std::arch::naked_asm;
use std::hint::black_box;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use windows_sys::Win32::System::Threading::GetCurrentThreadId;

#[cfg(target_arch = "x86_64")]
type Entry = extern "C" fn(usize, *const u8) -> u32;
#[cfg(target_arch = "x86")]
type Entry = extern "fastcall" fn(usize, *const u8) -> u32;

/// Threads currently spinning in [`park`], counted up as they enter.
static PARKED: AtomicUsize = AtomicUsize::new(0);

/// Spins until the byte behind its second argument is set. Uses no stack.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
extern "C" fn park(_unused: usize, _stop: *const u8) {
    naked_asm!(
        "lock inc qword ptr [rip + {parked}]",
        "2:",
        "pause",
        "cmp byte ptr [rdx], 0",
        "je 2b",
        "ret",
        parked = sym PARKED,
    )
}

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
extern "fastcall" fn park(_unused: usize, _stop: *const u8) {
    naked_asm!(
        "lock inc dword ptr [{parked}]",
        "2:",
        "pause",
        "cmp byte ptr [edx], 0",
        "je 2b",
        "ret",
        parked = sym PARKED,
    )
}

/// Defines a function that calls its first argument and then returns 7. The
/// call returns into the bytes a 5-byte jump steals, so a thread waiting in
/// the callee while the hook goes in has to be redirected.
macro_rules! parking_target {
    ($name:ident) => {
        #[cfg(target_arch = "x86_64")]
        #[unsafe(naked)]
        extern "C" fn $name(_callee: usize, _stop: *const u8) -> u32 {
            naked_asm!(
                "push rbx",
                "call rcx",
                "pop rbx",
                "mov eax, 7",
                "ret",
                "int3",
                "int3",
                "int3",
                "int3",
                "int3",
                "int3",
                "int3",
                "int3",
            )
        }

        #[cfg(target_arch = "x86")]
        #[unsafe(naked)]
        extern "fastcall" fn $name(_callee: usize, _stop: *const u8) -> u32 {
            naked_asm!(
                "call ecx",
                "mov eax, 7",
                "ret",
                "int3",
                "int3",
                "int3",
                "int3",
                "int3",
                "int3",
                "int3",
                "int3",
            )
        }
    };
}

parking_target!(target_default);
parking_target!(target_only);
parking_target!(target_deprecated);

#[cfg(target_arch = "x86_64")]
extern "C" fn detour(_callee: usize, _stop: *const u8) -> u32 {
    black_box(99)
}

#[cfg(target_arch = "x86")]
extern "fastcall" fn detour(_callee: usize, _stop: *const u8) -> u32 {
    black_box(99)
}

/// Starts a thread that calls `target` and waits inside [`park`] until `stop`
/// is set. Returns once the thread is parked, with its thread ID.
fn spawn_parked(target: Entry, stop: &'static AtomicU8) -> (JoinHandle<u32>, u32) {
    let before = PARKED.load(Ordering::Acquire);
    let (tid_tx, tid_rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        tid_tx
            .send(unsafe { GetCurrentThreadId() })
            .expect("send thread id");
        black_box(target)(park as *const () as usize, stop.as_ptr())
    });
    let tid = tid_rx.recv().expect("thread id");
    while PARKED.load(Ordering::Acquire) == before {
        std::thread::yield_now();
    }
    (thread, tid)
}

#[test]
fn commit_suspends_a_thread_started_after_begin() {
    static STOP: AtomicU8 = AtomicU8::new(0);

    let mut tx = DetourTransaction::begin();
    tx.attach(target_default as *mut u8, detour as *const u8)
        .expect("attach failed");
    // Started after the transaction was set up, parked below the target.
    let (parked, _) = spawn_parked(target_default, &STOP);
    let hooks = tx.commit().expect("commit failed");

    STOP.store(1, Ordering::Release);
    assert_eq!(
        parked.join().expect("parked thread crashed"),
        7,
        "the thread must return through the relocated code"
    );
    assert_eq!(
        target_default(park as *const () as usize, STOP.as_ptr()),
        99
    );
    drop(hooks);
}

#[test]
fn commit_suspends_the_selected_threads() {
    static STOP: AtomicU8 = AtomicU8::new(0);

    let (parked, tid) = spawn_parked(target_only, &STOP);
    let mut tx = DetourTransaction::begin();
    tx.threads(Threads::Only(vec![tid]));
    tx.attach(target_only as *mut u8, detour as *const u8)
        .expect("attach failed");
    let hooks = tx.commit().expect("commit failed");

    STOP.store(1, Ordering::Release);
    assert_eq!(parked.join().expect("parked thread crashed"), 7);
    drop(hooks);
}

#[test]
#[allow(deprecated)]
fn update_thread_still_selects_a_thread() {
    static STOP: AtomicU8 = AtomicU8::new(0);

    let (parked, tid) = spawn_parked(target_deprecated, &STOP);
    let mut tx = DetourTransaction::begin();
    tx.update_thread(tid).expect("update_thread failed");
    tx.attach(target_deprecated as *mut u8, detour as *const u8)
        .expect("attach failed");
    let hooks = tx.commit().expect("commit failed");

    STOP.store(1, Ordering::Release);
    assert_eq!(parked.join().expect("parked thread crashed"), 7);
    drop(hooks);
}

#[inline(never)]
fn plain_none(value: i32) -> i32 {
    black_box(value) + black_box(1)
}

#[inline(never)]
fn plain_ffi(value: i32) -> i32 {
    black_box(value) + black_box(2)
}

#[inline(never)]
fn plain_detour(value: i32) -> i32 {
    black_box(value) + black_box(100)
}

#[test]
fn commit_without_suspending_installs_the_hook() {
    let mut tx = DetourTransaction::begin();
    tx.threads(Threads::None);
    tx.attach(plain_none as *mut u8, plain_detour as *const u8)
        .expect("attach failed");
    let hooks = tx.commit().expect("commit failed");
    assert_eq!(plain_none(1), 101);
    drop(hooks);
    assert_eq!(plain_none(1), 2);
}

/// The committing thread is not the one that set the transaction up. It must
/// not end up among the threads it suspends.
#[test]
fn c_transaction_commits_on_another_thread() {
    let tx = std::thread::spawn(|| {
        let tx = detours_transaction_begin();
        unsafe {
            assert_eq!(detours_transaction_update_all_threads(tx), 1);
            assert!(
                !detours_transaction_attach(tx, plain_ffi as *mut u8, plain_detour as *const u8)
                    .is_null()
            );
        }
        tx as usize
    })
    .join()
    .expect("setup thread");

    let handle = unsafe { detours_transaction_commit(tx as *mut _) };
    assert!(!handle.is_null(), "commit failed");
    assert_eq!(plain_ffi(1), 101);
    assert_eq!(unsafe { detours_handle_unhook_and_free(handle) }, 1);
    assert_eq!(plain_ffi(1), 3);
}

/// What the switch selects is checked next to the selection itself, in
/// `src/transaction.rs`.
#[test]
fn c_suspend_threads_return_codes() {
    unsafe {
        assert_eq!(
            detours_transaction_suspend_threads(std::ptr::null_mut(), 0),
            0
        );
        let tx = detours_transaction_begin();
        assert_eq!(detours_transaction_suspend_threads(tx, 0), 1);
        assert_eq!(detours_transaction_suspend_threads(tx, 1), 1);
        assert_eq!(detours_transaction_abort(tx), 1);
    }
}
