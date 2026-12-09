// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Redirect-only inline hooks (`attach_patch`): a jump over the function
//! entry and no trampoline, for detours that never call the original.
//!
//! The file name avoids "patch": Windows takes a 32-bit executable with that
//! word in its name for an installer and refuses to start it unelevated.

#![cfg(windows)]

use neohook::{DetourError, DetourTransaction, Hook, HookKind, detour_code_from_pointer};
use std::arch::naked_asm;
use std::hint::black_box;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

type Plain = extern "C" fn() -> u32;

/// Defines a function that returns 7, followed by padding.
macro_rules! plain_target {
    ($name:ident) => {
        #[unsafe(naked)]
        extern "C" fn $name() -> u32 {
            naked_asm!("mov eax, 7", "ret", ".fill 16, 1, 0xCC")
        }
    };
}

plain_target!(target_basic);
plain_target!(target_toggle);
plain_target!(target_dedup);
plain_target!(target_conflict);
plain_target!(target_rehook);
plain_target!(target_mixed);
plain_target!(target_mixed_reverse);

extern "C" fn detour() -> u32 {
    black_box(99)
}

extern "C" fn other_detour() -> u32 {
    black_box(55)
}

fn call(target: Plain) -> u32 {
    black_box(target)()
}

fn ptr(target: Plain) -> *mut u8 {
    target as *const () as *mut u8
}

/// The code `target` resolves to. Taken before hooking: afterwards the walk
/// would follow the hook's own jump.
fn code_of(target: *mut u8) -> *const u8 {
    unsafe { detour_code_from_pointer(target.cast_const()) }
}

fn bytes(code: *const u8, len: usize) -> Vec<u8> {
    unsafe { std::slice::from_raw_parts(code, len).to_vec() }
}

#[test]
fn patch_redirects_without_a_trampoline() {
    let code = code_of(ptr(target_basic));
    let before = bytes(code, 16);

    let mut tx = DetourTransaction::begin();
    tx.attach_patch(ptr(target_basic), detour as *const u8)
        .expect("attach_patch");
    let mut hooks = tx.commit().expect("commit");

    assert_eq!(hooks.len(), 1);
    assert!(matches!(hooks[0], Hook::Inline(_)));
    assert!(!hooks[0].has_original());
    assert!(hooks[0].original_ptr().is_null());
    assert_eq!(call(target_basic), 99);
    assert_eq!(bytes(code, 1), [0xE9]);

    hooks.pop().unwrap().unhook().expect("unhook");
    assert_eq!(call(target_basic), 7);
    assert_eq!(bytes(code, 16), before);
}

#[test]
fn patch_can_be_disabled_and_enabled() {
    let code = code_of(ptr(target_toggle));
    let before = bytes(code, 16);

    let mut tx = DetourTransaction::begin();
    tx.attach_patch(ptr(target_toggle), detour as *const u8)
        .expect("attach_patch");
    let mut hooks = tx.commit().expect("commit");

    hooks[0].disable().expect("disable");
    assert_eq!(call(target_toggle), 7);
    assert_eq!(bytes(code, 16), before);

    hooks[0].enable().expect("enable");
    assert_eq!(call(target_toggle), 99);

    drop(hooks);
    assert_eq!(call(target_toggle), 7);
    assert_eq!(bytes(code, 16), before);
}

#[test]
fn identical_patches_collapse_to_one() {
    let mut tx = DetourTransaction::begin();
    tx.attach_patch(ptr(target_dedup), detour as *const u8)
        .expect("first");
    tx.attach_patch(ptr(target_dedup), detour as *const u8)
        .expect("second");
    let hooks = tx.commit().expect("commit");

    assert_eq!(hooks.len(), 1);
    assert_eq!(call(target_dedup), 99);
}

#[test]
fn same_target_different_detour_is_rejected() {
    let mut tx = DetourTransaction::begin();
    tx.attach_patch(ptr(target_conflict), detour as *const u8)
        .expect("first");
    assert!(matches!(
        tx.attach_patch(ptr(target_conflict), other_detour as *const u8),
        Err(DetourError::InvalidParameter)
    ));
    tx.abort();
    assert_eq!(call(target_conflict), 7);
}

#[test]
fn a_patched_target_cannot_be_hooked_again() {
    let mut tx = DetourTransaction::begin();
    tx.attach_patch(ptr(target_rehook), detour as *const u8)
        .expect("attach_patch");
    let hooks = tx.commit().expect("commit");

    let mut tx = DetourTransaction::begin();
    assert!(matches!(
        tx.attach(ptr(target_rehook), other_detour as *const u8),
        Err(DetourError::InvalidParameter)
    ));
    assert!(matches!(
        tx.attach_patch(ptr(target_rehook), other_detour as *const u8),
        Err(DetourError::InvalidParameter)
    ));
    tx.abort();

    assert_eq!(call(target_rehook), 99);
    drop(hooks);
    assert_eq!(call(target_rehook), 7);
}

#[test]
fn attach_cannot_reuse_a_queued_patch() {
    // The queued patch has no gateway to return.
    let mut tx = DetourTransaction::begin();
    tx.attach_patch(ptr(target_mixed), detour as *const u8)
        .expect("attach_patch");
    assert!(matches!(
        tx.attach(ptr(target_mixed), detour as *const u8),
        Err(DetourError::InvalidParameter)
    ));
    tx.abort();

    // The other way round the queued hook already redirects the target.
    let mut tx = DetourTransaction::begin();
    let gateway = tx
        .attach(ptr(target_mixed_reverse), detour as *const u8)
        .expect("attach");
    tx.attach_patch(ptr(target_mixed_reverse), detour as *const u8)
        .expect("attach_patch");
    let hooks = tx.commit().expect("commit");

    assert_eq!(hooks.len(), 1);
    assert!(hooks[0].has_original());
    assert_eq!(hooks[0].original_ptr(), gateway.cast_const());
    assert_eq!(call(target_mixed_reverse), 99);
}

// --- a thread that would return into the overwritten bytes ---

#[cfg(target_arch = "x86_64")]
type Entry = extern "C" fn(usize, *const u8) -> u32;
#[cfg(target_arch = "x86")]
type Entry = extern "fastcall" fn(usize, *const u8) -> u32;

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

/// Calls its first argument and then returns 7. The call returns into the
/// bytes a 5-byte jump overwrites.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
extern "C" fn parking_target(_callee: usize, _stop: *const u8) -> u32 {
    naked_asm!(
        "push rbx",
        "call rcx",
        "pop rbx",
        "mov eax, 7",
        "ret",
        ".fill 16, 1, 0xCC",
    )
}

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
extern "fastcall" fn parking_target(_callee: usize, _stop: *const u8) -> u32 {
    naked_asm!("call ecx", "mov eax, 7", "ret", ".fill 16, 1, 0xCC")
}

#[test]
fn commit_fails_when_a_thread_returns_into_the_patch() {
    static STOP: AtomicU8 = AtomicU8::new(0);
    let target: Entry = parking_target;
    let target_ptr = target as *const () as *mut u8;
    let code = code_of(target_ptr);
    let before = bytes(code, 16);

    let thread =
        std::thread::spawn(move || black_box(target)(park as *const () as usize, STOP.as_ptr()));
    while PARKED.load(Ordering::Acquire) == 0 {
        std::thread::yield_now();
    }

    let mut tx = DetourTransaction::begin();
    tx.attach_patch(target_ptr, detour as *const u8)
        .expect("attach_patch");
    let result = tx.commit();

    STOP.store(1, Ordering::Release);
    let returned = thread.join().expect("join");

    match result {
        Err(DetourError::CommitFailed {
            kind: HookKind::Inline,
            source,
            ..
        }) => assert!(matches!(*source, DetourError::RelocationFailed)),
        other => panic!("expected a failed commit, got {other:?}"),
    }
    assert_eq!(bytes(code, 16), before);
    assert_eq!(returned, 7);
}
