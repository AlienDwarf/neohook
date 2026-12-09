// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The watchdog entry points of the C API: a guarded inline hook is reverted
//! behind the library's back and the watchdog reacts.

#![cfg(windows)]

use neohook::api::*;
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc,
};

/// Offset of a detour in the code page, within rel32 reach of the function.
const NEAR_DETOUR: usize = 256;
/// Bytes guarded at the function entry; covers the 5-byte jump.
const GUARDED: usize = 16;
/// Sweep interval of the watchdog.
const INTERVAL_MS: u32 = 5;

/// Builds an executable page of `int3` that starts with `mov eax, 42; ret`
/// and holds `mov eax, 7; ret` at [`NEAR_DETOUR`]. The page is never freed.
fn code_page() -> *mut u8 {
    unsafe {
        let page = VirtualAlloc(
            ptr::null(),
            4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        ) as *mut u8;
        assert!(!page.is_null());
        ptr::write_bytes(page, 0xCC, 4096);
        let function = [0xB8u8, 42, 0, 0, 0, 0xC3];
        let detour = [0xB8u8, 7, 0, 0, 0, 0xC3];
        ptr::copy_nonoverlapping(function.as_ptr(), page, function.len());
        ptr::copy_nonoverlapping(detour.as_ptr(), page.add(NEAR_DETOUR), detour.len());
        page
    }
}

fn call(page: *mut u8) -> u32 {
    let function: extern "C" fn() -> u32 = unsafe { std::mem::transmute(page) };
    black_box(function)()
}

fn guarded_bytes(page: *mut u8) -> Vec<u8> {
    unsafe { std::slice::from_raw_parts(page, GUARDED).to_vec() }
}

/// Overwrites the guarded bytes, as a self-check of the host would.
fn overwrite(page: *mut u8, image: &[u8]) {
    unsafe { ptr::copy_nonoverlapping(image.as_ptr(), page, image.len()) };
}

fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    condition()
}

/// Long enough for several sweeps to pass.
fn let_it_sweep() {
    std::thread::sleep(Duration::from_millis(100));
}

struct Event {
    guard_id: u64,
    target: usize,
    expected: Vec<u8>,
    found: Vec<u8>,
    restored: i32,
}

static EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());
/// Counted through the `user` pointer the callback receives.
static USER_HITS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn on_tamper(
    guard_id: u64,
    target: *const u8,
    expected: *const u8,
    found: *const u8,
    len: usize,
    restored: i32,
    user: *mut c_void,
) {
    unsafe {
        (*(user as *const AtomicUsize)).fetch_add(1, Ordering::SeqCst);
        EVENTS.lock().unwrap().push(Event {
            guard_id,
            target: target as usize,
            expected: std::slice::from_raw_parts(expected, len).to_vec(),
            found: std::slice::from_raw_parts(found, len).to_vec(),
            restored,
        });
    }
}

fn events() -> usize {
    EVENTS.lock().unwrap().len()
}

#[test]
fn ffi_watchdog_restores_a_tampered_hook() {
    let page = code_page();
    let original = guarded_bytes(page);
    assert_eq!(call(page), 42);

    unsafe {
        let tx = detours_transaction_begin();
        let trampoline = detours_transaction_attach(tx, page, page.add(NEAR_DETOUR));
        assert!(!trampoline.is_null());
        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());
        assert_eq!(call(page), 7);
        let patched = guarded_bytes(page);
        assert_ne!(patched, original);

        let wd = detours_watchdog_create(INTERVAL_MS);
        assert!(!wd.is_null());
        let user = &USER_HITS as *const AtomicUsize as *mut c_void;
        assert_eq!(detours_watchdog_set_on_tamper(wd, Some(on_tamper), user), 1);
        let id = detours_watchdog_guard(wd, page, GUARDED);
        assert_ne!(id, 0);
        let_it_sweep();
        assert_eq!(
            detours_watchdog_restorations(wd),
            0,
            "nothing to restore yet"
        );
        assert_eq!(events(), 0);

        // Restore mode: the jump is written back and reported.
        overwrite(page, &original);
        assert!(wait_until(|| events() == 1), "the callback never fired");
        assert_eq!(detours_watchdog_restorations(wd), 1);
        assert_eq!(guarded_bytes(page), patched);
        assert_eq!(call(page), 7);
        {
            let events = EVENTS.lock().unwrap();
            assert_eq!(events[0].guard_id, id);
            assert_eq!(events[0].target, page as usize);
            assert_eq!(events[0].expected, patched);
            assert_eq!(events[0].found, original);
            assert_eq!(events[0].restored, 1);
        }
        assert_eq!(USER_HITS.load(Ordering::SeqCst), 1);

        // Detect-only: reported, but left as found.
        let_it_sweep();
        assert_eq!(detours_watchdog_set_mode(wd, 1), 1);
        overwrite(page, &original);
        assert!(wait_until(|| events() == 2), "the callback never fired");
        assert_eq!(EVENTS.lock().unwrap()[1].restored, 0);
        let_it_sweep();
        assert_eq!(detours_watchdog_restorations(wd), 1);
        assert_eq!(guarded_bytes(page), original);
        assert_eq!(call(page), 42);

        // Back in restore mode the same episode is repaired, not reported again.
        assert_eq!(detours_watchdog_set_mode(wd, 0), 1);
        assert!(wait_until(|| detours_watchdog_restorations(wd) == 2));
        assert_eq!(guarded_bytes(page), patched);
        assert_eq!(call(page), 7);
        let_it_sweep();
        assert_eq!(events(), 2);

        // A null callback clears the installed one.
        assert_eq!(detours_watchdog_set_on_tamper(wd, None, ptr::null_mut()), 1);
        overwrite(page, &original);
        assert!(wait_until(|| detours_watchdog_restorations(wd) == 3));
        assert_eq!(guarded_bytes(page), patched);
        let_it_sweep();
        assert_eq!(events(), 2);
        assert_eq!(USER_HITS.load(Ordering::SeqCst), 2);

        // An unguarded region is left alone.
        assert_eq!(detours_watchdog_unguard(wd, id), 1);
        assert_eq!(detours_watchdog_unguard(wd, id), 0, "already removed");
        overwrite(page, &original);
        let_it_sweep();
        assert_eq!(detours_watchdog_restorations(wd), 3);
        assert_eq!(guarded_bytes(page), original);
        assert_eq!(call(page), 42);

        assert_eq!(detours_watchdog_destroy(wd), 1);
        // Put the jump back so the unhook finds what the hook wrote.
        overwrite(page, &patched);
        assert_eq!(detours_handle_unhook_and_free(handle), 1);
    }
    assert_eq!(guarded_bytes(page), original);
    assert_eq!(call(page), 42);
}

#[test]
fn ffi_watchdog_rejects_null_arguments() {
    let region = [0x90u8; 8];

    unsafe {
        assert_eq!(
            detours_watchdog_guard(ptr::null_mut(), region.as_ptr(), region.len()),
            0
        );
        assert_eq!(detours_watchdog_unguard(ptr::null_mut(), 1), 0);
        assert_eq!(detours_watchdog_restorations(ptr::null()), 0);
        assert_eq!(detours_watchdog_set_mode(ptr::null(), 1), 0);
        assert_eq!(
            detours_watchdog_set_on_tamper(ptr::null(), Some(on_tamper), ptr::null_mut()),
            0
        );
        assert_eq!(detours_watchdog_destroy(ptr::null_mut()), 0);

        // An interval of 0 still yields a watchdog.
        let wd = detours_watchdog_create(0);
        assert!(!wd.is_null());
        assert_eq!(detours_watchdog_guard(wd, ptr::null(), region.len()), 0);
        assert_eq!(detours_watchdog_guard(wd, region.as_ptr(), 0), 0);
        assert_eq!(detours_watchdog_unguard(wd, 0), 0, "0 is never a guard id");

        // Ids are handed out per guard, and each can be removed once.
        let first = detours_watchdog_guard(wd, region.as_ptr(), region.len());
        let second = detours_watchdog_guard(wd, region.as_ptr(), region.len());
        assert_ne!(first, 0);
        assert_ne!(second, 0);
        assert_ne!(first, second);
        assert_eq!(detours_watchdog_unguard(wd, first), 1);
        assert_eq!(detours_watchdog_unguard(wd, first), 0);
        assert_eq!(detours_watchdog_unguard(wd, second), 1);

        assert_eq!(detours_watchdog_destroy(wd), 1);
    }
}
