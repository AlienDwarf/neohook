// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hot-patch hooks (`attach_hotpatch`): the jump to the detour goes into the
//! padding in front of the function, and the entry gets a two-byte jump back
//! to it.
//!
//! The file name avoids "patch": Windows takes a 32-bit executable with that
//! word in its name for an installer and refuses to start it unelevated.

#![cfg(windows)]

use neohook::{DetourError, DetourTransaction, Hook};
use std::hint::black_box;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc,
};

const PAGE: usize = 4096;
/// Offset of the function inside the page.
const ENTRY: usize = 64;
/// Offset of a detour that lives in the same page, within rel32 reach.
const NEAR_DETOUR: usize = 256;

/// `mov eax, 42; ret`
const FUNCTION: [u8; 6] = [0xB8, 42, 0, 0, 0, 0xC3];
/// `mov eax, 7; ret`
const DETOUR: [u8; 6] = [0xB8, 7, 0, 0, 0, 0xC3];

/// Builds an executable page filled with `fill` that holds the function at
/// [`ENTRY`] and a detour at [`NEAR_DETOUR`]. The page is never freed.
fn code_page(fill: u8) -> *mut u8 {
    unsafe {
        let page = VirtualAlloc(
            std::ptr::null(),
            PAGE,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        ) as *mut u8;
        assert!(!page.is_null());
        std::ptr::write_bytes(page, fill, PAGE);
        std::ptr::copy_nonoverlapping(FUNCTION.as_ptr(), page.add(ENTRY), FUNCTION.len());
        std::ptr::copy_nonoverlapping(DETOUR.as_ptr(), page.add(NEAR_DETOUR), DETOUR.len());
        page
    }
}

fn snapshot(page: *mut u8) -> Vec<u8> {
    unsafe { std::slice::from_raw_parts(page, PAGE).to_vec() }
}

fn call(page: *mut u8) -> u32 {
    let function: extern "C" fn() -> u32 = unsafe { std::mem::transmute(page.add(ENTRY)) };
    black_box(function)()
}

#[cfg(target_arch = "x86_64")]
extern "C" fn far_detour() -> u32 {
    black_box(99)
}

fn near_hotpatch(fill: u8) {
    let page = code_page(fill);
    let before = snapshot(page);
    let entry = unsafe { page.add(ENTRY) };
    let detour = unsafe { page.add(NEAR_DETOUR) };

    let mut tx = DetourTransaction::begin();
    tx.attach_hotpatch(entry, detour).expect("attach_hotpatch");
    let mut hooks = tx.commit().expect("commit");

    assert_eq!(hooks.len(), 1);
    assert!(!hooks[0].has_original());
    assert!(hooks[0].original_ptr().is_null());
    let Hook::Inline(inline) = &hooks[0] else {
        panic!("expected an inline hook");
    };
    assert_eq!(inline.target, unsafe { entry.sub(5) });
    assert_eq!(inline.stolen_len, 7);

    let after = snapshot(page);
    let rel = (NEAR_DETOUR - ENTRY) as i32;
    assert_eq!(after[ENTRY - 5], 0xE9);
    assert_eq!(after[ENTRY - 4..ENTRY], rel.to_le_bytes());
    assert_eq!(after[ENTRY..ENTRY + 2], [0xEB, 0xF9]);
    // Only the padding and the two entry bytes changed.
    assert_eq!(after[..ENTRY - 5], before[..ENTRY - 5]);
    assert_eq!(after[ENTRY + 2..], before[ENTRY + 2..]);
    assert_eq!(call(page), 7);

    hooks[0].disable().expect("disable");
    assert_eq!(snapshot(page), before);
    assert_eq!(call(page), 42);
    hooks[0].enable().expect("enable");
    assert_eq!(call(page), 7);

    hooks.pop().unwrap().unhook().expect("unhook");
    assert_eq!(snapshot(page), before);
    assert_eq!(call(page), 42);
}

#[test]
fn hotpatch_uses_int3_padding() {
    near_hotpatch(0xCC);
}

#[test]
fn hotpatch_uses_nop_padding() {
    near_hotpatch(0x90);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn hotpatch_reaches_a_far_detour_with_an_absolute_jump() {
    let page = code_page(0xCC);
    let before = snapshot(page);
    let entry = unsafe { page.add(ENTRY) };
    let detour = far_detour as *const u8;

    let distance = (detour as i64).wrapping_sub(entry as i64);
    if i32::try_from(distance).is_ok() {
        // The page landed within rel32 reach of this binary: the other tests
        // cover that layout.
        eprintln!("skipped: detour within rel32 reach");
        return;
    }

    let mut tx = DetourTransaction::begin();
    tx.attach_hotpatch(entry, detour).expect("attach_hotpatch");
    let hooks = tx.commit().expect("commit");

    let after = snapshot(page);
    assert_eq!(after[ENTRY - 14..ENTRY - 8], [0xFF, 0x25, 0, 0, 0, 0]);
    assert_eq!(after[ENTRY - 8..ENTRY], (detour as u64).to_le_bytes());
    assert_eq!(after[ENTRY..ENTRY + 2], [0xEB, 0xF0]);
    assert_eq!(call(page), 99);

    drop(hooks);
    assert_eq!(snapshot(page), before);
    assert_eq!(call(page), 42);
}

#[test]
fn hotpatch_needs_padding_before_the_function() {
    let page = code_page(0xCC);
    // A `ret` three bytes in front of the entry leaves too little padding.
    unsafe { *page.add(ENTRY - 3) = 0xC3 };
    let before = snapshot(page);

    let mut tx = DetourTransaction::begin();
    assert!(matches!(
        tx.attach_hotpatch(unsafe { page.add(ENTRY) }, unsafe { page.add(NEAR_DETOUR) }),
        Err(DetourError::InvalidParameter)
    ));
    let hooks = tx.commit().expect("commit");

    assert!(hooks.is_empty());
    assert_eq!(snapshot(page), before);
    assert_eq!(call(page), 42);
}

#[test]
fn a_hotpatched_function_cannot_be_hooked_again() {
    let page = code_page(0xCC);
    let entry = unsafe { page.add(ENTRY) };
    let detour = unsafe { page.add(NEAR_DETOUR) };

    let mut tx = DetourTransaction::begin();
    tx.attach_hotpatch(entry, detour).expect("attach_hotpatch");
    let hooks = tx.commit().expect("commit");
    let patched = snapshot(page);

    let mut tx = DetourTransaction::begin();
    assert!(matches!(
        tx.attach(entry, detour),
        Err(DetourError::InvalidParameter)
    ));
    assert!(matches!(
        tx.attach_patch(entry, detour),
        Err(DetourError::InvalidParameter)
    ));
    assert!(matches!(
        tx.attach_hotpatch(entry, detour),
        Err(DetourError::InvalidParameter)
    ));
    tx.abort();

    assert_eq!(snapshot(page), patched);
    assert_eq!(call(page), 7);
    drop(hooks);
    assert_eq!(call(page), 42);
}
