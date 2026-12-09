// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hot-patch hooks (`attach_hotpatch`): the jump to the detour goes into the
//! padding in front of the function, and the entry gets a two-byte jump back
//! to it. The trampoline holds only the instructions that jump cuts.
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
    let original = tx.attach_hotpatch(entry, detour).expect("attach_hotpatch");
    let mut hooks = tx.commit().expect("commit");

    assert_eq!(hooks.len(), 1);
    assert!(hooks[0].has_original());
    assert_eq!(hooks[0].original_ptr(), original.cast_const());
    // The trampoline runs the original while the function is redirected.
    let original: extern "C" fn() -> u32 = unsafe { std::mem::transmute(original) };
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
    assert_eq!(black_box(original)(), 42);

    // The trampoline stays valid while the hook is disabled.
    hooks[0].disable().expect("disable");
    assert_eq!(snapshot(page), before);
    assert_eq!(call(page), 42);
    assert_eq!(black_box(original)(), 42);
    hooks[0].enable().expect("enable");
    assert_eq!(call(page), 7);
    assert_eq!(black_box(original)(), 42);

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

/// A far detour does not fit into less than 14 bytes of padding as an absolute
/// jump: the padding gets a relative jump to a relay stub instead. This is the
/// layout of `free` and `_free_base` in ucrtbase.
#[cfg(target_arch = "x86_64")]
#[test]
fn hotpatch_reaches_a_far_detour_from_short_padding() {
    let page = code_page(0xCC);
    // A `ret` nine bytes in front of the entry leaves eight bytes of padding.
    unsafe { *page.add(ENTRY - 9) = 0xC3 };
    let before = snapshot(page);
    let entry = unsafe { page.add(ENTRY) };
    let detour = far_detour as *const u8;

    let distance = (detour as i64).wrapping_sub(entry as i64);
    if i32::try_from(distance).is_ok() {
        eprintln!("skipped: detour within rel32 reach");
        return;
    }

    let mut tx = DetourTransaction::begin();
    tx.attach_hotpatch(entry, detour).expect("attach_hotpatch");
    let mut hooks = tx.commit().expect("commit");
    assert!(hooks[0].has_original());

    let after = snapshot(page);
    assert_eq!(after[ENTRY - 5], 0xE9);
    assert_eq!(after[ENTRY..ENTRY + 2], [0xEB, 0xF9]);
    assert_eq!(after[..ENTRY - 5], before[..ENTRY - 5]);
    assert_eq!(after[ENTRY + 2..], before[ENTRY + 2..]);

    // The relative jump leads to a stub holding the absolute jump.
    let rel = i32::from_le_bytes(after[ENTRY - 4..ENTRY].try_into().unwrap());
    let relay = unsafe { entry.offset(rel as isize) };
    let stub = unsafe { std::slice::from_raw_parts(relay, 14) };
    assert_eq!(stub[..6], [0xFF, 0x25, 0, 0, 0, 0]);
    assert_eq!(stub[6..], (detour as u64).to_le_bytes());
    assert_eq!(call(page), 99);

    hooks[0].disable().expect("disable");
    assert_eq!(snapshot(page), before);
    assert_eq!(call(page), 42);
    hooks[0].enable().expect("enable");
    assert_eq!(call(page), 99);

    drop(hooks);
    assert_eq!(snapshot(page), before);
    assert_eq!(call(page), 42);
}

/// The allocator entry points of ucrtbase are preceded by 6 to 16 bytes of
/// padding and lie far from this binary.
#[cfg(target_arch = "x86_64")]
#[test]
fn hotpatch_attaches_to_the_ucrt_allocator_functions() {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

    let ucrt = unsafe { LoadLibraryA(c"ucrtbase.dll".as_ptr().cast()) };
    assert!(!ucrt.is_null());
    for name in [
        c"malloc",
        c"free",
        c"_malloc_base",
        c"_free_base",
        c"realloc",
    ] {
        let function = unsafe { GetProcAddress(ucrt, name.as_ptr().cast()) }
            .unwrap_or_else(|| panic!("{name:?} not exported"));
        // Queued only: the detour is not an allocator.
        let mut tx = DetourTransaction::begin();
        tx.attach_hotpatch(function as *mut u8, far_detour as *const u8)
            .unwrap_or_else(|err| panic!("attach_hotpatch({name:?}): {err:?}"));
        tx.abort();
    }
}

/// Hooks the allocator entry points of ucrtbase for real, with detours that
/// count the call and pass it on through the trampoline, and runs
/// allocations through them.
#[test]
fn hotpatched_ucrt_allocator_keeps_working() {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

    type Malloc = unsafe extern "C" fn(usize) -> *mut c_void;
    type Realloc = unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void;
    type Free = unsafe extern "C" fn(*mut c_void);

    static ORIGINAL_MALLOC: AtomicUsize = AtomicUsize::new(0);
    static ORIGINAL_REALLOC: AtomicUsize = AtomicUsize::new(0);
    static ORIGINAL_FREE: AtomicUsize = AtomicUsize::new(0);
    static MALLOCS: AtomicUsize = AtomicUsize::new(0);
    static REALLOCS: AtomicUsize = AtomicUsize::new(0);
    static FREES: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn malloc_detour(size: usize) -> *mut c_void {
        MALLOCS.fetch_add(1, Ordering::SeqCst);
        let original: Malloc =
            unsafe { std::mem::transmute(ORIGINAL_MALLOC.load(Ordering::SeqCst)) };
        unsafe { original(size) }
    }
    unsafe extern "C" fn realloc_detour(block: *mut c_void, size: usize) -> *mut c_void {
        REALLOCS.fetch_add(1, Ordering::SeqCst);
        let original: Realloc =
            unsafe { std::mem::transmute(ORIGINAL_REALLOC.load(Ordering::SeqCst)) };
        unsafe { original(block, size) }
    }
    unsafe extern "C" fn free_detour(block: *mut c_void) {
        FREES.fetch_add(1, Ordering::SeqCst);
        let original: Free = unsafe { std::mem::transmute(ORIGINAL_FREE.load(Ordering::SeqCst)) };
        unsafe { original(block) }
    }

    let ucrt = unsafe { LoadLibraryA(c"ucrtbase.dll".as_ptr().cast()) };
    assert!(!ucrt.is_null());
    let export = |name: &std::ffi::CStr| {
        unsafe { GetProcAddress(ucrt, name.as_ptr().cast()) }
            .unwrap_or_else(|| panic!("{name:?} not exported")) as usize
    };
    let malloc: Malloc = unsafe { std::mem::transmute(export(c"malloc")) };
    let realloc: Realloc = unsafe { std::mem::transmute(export(c"realloc")) };
    let free: Free = unsafe { std::mem::transmute(export(c"free")) };

    /// Allocates, grows and frees a set of blocks, checking their contents.
    fn churn(malloc: Malloc, realloc: Realloc, free: Free) {
        let mut blocks = Vec::new();
        for i in 0..64usize {
            let size = 16 + i * 24;
            let block = unsafe { black_box(malloc)(size) } as *mut u8;
            assert!(!block.is_null());
            unsafe { std::ptr::write_bytes(block, i as u8, size) };
            blocks.push((block, size));
        }
        for (i, (block, size)) in blocks.iter_mut().enumerate() {
            let grown = unsafe { black_box(realloc)(block.cast(), *size * 3) } as *mut u8;
            assert!(!grown.is_null());
            let kept = unsafe { std::slice::from_raw_parts(grown, *size) };
            assert!(
                kept.iter().all(|&b| b == i as u8),
                "block {i} lost its bytes"
            );
            *block = grown;
        }
        for (block, _) in blocks {
            unsafe { black_box(free)(block.cast()) };
        }
    }

    let mut tx = DetourTransaction::begin();
    for (function, detour, original) in [
        (
            malloc as usize,
            malloc_detour as *const () as usize,
            &ORIGINAL_MALLOC,
        ),
        (
            realloc as usize,
            realloc_detour as *const () as usize,
            &ORIGINAL_REALLOC,
        ),
        (
            free as usize,
            free_detour as *const () as usize,
            &ORIGINAL_FREE,
        ),
    ] {
        let trampoline = tx
            .attach_hotpatch(function as *mut u8, detour as *const u8)
            .expect("attach_hotpatch");
        original.store(trampoline as usize, Ordering::SeqCst);
    }
    let hooks = tx.commit().expect("commit");
    assert_eq!(hooks.len(), 3);

    churn(malloc, realloc, free);
    // Other code in the process may allocate as well.
    assert!(MALLOCS.load(Ordering::SeqCst) >= 64);
    assert!(REALLOCS.load(Ordering::SeqCst) >= 64);
    assert!(FREES.load(Ordering::SeqCst) >= 64);

    drop(hooks);
    let counts = [&MALLOCS, &REALLOCS, &FREES].map(|count| count.load(Ordering::SeqCst));
    churn(malloc, realloc, free);
    assert_eq!(
        [&MALLOCS, &REALLOCS, &FREES].map(|count| count.load(Ordering::SeqCst)),
        counts,
        "a detour ran after its hook was removed"
    );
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

/// Hooks the real `ucrtbase!_strdup` and calls the original through the
/// trampoline from inside the detour.
#[test]
fn hotpatch_trampoline_calls_a_real_function() {
    use std::ffi::{CStr, c_char};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

    type Strdup = unsafe extern "C" fn(*const c_char) -> *mut c_char;
    static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
    static CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn detour(text: *const c_char) -> *mut c_char {
        CALLS.fetch_add(1, Ordering::SeqCst);
        let original: Strdup = unsafe { std::mem::transmute(ORIGINAL.load(Ordering::SeqCst)) };
        unsafe { original(text) }
    }

    let ucrt = unsafe { LoadLibraryA(c"ucrtbase.dll".as_ptr().cast()) };
    assert!(!ucrt.is_null());
    let strdup = unsafe { GetProcAddress(ucrt, c"_strdup".as_ptr().cast()) }.expect("_strdup");
    let free = unsafe { GetProcAddress(ucrt, c"free".as_ptr().cast()) }.expect("free");
    let strdup: Strdup = unsafe { std::mem::transmute(strdup) };
    let free: unsafe extern "C" fn(*mut c_char) = unsafe { std::mem::transmute(free) };

    let mut tx = DetourTransaction::begin();
    let original = tx
        .attach_hotpatch(strdup as *mut u8, detour as *const u8)
        .expect("attach_hotpatch");
    ORIGINAL.store(original as usize, Ordering::SeqCst);
    let hooks = tx.commit().expect("commit");

    let copy = unsafe { black_box(strdup)(c"hot patch".as_ptr()) };
    assert!(!copy.is_null());
    assert_eq!(unsafe { CStr::from_ptr(copy) }, c"hot patch");
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    unsafe { free(copy) };

    drop(hooks);
    let copy = unsafe { black_box(strdup)(c"restored".as_ptr()) };
    assert_eq!(unsafe { CStr::from_ptr(copy) }, c"restored");
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    unsafe { free(copy) };
}
