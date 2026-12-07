// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

use neohook::DetourTransaction;
use std::hint::black_box;
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::Duration;

#[inline(never)]
extern "C" fn target_function(x: i32) -> i32 {
    sub_function_slow();
    black_box(x) + 1
}

#[inline(never)]
extern "C" fn sub_function_slow() {
    // While this thread is sleeping, the return address back into
    // `target_function` remains on the stack.
    INSIDE_TARGET.store(true, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(200));
}

static INSIDE_TARGET: AtomicBool = AtomicBool::new(false);
static DETOUR_CALLED: AtomicBool = AtomicBool::new(false);

#[inline(never)]
extern "C" fn detour_function(x: i32) -> i32 {
    DETOUR_CALLED.store(true, Ordering::SeqCst);
    black_box(x) + 100
}

#[test]
fn call_in_flight_during_the_commit_finishes_on_the_original_code() {
    DETOUR_CALLED.store(false, Ordering::SeqCst);
    INSIDE_TARGET.store(false, Ordering::SeqCst);

    let barrier = Arc::new(Barrier::new(2));
    let worker_barrier = Arc::clone(&barrier);

    let handle = thread::spawn(move || {
        worker_barrier.wait();
        target_function(10)
    });

    barrier.wait();

    // The hook must go in while the worker is inside `target_function`.
    while !INSIDE_TARGET.load(Ordering::SeqCst) {
        thread::yield_now();
    }

    let mut tx = DetourTransaction::begin();

    #[cfg(debug_assertions)]
    tx.dump_state();

    let target_ptr = target_function as *mut u8;
    let detour_ptr = detour_function as *const u8;

    let attach_result = tx.attach(target_ptr, detour_ptr);
    assert!(attach_result.is_ok(), "failed to attach hook");

    let hooks = tx.commit().expect("failed to commit hook");

    let final_value = handle.join().expect("worker thread crashed");

    // The worker entered before the hook existed, so it has to come back
    // through the original code, wherever its return address pointed.
    assert_eq!(final_value, 11);
    assert!(
        !DETOUR_CALLED.load(Ordering::SeqCst),
        "the in-flight call ended up in the detour"
    );

    // A fresh call after the hook must go through the detour.
    assert_eq!(target_function(10), 110);
    assert!(DETOUR_CALLED.load(Ordering::SeqCst));

    drop(hooks);
    assert_eq!(target_function(10), 11);
}
