// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

//! The tamper callback runs on the watchdog thread. Dropping the watchdog from
//! there used to make that thread join itself and hang forever.

use neohook::{WatchMode, Watchdog, WatchdogError};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static WATCHDOG: Mutex<Option<Watchdog>> = Mutex::new(None);

#[test]
fn watchdog_can_be_dropped_from_its_callback() {
    let mut region = Box::new([0x90u8; 16]);
    let watchdog = Watchdog::with_interval(Duration::from_millis(10));
    watchdog.set_mode(WatchMode::DetectOnly);
    unsafe { watchdog.guard(region.as_ptr(), region.len()) }.expect("guard region");

    let (done_tx, done_rx) = mpsc::channel();
    let done_tx = Mutex::new(done_tx);
    watchdog.on_tamper(move |_| {
        let watchdog = WATCHDOG.lock().unwrap().take();
        drop(watchdog);
        let _ = done_tx.lock().unwrap().send(());
    });
    *WATCHDOG.lock().unwrap() = Some(watchdog);

    region[0] = 0xCC;
    assert!(
        done_rx.recv_timeout(Duration::from_secs(5)).is_ok(),
        "the callback never returned"
    );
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

#[test]
fn cleared_callback_is_not_called_again() {
    let mut region = Box::new([0x90u8; 16]);
    let byte = region.as_mut_ptr();
    let watchdog = Watchdog::with_interval(Duration::from_millis(5));
    unsafe { watchdog.guard(byte, region.len()) }.expect("guard region");

    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    watchdog.on_tamper(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
    });

    unsafe { byte.write_volatile(0xCC) };
    assert!(
        wait_until(|| calls.load(Ordering::SeqCst) == 1),
        "the callback never fired"
    );
    assert_eq!(watchdog.restorations(), 1);
    assert_eq!(unsafe { byte.read_volatile() }, 0x90);

    // Let a sweep see the region intact, so the next change is a new episode.
    std::thread::sleep(Duration::from_millis(100));
    watchdog.clear_on_tamper();

    unsafe { byte.write_volatile(0xCC) };
    assert!(
        wait_until(|| watchdog.restorations() == 2),
        "the watchdog stopped restoring"
    );
    assert_eq!(unsafe { byte.read_volatile() }, 0x90);
    // The callback would have run in the sweep that restored the byte.
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn guarded_counts_the_registered_regions() {
    let region = [0x90u8; 16];
    let watchdog = Watchdog::with_interval(Duration::from_millis(10));
    assert_eq!(watchdog.guarded(), 0);

    let first = unsafe { watchdog.guard(region.as_ptr(), 8) }.expect("guard");
    assert_eq!(watchdog.guarded(), 1);
    let second =
        unsafe { watchdog.guard_bytes(region.as_ptr().add(8), &[0x90; 8]) }.expect("guard_bytes");
    assert_eq!(watchdog.guarded(), 2);

    // A rejected region is not counted.
    assert_eq!(
        unsafe { watchdog.guard(std::ptr::null(), 8) },
        Err(WatchdogError::InvalidParameter)
    );
    assert_eq!(
        unsafe { watchdog.guard(region.as_ptr(), 0) },
        Err(WatchdogError::InvalidParameter)
    );
    assert_eq!(watchdog.guarded(), 2);

    assert!(watchdog.unguard(first));
    assert_eq!(watchdog.guarded(), 1);
    assert!(!watchdog.unguard(first), "already removed");
    assert_eq!(watchdog.guarded(), 1);
    assert!(watchdog.unguard(second));
    assert_eq!(watchdog.guarded(), 0);
}
