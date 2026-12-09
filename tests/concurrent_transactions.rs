// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

//! Several threads install, verify, and remove hooks at the same time. NeoHook
//! serializes the critical section of each transaction process-wide (mirroring
//! Microsoft Detours' "one transaction at a time" model), so concurrent
//! transactions must complete without corrupting each other's state.
//!
//! - Table hooks on thread-local objects: no commit loses or leaks a hook.
//! - Inline hooks on one target per thread: the commits suspend each other's
//!   threads and still all go through.
//! - Inline hooks on one shared target: every commit checks for a live hook on
//!   its bytes and then patches them. Only one transaction at a time may be
//!   between the two, so exactly one of the racing commits wins.

use neohook::{DetourError, DetourTransaction, HookKind};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

#[repr(C)]
struct Object {
    vptr: *mut u8,
}

extern "system" fn base_method() -> i32 {
    1
}

extern "system" fn detour_method() -> i32 {
    2
}

unsafe fn call_slot0(obj: *const Object) -> i32 {
    let slot = unsafe { *((*obj).vptr as *mut *mut u8).add(0) };
    let f: extern "system" fn() -> i32 = unsafe { std::mem::transmute(slot) };
    f()
}

#[test]
fn concurrent_transactions_keep_their_hooks_apart() {
    const THREADS: usize = 8;
    const ITERATIONS: usize = 25;

    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::new();

    for _ in 0..THREADS {
        let barrier = Arc::clone(&barrier);

        handles.push(thread::spawn(move || {
            // Thread-local table and object: nothing here is shared between
            // threads except the state inside NeoHook.
            let mut vtable: [*mut u8; 1] = [base_method as *mut u8];
            let mut object = Object {
                vptr: vtable.as_mut_ptr() as *mut u8,
            };

            // Maximize the chance of overlapping commits.
            barrier.wait();

            for _ in 0..ITERATIONS {
                let mut tx = DetourTransaction::begin();
                tx.attach_vtable_instance(
                    &mut object.vptr as *mut *mut u8,
                    0,
                    1,
                    detour_method as *const u8,
                )
                .expect("attach_vtable_instance should succeed");

                let hooks = tx.commit().expect("commit should succeed");
                assert_eq!(unsafe { call_slot0(&object) }, 2);

                drop(hooks);
                assert_eq!(unsafe { call_slot0(&object) }, 1);
            }
        }));
    }

    for handle in handles {
        handle.join().expect("a worker thread panicked");
    }
}

/// One function per `N`, so every worker has code of its own to patch.
#[inline(never)]
extern "system" fn own_target<const N: usize>(x: usize) -> usize {
    black_box(x) + black_box(N)
}

#[inline(never)]
extern "system" fn own_detour<const N: usize>(x: usize) -> usize {
    black_box(x) + black_box(N) + 1000
}

/// Hooks, checks and unhooks `own_target::<N>` over and over.
fn hook_own_target<const N: usize>(iterations: usize) {
    let target: extern "system" fn(usize) -> usize = own_target::<N>;
    for i in 0..iterations {
        let mut tx = DetourTransaction::begin();
        tx.attach(target as *mut u8, own_detour::<N> as *const u8)
            .expect("attach");
        let hooks = tx.commit().expect("commit");
        assert_eq!(
            black_box(target)(i),
            i + N + 1000,
            "worker {N} lost its hook"
        );

        drop(hooks);
        assert_eq!(black_box(target)(i), i + N, "worker {N} kept its hook");
    }
}

const WORKERS: [fn(usize); 6] = [
    hook_own_target::<1>,
    hook_own_target::<2>,
    hook_own_target::<3>,
    hook_own_target::<4>,
    hook_own_target::<5>,
    hook_own_target::<6>,
];

#[test]
fn concurrent_inline_commits_all_take_effect() {
    const ITERATIONS: usize = 25;

    let barrier = Arc::new(Barrier::new(WORKERS.len()));
    let handles: Vec<_> = WORKERS
        .into_iter()
        .map(|worker| {
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                worker(ITERATIONS);
            })
        })
        .collect();

    for handle in handles {
        handle.join().expect("a worker thread panicked");
    }
}

/// Every attach looks for free memory near its target, and all of them find
/// the same spots.
#[test]
fn concurrent_attaches_all_get_their_memory() {
    const ROUNDS: usize = 25;
    const THREADS: usize = 6;

    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let mut failures = Vec::new();
                for _ in 0..ROUNDS {
                    let mut tx = DetourTransaction::begin();
                    barrier.wait();
                    if let Err(e) = tx.attach(shared_target as *mut u8, shared_detour as *const u8)
                    {
                        failures.push(e);
                    }
                    tx.abort();
                }
                failures
            })
        })
        .collect();

    let failures: Vec<_> = handles
        .into_iter()
        .flat_map(|handle| handle.join().expect("a worker thread panicked"))
        .collect();
    assert!(failures.is_empty(), "failed attaches: {failures:?}");
}

#[inline(never)]
extern "system" fn shared_target(x: usize) -> usize {
    black_box(x) + 1
}

#[inline(never)]
extern "system" fn shared_detour(x: usize) -> usize {
    black_box(x) + 100
}

fn call_shared_target() -> usize {
    black_box(shared_target as extern "system" fn(usize) -> usize)(1)
}

#[test]
fn racing_commits_on_one_target_have_exactly_one_winner() {
    const THREADS: usize = 6;
    const ROUNDS: usize = 30;

    let barrier = Arc::new(Barrier::new(THREADS));
    let winners = Arc::new(AtomicUsize::new(0));

    // A worker that stopped early would leave the others at the barrier, so
    // the workers only collect what went wrong.
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            let winners = Arc::clone(&winners);
            thread::spawn(move || {
                let mut problems = Vec::new();
                for round in 0..ROUNDS {
                    // Nothing is hooked yet, so every attach is accepted.
                    let mut tx = DetourTransaction::begin();
                    if let Err(e) = tx.attach(shared_target as *mut u8, shared_detour as *const u8)
                    {
                        problems.push(format!("round {round}: attach error {e:?}"));
                    }

                    barrier.wait();
                    let hooks = match tx.commit() {
                        Ok(hooks) => {
                            winners.fetch_add(1, Ordering::SeqCst);
                            Some(hooks)
                        }
                        Err(DetourError::CommitFailed {
                            index: 0,
                            kind: HookKind::Inline,
                            source,
                        }) if matches!(*source, DetourError::InvalidParameter) => None,
                        Err(other) => {
                            problems.push(format!("round {round}: commit error {other:?}"));
                            None
                        }
                    };

                    // Every commit of the round is over.
                    barrier.wait();
                    let won = winners.load(Ordering::SeqCst);
                    if won != round + 1 {
                        problems.push(format!("round {round}: {won} commits succeeded so far"));
                    }
                    if call_shared_target() != 101 {
                        problems.push(format!("round {round}: the target is not hooked"));
                    }

                    barrier.wait();
                    drop(hooks);
                    // The winner has unhooked.
                    barrier.wait();
                    if call_shared_target() != 2 {
                        problems.push(format!("round {round}: the target is still hooked"));
                    }
                }
                problems
            })
        })
        .collect();

    let problems: Vec<_> = handles
        .into_iter()
        .flat_map(|handle| handle.join().expect("a worker thread panicked"))
        .collect();
    assert!(problems.is_empty(), "{problems:#?}");
    assert_eq!(winners.load(Ordering::SeqCst), ROUNDS);
}
