// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

//! The named-hook registry seen from outside the crate: removing one hook by
//! name and replacing a name that is already taken.

use neohook::{DetourTransaction, Hook, registry};
use std::hint::black_box;

type Plain = extern "system" fn() -> u32;

/// Defines a hook target that returns `$value`.
macro_rules! target {
    ($name:ident, $value:expr) => {
        #[inline(never)]
        extern "system" fn $name() -> u32 {
            black_box($value)
        }
    };
}

target!(unhook_target, 7);
target!(other_target, 8);
target!(kept_target, 9);
target!(replaced_target, 10);
target!(replacing_target, 11);

#[inline(never)]
extern "system" fn detour() -> u32 {
    black_box(77)
}

fn call(target: Plain) -> u32 {
    black_box(target)()
}

fn hook(target: Plain) -> Hook {
    let mut tx = DetourTransaction::begin();
    tx.attach(target as *mut u8, detour as *const u8)
        .expect("attach");
    tx.commit().expect("commit").remove(0)
}

fn registered(name: &str) -> bool {
    registry::names().iter().any(|n| n == name)
}

#[test]
fn unhook_removes_the_named_hook() {
    assert_eq!(call(unhook_target), 7);
    assert!(registry::register("it-unhook", hook(unhook_target)).is_none());
    assert!(registered("it-unhook"));
    assert_eq!(call(unhook_target), 77);

    assert!(registry::unhook("it-unhook").expect("unhook"));
    assert_eq!(call(unhook_target), 7, "the target runs its own code again");
    assert!(!registered("it-unhook"));
    assert_eq!(registry::is_enabled("it-unhook"), None);

    // Nothing is left under the name.
    assert!(!registry::unhook("it-unhook").expect("second unhook"));
    assert!(!registry::unhook("it-never-registered").expect("unknown name"));
    assert_eq!(call(unhook_target), 7);
}

#[test]
fn unhook_leaves_other_names_alone() {
    assert!(registry::register("it-other", hook(other_target)).is_none());
    assert!(registry::register("it-kept", hook(kept_target)).is_none());
    assert_eq!((call(other_target), call(kept_target)), (77, 77));

    assert!(registry::unhook("it-other").expect("unhook"));
    assert_eq!((call(other_target), call(kept_target)), (8, 77));
    assert!(registered("it-kept"));
    assert_eq!(registry::is_enabled("it-kept"), Some(true));

    // A disabled hook is removed just the same.
    assert!(registry::disable("it-kept").expect("disable"));
    assert_eq!(call(kept_target), 9);
    assert!(registry::unhook("it-kept").expect("unhook"));
    assert!(!registered("it-kept"));
    assert!(!registry::enable("it-kept").expect("enable"));
    assert_eq!(call(kept_target), 9);
}

#[test]
fn register_returns_the_hook_it_replaces() {
    assert!(registry::register("it-replace", hook(replaced_target)).is_none());
    let trampoline = {
        let taken = registry::take("it-replace").expect("registered");
        let trampoline = taken.original_ptr();
        assert!(registry::register("it-replace", taken).is_none());
        trampoline
    };

    let previous = registry::register("it-replace", hook(replacing_target))
        .expect("the name was taken, so the old hook comes back");
    assert_eq!(previous.original_ptr(), trampoline);
    assert_eq!(
        registry::names()
            .iter()
            .filter(|n| *n == "it-replace")
            .count(),
        1
    );

    // The returned hook is still installed; dropping it is the caller's call.
    assert_eq!((call(replaced_target), call(replacing_target)), (77, 77));
    drop(previous);
    assert_eq!((call(replaced_target), call(replacing_target)), (10, 77));

    // The name now refers to the new hook.
    assert!(registry::unhook("it-replace").expect("unhook"));
    assert_eq!((call(replaced_target), call(replacing_target)), (10, 11));
    assert!(!registered("it-replace"));
}
