// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Attaching to a function that already carries an installed inline hook must
//! be rejected. The jump that hook wrote is not a thunk: following it queues
//! the new hook on the first hook's detour instead of on the function.

#[cfg(all(test, windows))]
mod tests {
    use neohook::{DetourError, DetourTransaction};
    use std::arch::naked_asm;
    use std::hint::black_box;

    type Fn1 = extern "C" fn(i32) -> i32;

    #[inline(never)]
    extern "C" fn target_plain(value: i32) -> i32 {
        black_box(value) + black_box(1)
    }

    #[inline(never)]
    extern "C" fn target_thunked(value: i32) -> i32 {
        black_box(value) + black_box(2)
    }

    #[inline(never)]
    extern "C" fn target_swapped(value: i32) -> i32 {
        black_box(value) + black_box(3)
    }

    #[inline(never)]
    extern "C" fn target_chained(value: i32) -> i32 {
        black_box(value) + black_box(4)
    }

    /// A jump thunk in front of `target_thunked`, as an incremental linker
    /// would emit one.
    #[unsafe(naked)]
    extern "C" fn thunk_to_target(_value: i32) -> i32 {
        naked_asm!("jmp {target}", target = sym target_thunked)
    }

    #[inline(never)]
    extern "C" fn first_detour(value: i32) -> i32 {
        black_box(value) + black_box(1000)
    }

    #[inline(never)]
    extern "C" fn second_detour(value: i32) -> i32 {
        black_box(value) + black_box(2000)
    }

    fn call(f: Fn1, value: i32) -> i32 {
        black_box(f)(value)
    }

    #[test]
    fn attach_on_a_hooked_target_is_rejected() {
        let target = target_plain as *mut u8;

        let mut tx = DetourTransaction::begin();
        tx.attach(target, first_detour as *const u8)
            .expect("first attach failed");
        let hooks = tx.commit().expect("first commit failed");
        assert_eq!(call(target_plain, 1), 1001);

        let mut tx = DetourTransaction::begin();
        let second = tx.attach(target, second_detour as *const u8);
        assert!(
            matches!(second, Err(DetourError::InvalidParameter)),
            "a second hook on a hooked target must be rejected, got {second:?}"
        );
        let installed = tx.commit().expect("empty commit failed");
        assert!(installed.is_empty());

        assert_eq!(call(target_plain, 1), 1001, "the first hook must stay");
        assert_eq!(
            call(first_detour, 1),
            1001,
            "the first hook's detour must not be patched"
        );

        drop(hooks);
        assert_eq!(call(target_plain, 1), 2);

        // Once the first hook is gone the target can be hooked again.
        let mut tx = DetourTransaction::begin();
        tx.attach(target, second_detour as *const u8)
            .expect("attach after unhook failed");
        let hooks = tx.commit().expect("second commit failed");
        assert_eq!(call(target_plain, 1), 2001);
        drop(hooks);
        assert_eq!(call(target_plain, 1), 2);
    }

    #[test]
    fn attach_through_a_thunk_to_a_hooked_target_is_rejected() {
        assert_eq!(call(thunk_to_target, 1), 3, "sanity before hook");

        let mut tx = DetourTransaction::begin();
        tx.attach(target_thunked as *mut u8, first_detour as *const u8)
            .expect("first attach failed");
        let hooks = tx.commit().expect("first commit failed");
        assert_eq!(call(thunk_to_target, 1), 1001);

        let mut tx = DetourTransaction::begin();
        let second = tx.attach(thunk_to_target as *mut u8, second_detour as *const u8);
        assert!(
            matches!(second, Err(DetourError::InvalidParameter)),
            "a thunk leading to a hooked target must be rejected, got {second:?}"
        );
        tx.abort();

        assert_eq!(call(thunk_to_target, 1), 1001);
        assert_eq!(call(first_detour, 1), 1001);

        drop(hooks);
        assert_eq!(call(thunk_to_target, 1), 3);

        // Without the hook the thunk resolves to the function again.
        let mut tx = DetourTransaction::begin();
        tx.attach(thunk_to_target as *mut u8, second_detour as *const u8)
            .expect("attach through the thunk failed");
        let hooks = tx.commit().expect("commit through the thunk failed");
        assert_eq!(call(target_thunked, 1), 2001);
        drop(hooks);
        assert_eq!(call(target_thunked, 1), 3);
    }

    #[test]
    fn detach_and_attach_on_one_target_does_not_hook_the_old_detour() {
        let target = target_swapped as *mut u8;

        let mut tx = DetourTransaction::begin();
        tx.attach(target, first_detour as *const u8)
            .expect("first attach failed");
        let mut hooks = tx.commit().expect("first commit failed");
        assert_eq!(call(target_swapped, 1), 1001);

        let mut tx = DetourTransaction::begin();
        tx.detach(&mut hooks[0]).expect("detach should queue");
        let second = tx.attach(target, second_detour as *const u8);
        assert!(
            matches!(second, Err(DetourError::InvalidParameter)),
            "the target is still hooked while the detach is only queued, got {second:?}"
        );
        let installed = tx.commit().expect("detach commit failed");
        assert!(installed.is_empty());

        assert_eq!(call(target_swapped, 1), 4, "the detach must apply");
        assert_eq!(
            call(first_detour, 1),
            1001,
            "the old detour must not be patched"
        );
    }

    #[test]
    fn chaining_on_the_gateway_still_works() {
        let target = target_chained as *mut u8;

        let mut tx = DetourTransaction::begin();
        let gateway = tx
            .attach(target, first_detour as *const u8)
            .expect("first attach failed");
        let first = tx.commit().expect("first commit failed");

        let mut tx = DetourTransaction::begin();
        tx.attach(gateway, second_detour as *const u8)
            .expect("chaining on the gateway failed");
        let second = tx.commit().expect("chained commit failed");

        // The target still enters the first detour; the original, reached
        // through the gateway, now runs the chained detour.
        assert_eq!(call(target_chained, 1), 1001);
        let original: Fn1 = unsafe { std::mem::transmute(gateway) };
        assert_eq!(call(original, 1), 2001);

        drop(second);
        assert_eq!(call(original, 1), 5);
        drop(first);
        assert_eq!(call(target_chained, 1), 5);
    }
}
