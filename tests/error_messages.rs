// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

//! Exhaustive coverage of the `Display` / `From` / `Error::source` surfaces of
//! every public error type. These arms are otherwise only reached on rare OS
//! failures, so they are pinned here directly by constructing each variant.

use neohook::{
    DelayHookError, DetourError, EatHookError, HookKind, IatHookError, Int3HookError, PatternError,
    VTableHookError, VehHookError,
};

fn io_err() -> std::io::Error {
    std::io::Error::from_raw_os_error(5) // ERROR_ACCESS_DENIED
}

#[test]
fn hook_kind_display_covers_every_variant() {
    assert_eq!(HookKind::Inline.to_string(), "inline");
    assert_eq!(HookKind::Iat.to_string(), "IAT");
    assert_eq!(HookKind::Eat.to_string(), "EAT");
    assert_eq!(HookKind::Vtable.to_string(), "VTable");
    assert_eq!(HookKind::VtableInstance.to_string(), "per-instance VTable");
    assert_eq!(HookKind::Detach.to_string(), "detach");
}

#[test]
fn detour_error_display_covers_every_variant() {
    let cases = [
        (
            DetourError::NotStarted,
            "Transaction not started or already finished",
        ),
        (
            DetourError::AllocationFailed,
            "Failed to allocate memory for trampoline",
        ),
        (
            DetourError::RelocationFailed,
            "Failed to relocate instructions to trampoline",
        ),
        (
            DetourError::InvalidParameter,
            "One or more parameters were invalid",
        ),
        (
            DetourError::Pattern(PatternError::Empty),
            "Signature parse error: signature is empty",
        ),
        (
            DetourError::PatternNotFound,
            "Signature did not match in the target module",
        ),
        (
            DetourError::Iat(IatHookError::TargetNotFound),
            "IAT hook error: target import not found",
        ),
        (
            DetourError::Eat(EatHookError::TargetIsForwarder),
            "EAT hook error: target export is a forwarder, not code",
        ),
        (
            DetourError::Vtable(VTableHookError::InvalidParameter),
            "VTable hook error: invalid VTable hook parameters",
        ),
        (
            DetourError::CommitFailed {
                index: 2,
                kind: HookKind::Inline,
                source: Box::new(DetourError::AllocationFailed),
            },
            "commit failed at inline hook #2 (rolled back): \
             Failed to allocate memory for trampoline",
        ),
        (
            DetourError::ThreadContextUnavailable { thread_id: 4711 },
            "Could not read the context of thread 4711",
        ),
        (
            DetourError::ThreadsNotFrozen,
            "Threads kept starting while the process was suspended",
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }

    // Error::source is Some only for CommitFailed.
    use std::error::Error;
    assert!(DetourError::NotStarted.source().is_none());
    let nested = DetourError::CommitFailed {
        index: 1,
        kind: HookKind::Eat,
        source: Box::new(DetourError::InvalidParameter),
    };
    let source = nested.source().expect("CommitFailed has a source");
    assert_eq!(source.to_string(), "One or more parameters were invalid");
}

#[test]
fn detour_error_from_conversions() {
    let from_iat: DetourError = IatHookError::InvalidParameter.into();
    assert!(matches!(from_iat, DetourError::Iat(_)));

    let from_pat: DetourError = PatternError::Empty.into();
    assert!(matches!(from_pat, DetourError::Pattern(_)));

    let from_eat: DetourError = EatHookError::TargetNotFound.into();
    assert!(matches!(from_eat, DetourError::Eat(_)));

    let from_vtable: DetourError = VTableHookError::AllocationFailed.into();
    assert!(matches!(from_vtable, DetourError::Vtable(_)));
}

#[test]
fn iat_hook_error_display() {
    let cases = [
        (
            IatHookError::InvalidParameter,
            "invalid IAT hook parameters".to_string(),
        ),
        (IatHookError::InvalidPeImage, "invalid PE image".to_string()),
        (
            IatHookError::ImportTableUnavailable,
            "import table unavailable".to_string(),
        ),
        (
            IatHookError::NameResolutionUnavailable,
            "name resolution unavailable".to_string(),
        ),
        (
            IatHookError::TargetNotFound,
            "target import not found".to_string(),
        ),
        (
            IatHookError::ProtectFailed(io_err()),
            format!("failed to change page protection: {}", io_err()),
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
}

#[test]
fn eat_hook_error_display() {
    let cases = [
        (
            EatHookError::InvalidParameter,
            "invalid EAT hook parameters".to_string(),
        ),
        (EatHookError::InvalidPeImage, "invalid PE image".to_string()),
        (
            EatHookError::ExportTableUnavailable,
            "export table unavailable".to_string(),
        ),
        (
            EatHookError::TargetNotFound,
            "target export not found".to_string(),
        ),
        (
            EatHookError::TargetIsForwarder,
            "target export is a forwarder, not code".to_string(),
        ),
        (
            EatHookError::DetourUnreachable,
            "detour is unreachable as a 32-bit export RVA".to_string(),
        ),
        (
            EatHookError::AllocationFailed,
            "failed to allocate jump stub for detour".to_string(),
        ),
        (
            EatHookError::ProtectFailed(io_err()),
            format!("failed to change page protection: {}", io_err()),
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
}

#[test]
fn veh_hook_error_display() {
    let cases = [
        (
            VehHookError::InvalidParameter,
            "invalid VEH hook parameters",
        ),
        (
            VehHookError::NoFreeSlot,
            "all four hardware breakpoint slots are in use",
        ),
        (
            VehHookError::AlreadyHooked,
            "target address is already VEH-hooked",
        ),
        (
            VehHookError::HandlerRegistrationFailed,
            "failed to register the vectored exception handler",
        ),
        (
            VehHookError::GatewayBuildFailed,
            "failed to build the call-original gateway for the target",
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
}

#[test]
fn int3_hook_error_display() {
    let cases = [
        (
            Int3HookError::InvalidParameter,
            "invalid INT3 hook parameters",
        ),
        (
            Int3HookError::NoFreeSlot,
            "all 256 INT3 hook slots are in use",
        ),
        (
            Int3HookError::AlreadyHooked,
            "target address is already hooked",
        ),
        (
            Int3HookError::HandlerRegistrationFailed,
            "failed to register the vectored exception handler",
        ),
        (
            Int3HookError::PatchFailed,
            "failed to write the INT3 byte into the target",
        ),
        (
            Int3HookError::GatewayBuildFailed,
            "failed to build the call-original gateway for the target",
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
}

#[test]
fn vtable_hook_error_display() {
    let cases = [
        (
            VTableHookError::InvalidParameter,
            "invalid VTable hook parameters".to_string(),
        ),
        (
            VTableHookError::AllocationFailed,
            "failed to allocate memory for cloned VTable".to_string(),
        ),
        (
            VTableHookError::ProtectFailed(io_err()),
            format!("failed to change page protection: {}", io_err()),
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
}

#[test]
fn delay_hook_error_display() {
    let cases = [
        (
            DelayHookError::InvalidParameter,
            "invalid delay-hook parameters",
        ),
        (
            DelayHookError::LdrHookFailed,
            "failed to hook ntdll!LdrLoadDll",
        ),
        (
            DelayHookError::InstallFailed(Int3HookError::AlreadyHooked),
            "failed to hook the loaded export: target address is already hooked",
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
}

#[test]
fn pattern_error_display_covers_every_variant() {
    let cases = [
        (PatternError::Empty, "signature is empty"),
        (
            PatternError::InvalidToken("ZZ".to_string()),
            "invalid signature token 'ZZ' (expected a hex byte or '?')",
        ),
        (
            PatternError::InvalidMaskChar('q'),
            "invalid mask character 'q' (expected 'x' or '?')",
        ),
        (
            PatternError::MaskLengthMismatch { bytes: 3, mask: 2 },
            "mask length (2) does not match pattern length (3)",
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
}
