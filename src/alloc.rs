// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0
use windows_sys::Win32::System::Memory::*;

#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::SystemInformation::GetSystemInfo;

/// Provides functionality to allocate memory for trampolines,
/// ensuring that the allocated memory is within a certain distance from the target function.
pub struct TrampolineAlloc;

impl TrampolineAlloc {
    /// Allocates a region of memory that is within 2GB of the target address, which is necessary for x86 relative jumps.
    /// - `target`: The address of the function we want to hook
    /// - `size`: The size of the memory region we want to allocate for the trampoline
    ///
    /// # Safety
    /// The caller must ensure that `target` is a valid pointer
    pub unsafe fn alloc_nearby(target: *const u8, size: usize) -> Option<*mut u8> {
        // safety check if size is 0 return none
        if size == 0 {
            return None;
        }

        // --- x86 ---
        // For x86, we can simply allocate anywhere in the process's address space because the entire 4GB range is addressable with relative jumps.
        #[cfg(target_arch = "x86")]
        {
            unsafe {
                let _ = target; // prevents "unused parameter" warning but it's not needed in x86
                let addr = VirtualAlloc(
                    std::ptr::null(),
                    size,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_EXECUTE_READWRITE,
                );
                if addr.is_null() {
                    return None;
                }
                Some(addr as *mut u8)
            }
        }

        // --- x64 ---
        // For x64, we need to ensure that the allocated memory is within 2GB of the target address to be reachable by relative jumps.
        // If this is not possible we must use an absolute jump which requires a different patching strategy
        #[cfg(target_arch = "x86_64")]
        {
            use windows_sys::Win32::System::SystemInformation::SYSTEM_INFO;

            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };

            // Define boundaries in a 2GB range around the target address
            let safety_buffer = 1024 * 1024 + size; // 1MB + size of trampoline to ensure we have enough space (should be more than enough for almost every trampoline)
            let range = (i32::MAX as usize).saturating_sub(safety_buffer);

            // Get System Info to know the allocation granularity and the
            // usable address range
            let mut si: SYSTEM_INFO = unsafe { std::mem::zeroed() };
            unsafe { GetSystemInfo(&mut si) };
            let alloc_granularity = si.dwAllocationGranularity as usize;

            // We define a search range of ±2GB around the target address,
            // clamped to the usable address space. The lower bound is never 0:
            // `VirtualAlloc(0, ..)` means "anywhere", which would place the
            // trampoline out of rel32 range of a target near the bottom.
            let min_addr = (target as usize)
                .saturating_sub(range)
                .max(si.lpMinimumApplicationAddress as usize)
                .max(alloc_granularity);
            let max_addr = (target as usize)
                .saturating_add(range)
                .min(si.lpMaximumApplicationAddress as usize);

            // Walk every free region in the ±2GB window and remember the aligned
            // start *closest to the target* in each. A trampoline placed as near
            // as possible to the target keeps relocated RIP-relative and
            // relative-branch displacements small, which is what lets those
            // instructions be re-encoded into the trampoline at all.
            //
            // The previous strategy returned the first viable region from the
            // bottom of the window, which parked trampolines ~2GB below the
            // target and pushed forward RIP-relative operands out of i32 range
            // (the dominant real-world relocation refusal). Scanning the whole
            // window costs a few extra `VirtualQuery` calls per hook install
            // (sub-millisecond, once per hook) in exchange for optimal placement.
            //
            // Another thread can take a candidate between the query and the
            // commit. One that took all of them has moved the free regions, so
            // the window is scanned again; with no candidate at all there is
            // nothing to wait for.
            for _ in 0..SCAN_ATTEMPTS {
                let mut candidates: Vec<usize> = Vec::new();
                let mut current_addr = min_addr;
                while current_addr < max_addr {
                    let query_result = unsafe {
                        VirtualQuery(
                            current_addr as _,
                            &mut mbi,
                            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                        )
                    };

                    if query_result == 0 {
                        break;
                    }

                    // Is this region free and large enough for our trampoline?
                    if mbi.State == MEM_FREE && mbi.RegionSize >= size {
                        let region_start = mbi.BaseAddress as usize;
                        let region_end = region_start.saturating_add(mbi.RegionSize);
                        if let Some(candidate) = nearest_aligned_candidate(
                            region_start,
                            region_end,
                            target as usize,
                            size,
                            min_addr,
                            max_addr,
                            alloc_granularity,
                        ) {
                            candidates.push(candidate);
                        }
                    }

                    // Advance to the next region.
                    let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
                    if next <= current_addr {
                        // Prevent overflow / non-progress so we don't loop forever.
                        break;
                    }
                    current_addr = next;
                }

                // Closest to the target first, so the best placement wins and we only
                // fall back to a farther region if a nearer candidate loses a race to
                // another allocator between the query and the commit.
                let candidates_were_empty = candidates.is_empty();
                candidates.sort_by_key(|candidate| candidate.abs_diff(target as usize));
                for candidate in candidates {
                    let allocated = unsafe {
                        VirtualAlloc(
                            candidate as _,
                            size,
                            MEM_COMMIT | MEM_RESERVE,
                            PAGE_EXECUTE_READWRITE,
                        )
                    };
                    if allocated.is_null() {
                        continue;
                    }
                    // Only accept the allocation if it really is inside the window.
                    let start = allocated as usize;
                    if start >= min_addr && start.saturating_add(size) <= max_addr {
                        return Some(allocated as *mut u8);
                    }
                    unsafe { VirtualFree(allocated, 0, MEM_RELEASE) };
                }
                if candidates_were_empty {
                    return None;
                }
            }

            None
        }
        // If we are on an unsupported architecture, we return None
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        {
            return None;
        }
    }
}

/// How often [`TrampolineAlloc::alloc_nearby`] scans the window around its
/// target before it gives up. Every further scan means other threads took all
/// candidates of the one before.
#[cfg(target_arch = "x86_64")]
const SCAN_ATTEMPTS: usize = 32;

// Helper function to align an address up to the nearest multiple of `align`
#[cfg(target_arch = "x86_64")]
fn align_up(addr: usize, align: usize) -> usize {
    (addr + align - 1) & !(align - 1)
}

// Helper function to align an address down to the nearest multiple of `align`
#[cfg(target_arch = "x86_64")]
fn align_down(addr: usize, align: usize) -> usize {
    addr & !(align - 1)
}

/// Returns the `align`-aligned allocation start inside `[region_start,
/// region_end)` that is closest to `target`, while leaving room for `size`
/// bytes and staying inside the `[min_addr, max_addr]` reachability window.
///
/// Never returns an address below `align` (in particular never 0, which
/// `VirtualAlloc` treats as "anywhere"). Returns `None` if the region cannot
/// host the trampoline within range.
#[cfg(target_arch = "x86_64")]
fn nearest_aligned_candidate(
    region_start: usize,
    region_end: usize,
    target: usize,
    size: usize,
    min_addr: usize,
    max_addr: usize,
    align: usize,
) -> Option<usize> {
    // Highest start that still fits `size` bytes in the region and the window.
    let region_hi = region_end.checked_sub(size)?;
    let window_hi = max_addr.checked_sub(size)?;
    let lo = region_start.max(min_addr).max(align.max(1));
    let hi = region_hi.min(window_hi);
    if lo > hi {
        return None;
    }

    // Snap the target onto the alignment grid on either side and keep whichever
    // valid candidate lands closest to the target.
    let ideal = target.clamp(lo, hi);
    let mut best: Option<usize> = None;
    for cand in [align_down(ideal, align), align_up(ideal, align)] {
        if cand >= lo && cand <= hi {
            best = Some(match best {
                Some(b) if b.abs_diff(target) <= cand.abs_diff(target) => b,
                _ => cand,
            });
        }
    }

    // Range narrower than one alignment step: take the lowest aligned point that
    // still fits, if any.
    if best.is_none() {
        let snapped = align_up(lo, align);
        if snapped <= hi {
            best = Some(snapped);
        }
    }

    best
}

/// Lightweight Trampoline handle for convenience.
pub struct Trampoline {
    pub ptr: *mut u8,
    pub size: usize,
}

impl std::fmt::Debug for Trampoline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Trampoline")
            .field("ptr", &self.ptr)
            .field("size", &self.size)
            .finish()
    }
}

impl Trampoline {
    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }

    /// Change protection to RX (PAGE_EXECUTE_READ). Returns true on success.
    ///
    /// On success the stub's entry (its page-aligned base) is registered as a
    /// valid Control Flow Guard call target, so code reached through this stub's
    /// address - most importantly the trampoline/gateway handed back as the
    /// original function - survives a guarded indirect call under strict CFG,
    /// where private executable memory is no longer exempt. Default CFG already
    /// permits such memory, and the call is a no-op when CFG is not enforced
    /// (see [`crate::cfg`]).
    pub fn make_rx(&self) -> bool {
        unsafe {
            let mut old = 0u32;
            let res = VirtualProtect(self.ptr as _, self.size, PAGE_EXECUTE_READ, &mut old);
            if res != 0 {
                crate::cfg::register_valid_target(self.ptr as *const u8);
                true
            } else {
                false
            }
        }
    }
}

impl TrampolineAlloc {
    /// Allocate a `Trampoline` structure near `target` with RWX permissions.
    /// Caller should make_rx()
    ///
    /// # Safety
    /// The caller must ensure that `target` is a valid pointer
    pub unsafe fn alloc_nearby_trampoline(target: *const u8, size: usize) -> Option<Trampoline> {
        if target.is_null() {
            return None;
        }

        unsafe { Self::alloc_nearby(target, size) }.map(|p| Trampoline { ptr: p, size })
    }
}

#[cfg(target_arch = "x86_64")]
impl TrampolineAlloc {
    /// Allocates `size` bytes at an address `A` with `base <= A` and
    /// `A + size - base <= u32::MAX`, so the region is expressible as a 32-bit
    /// RVA from `base`.
    ///
    /// This is used by EAT (export) hooking, whose table slots store 32-bit
    /// RVAs resolved as `base + rva`. The detour usually lives far outside that
    /// 4 GB window, so a jump stub is placed *above* the module base instead.
    /// The search scans free regions upward from `base`.
    ///
    /// # Safety
    /// `base` must be the base address of a loaded module.
    pub unsafe fn alloc_export_stub(base: usize, size: usize) -> Option<Trampoline> {
        use windows_sys::Win32::System::SystemInformation::SYSTEM_INFO;

        if size == 0 {
            return None;
        }

        let mut si: SYSTEM_INFO = unsafe { std::mem::zeroed() };
        unsafe { GetSystemInfo(&mut si) };
        let alloc_granularity = si.dwAllocationGranularity as usize;

        // The stub must end within base + 4 GB so its RVA fits in a u32.
        let max_addr = base.checked_add(u32::MAX as usize)?.saturating_sub(size);

        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let mut current_addr = base;

        while current_addr <= max_addr {
            let query_result = unsafe {
                VirtualQuery(
                    current_addr as _,
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if query_result == 0 {
                break;
            }

            if mbi.State == MEM_FREE && mbi.RegionSize >= size {
                let region_start = mbi.BaseAddress as usize;
                let region_end = region_start.saturating_add(mbi.RegionSize);
                let search_start = region_start.max(current_addr).max(base);
                let candidate = align_up(search_start, alloc_granularity);

                if candidate >= base
                    && candidate.saturating_add(size) <= region_end
                    && candidate.saturating_add(size).saturating_sub(base) <= u32::MAX as usize
                {
                    let allocated = unsafe {
                        VirtualAlloc(
                            candidate as _,
                            size,
                            MEM_COMMIT | MEM_RESERVE,
                            PAGE_EXECUTE_READWRITE,
                        )
                    };
                    if !allocated.is_null() {
                        return Some(Trampoline {
                            ptr: allocated as *mut u8,
                            size,
                        });
                    }
                }
            }

            let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            // Prevent looping forever on a zero-size / non-advancing region.
            if next <= current_addr {
                break;
            }
            current_addr = next;
        }

        None
    }
}

impl Drop for Trampoline {
    fn drop(&mut self) {
        if self.ptr.is_null() {
            return;
        }
        // Do not free immediately: another thread may still be executing inside
        // this stub (its instruction pointer here, or a return address into it on
        // the stack). Retire it for quiescence-checked release instead, which only
        // appends to a quarantine and never suspends a thread or takes the
        // transaction lock - safe even from a `Drop` during a commit/rollback.
        crate::reclaim::retire(self.ptr, self.size);
    }
}

#[cfg(test)]
mod tests {
    use super::TrampolineAlloc;
    use std::ptr;
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_FREE, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION,
        PAGE_EXECUTE_READ, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualQuery,
    };

    #[test]
    fn alloc_nearby_basic_conditions() {
        unsafe {
            let res_null = TrampolineAlloc::alloc_nearby_trampoline(ptr::null(), 64);
            assert!(res_null.is_none(), "null target should return None");

            let target = VirtualAlloc(ptr::null(), 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
                as *mut u8;

            assert!(!target.is_null(), "target allocation failed");

            let res_zero = TrampolineAlloc::alloc_nearby_trampoline(target, 0);
            assert!(res_zero.is_none(), "size 0 should return None");

            let tramp = TrampolineAlloc::alloc_nearby_trampoline(target, 64);
            assert!(
                tramp.is_some(),
                "expected nearby trampoline allocation to succeed"
            );

            let free_ok = VirtualFree(target as _, 0, MEM_RELEASE);
            assert_ne!(free_ok, 0, "failed to free target allocation");
        }
    }

    /// Allocation granularity: the grid `VirtualAlloc` places regions on.
    #[cfg(target_arch = "x86_64")]
    const GRANULE: usize = 0x10000;

    /// How far from a target with free neighbours a trampoline may end up.
    /// The closest placement is one granule away, and the first free region
    /// of the search window ends 34 granules away (see
    /// `target_with_free_neighbours`). Sixteen tells the two apart and leaves
    /// room for a neighbour another thread takes in between.
    #[cfg(target_arch = "x86_64")]
    const CLOSE: usize = 16 * GRANULE;

    /// Lays out, in the 36 granules at `base` if they are all free:
    ///
    /// ```text
    /// base            free, the top of whatever is free below
    /// base +  1 * G   barrier page
    /// base +  2 * G   free ...
    /// base + 33 * G   ... up to here
    /// base + 34 * G   target page
    /// base + 35 * G   free
    /// ```
    ///
    /// The target has free granules on both sides. The barrier splits the
    /// free space below it, so that the first free region of the search
    /// window ends 34 granules under the target instead of next to it.
    /// Returns `(target, barrier)`, or `None` if the span is not free.
    #[cfg(target_arch = "x86_64")]
    unsafe fn target_with_free_neighbours(base: usize) -> Option<(*mut u8, *mut u8)> {
        unsafe {
            let span = VirtualAlloc(base as _, 36 * GRANULE, MEM_RESERVE, PAGE_READWRITE);
            if span.is_null() {
                return None;
            }
            assert_ne!(VirtualFree(span, 0, MEM_RELEASE), 0);
            let barrier =
                VirtualAlloc((base + GRANULE) as _, 4096, MEM_RESERVE, PAGE_READWRITE) as *mut u8;
            let target = VirtualAlloc(
                (base + 34 * GRANULE) as _,
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            ) as *mut u8;
            assert!(!barrier.is_null() && !target.is_null(), "span was free");
            Some((target, barrier))
        }
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn alloc_nearby_stays_within_rel32_range() {
        unsafe {
            // A target 4 GB or more above where the system places an
            // allocation on its own, so only a search around the target can
            // end up in range.
            let anywhere = VirtualAlloc(ptr::null(), 4096, MEM_RESERVE, PAGE_READWRITE) as usize;
            assert_ne!(anywhere, 0, "probe allocation failed");
            let (target, barrier) = (0..256usize)
                .find_map(|step| {
                    target_with_free_neighbours(anywhere + 0x1_0000_0000 + step * GRANULE)
                })
                .expect("target allocation failed");

            let tramp = TrampolineAlloc::alloc_nearby_trampoline(target, 64)
                .expect("expected nearby trampoline allocation to succeed");
            assert_ne!(VirtualFree(barrier as _, 0, MEM_RELEASE), 0);

            let distance = (tramp.ptr as usize).abs_diff(target as usize);
            assert!(
                distance <= i32::MAX as usize,
                "trampoline too far away: distance={distance}"
            );
            // The closest free region wins, not the first one in the window.
            assert!(
                distance <= CLOSE,
                "trampoline {:p} is {distance:#x} bytes from {target:p} although the \
                 address space next to it is free",
                tramp.ptr
            );

            assert_ne!(VirtualFree(anywhere as _, 0, MEM_RELEASE), 0);
            let free_ok = VirtualFree(target as _, 0, MEM_RELEASE);
            assert_ne!(free_ok, 0, "failed to free target allocation");
        }
    }

    #[test]
    fn alloc_nearby_trampoline_sets_ptr_and_size() {
        unsafe {
            let target = VirtualAlloc(ptr::null(), 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
                as *mut u8;
            assert!(!target.is_null(), "target allocation failed");

            let tramp = TrampolineAlloc::alloc_nearby_trampoline(target, 128)
                .expect("expected trampoline allocation");

            assert!(!tramp.ptr.is_null(), "trampoline ptr should not be null");
            assert_eq!(tramp.size, 128, "trampoline size should match request");

            let free_ok = VirtualFree(target as _, 0, MEM_RELEASE);
            assert_ne!(free_ok, 0, "failed to free target allocation");
        }
    }

    #[test]
    fn trampoline_make_rx_changes_protection() {
        unsafe {
            let target = VirtualAlloc(ptr::null(), 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
                as *mut u8;
            assert!(!target.is_null(), "target allocation failed");

            let tramp = TrampolineAlloc::alloc_nearby_trampoline(target, 64)
                .expect("expected trampoline allocation");

            assert!(tramp.make_rx(), "make_rx should succeed");

            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let query = VirtualQuery(
                tramp.ptr as _,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            assert_ne!(query, 0, "VirtualQuery on trampoline failed");
            assert_eq!(mbi.Protect, PAGE_EXECUTE_READ, "unexpected page protection");

            let free_ok = VirtualFree(target as _, 0, MEM_RELEASE);
            assert_ne!(free_ok, 0, "failed to free target allocation");
        }
    }

    #[test]
    fn trampoline_drop_releases_memory() {
        unsafe {
            let target = VirtualAlloc(ptr::null(), 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
                as *mut u8;
            assert!(!target.is_null(), "target allocation failed");

            let tramp = TrampolineAlloc::alloc_nearby_trampoline(target, 64)
                .expect("expected trampoline allocation");

            let tramp_ptr = tramp.ptr;
            drop(tramp);

            // Dropping retires the stub into the reclamation quarantine rather than
            // freeing it immediately (a thread could still be inside it). A reclaim
            // pass releases it, since nothing is executing in this region.
            crate::reclaim::reclaim();

            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let query = VirtualQuery(
                tramp_ptr as _,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            assert_ne!(query, 0, "VirtualQuery after drop failed");
            assert_eq!(mbi.State, MEM_FREE, "trampoline memory was not released");

            let free_ok = VirtualFree(target as _, 0, MEM_RELEASE);
            assert_ne!(free_ok, 0, "failed to free target allocation");
        }
    }

    /// A target near the bottom of the address space makes the ±2 GB window
    /// start at 0. Address 0 must never be chosen: `VirtualAlloc(0, ..)` means
    /// "anywhere" and lands the trampoline out of rel32 range.
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn alloc_nearby_low_target_stays_within_rel32_range() {
        unsafe {
            let (target, barrier) = (GRANULE..0x100_0000)
                .step_by(GRANULE)
                .find_map(|base| target_with_free_neighbours(base))
                .expect("no free span below 16 MB to test with");

            let tramp = TrampolineAlloc::alloc_nearby(target, 64);
            assert_ne!(VirtualFree(barrier as _, 0, MEM_RELEASE), 0);
            let free_ok = VirtualFree(target as _, 0, MEM_RELEASE);
            let tramp = tramp.expect("expected a nearby trampoline");
            let distance = (tramp as usize).abs_diff(target as usize);
            assert_ne!(VirtualFree(tramp as _, 0, MEM_RELEASE), 0);
            assert_ne!(free_ok, 0, "failed to free target allocation");
            assert!(
                distance <= i32::MAX as usize,
                "trampoline {tramp:p} too far from low target {target:p}"
            );
            assert!(
                distance <= CLOSE,
                "trampoline {tramp:p} is {distance:#x} bytes from {target:p} although the \
                 address space next to it is free"
            );
        }
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn nearest_aligned_candidate_edge_cases() {
        use super::nearest_aligned_candidate as cand;
        const G: usize = 0x10000;
        const MAX: usize = 0x8000_0000;

        // Free region at the very bottom with a window starting at 0: never 0.
        assert_eq!(cand(0, G, G, 64, 0, MAX, G), None);
        assert_eq!(cand(0, 4 * G, 4 * G, 64, 0, MAX, G), Some(3 * G));
        // Target inside the region: the aligned start at or around it.
        assert_eq!(cand(G, 8 * G, 3 * G + 5, 64, 0, MAX, G), Some(3 * G));
        // Target above the region: the highest aligned start that fits.
        assert_eq!(cand(G, 4 * G, 10 * G, 64, 0, MAX, G), Some(3 * G));
        // Target below the region: its first aligned start.
        assert_eq!(cand(2 * G + 1, 8 * G, 0, 64, 0, MAX, G), Some(3 * G));
        // Region narrower than one alignment step with no aligned start in it.
        assert_eq!(cand(G + 1, 2 * G - 1, G, 64, 0, MAX, G), None);
        // Region entirely outside the window.
        assert_eq!(cand(MAX, MAX + 4 * G, MAX, 64, 0, MAX, G), None);
        // Size larger than the region.
        assert_eq!(cand(G, 2 * G, G, 2 * G, 0, MAX, G), None);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn align_up_works() {
        assert_eq!(super::align_up(0x10001, 0x10000), 0x20000);
        assert_eq!(super::align_up(0x20000, 0x10000), 0x20000);
    }

    #[test]
    fn allocator_basic_allocation_and_write() {
        unsafe {
            let target = VirtualAlloc(ptr::null(), 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            assert!(!target.is_null(), "target allocation failed");

            let memory = TrampolineAlloc::alloc_nearby(target as *const u8, 128);
            assert!(memory.is_some(), "alloc_nearby returned None");

            let ptr = memory.unwrap();
            assert!(!ptr.is_null(), "allocated pointer must not be null");

            std::ptr::write_volatile(ptr, 0xCC);
            assert_eq!(std::ptr::read_volatile(ptr), 0xCC);

            let free_alloc = VirtualFree(ptr as _, 0, MEM_RELEASE);
            assert_ne!(free_alloc, 0, "failed to free trampoline allocation");

            let free_target = VirtualFree(target, 0, MEM_RELEASE);
            assert_ne!(free_target, 0, "failed to free target allocation");
        }
    }
}
