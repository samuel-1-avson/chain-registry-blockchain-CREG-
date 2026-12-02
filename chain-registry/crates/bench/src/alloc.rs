//! Process-wide allocation accounting.
//!
//! The import suite is the only consumer: it resets the counters immediately
//! before a single `insert_block` and reads them afterwards, so the numbers
//! describe that call and not the harness around it. Counters are global and
//! therefore only meaningful while the measured section is the only thread
//! allocating — true here, because the import suite runs sequentially.
//!
//! Registered as the binary's `#[global_allocator]`; library tests keep the
//! default allocator and are unaffected.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

pub struct CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // Charge only the growth; shrinking is not extra memory traffic.
        BYTES.fetch_add(
            new_size.saturating_sub(layout.size()) as u64,
            Ordering::Relaxed,
        );
        System.realloc(ptr, layout, new_size)
    }
}

/// Zero both counters. Call immediately before the measured section.
pub fn reset() {
    ALLOCS.store(0, Ordering::Relaxed);
    BYTES.store(0, Ordering::Relaxed);
}

/// Read `(allocation_count, bytes_requested)` and leave the counters running.
pub fn take() -> (u64, u64) {
    (
        ALLOCS.load(Ordering::Relaxed),
        BYTES.load(Ordering::Relaxed),
    )
}

/// Peak resident set size for this process, in MiB, or 0 where unsupported.
#[cfg(windows)]
pub fn peak_rss_mib() -> f64 {
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    unsafe {
        let mut counters: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) != 0 {
            counters.PeakWorkingSetSize as f64 / (1024.0 * 1024.0)
        } else {
            0.0
        }
    }
}

/// Peak resident set size from `/proc/self/status` (`VmHWM`), in MiB.
#[cfg(target_os = "linux")]
pub fn peak_rss_mib() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            if let Some(kib) = rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<f64>().ok())
            {
                return kib / 1024.0;
            }
        }
    }
    0.0
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn peak_rss_mib() -> f64 {
    0.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::Layout;

    // The counting allocator is installed only in the binary, so lib tests
    // exercise it directly rather than relying on the process allocator.
    #[test]
    fn counts_an_allocation_between_reset_and_take() {
        let allocator = CountingAllocator;
        let layout = Layout::from_size_align(4096, 8).expect("layout");
        reset();
        unsafe {
            let ptr = allocator.alloc(layout);
            assert!(!ptr.is_null());
            let (allocs, bytes) = take();
            allocator.dealloc(ptr, layout);
            assert_eq!(allocs, 1);
            assert!(bytes >= 4096, "payload must be charged, got {bytes}");
        }
    }

    #[test]
    fn reset_zeroes_both_counters() {
        let allocator = CountingAllocator;
        let layout = Layout::from_size_align(64, 8).expect("layout");
        unsafe {
            let ptr = allocator.alloc(layout);
            allocator.dealloc(ptr, layout);
        }
        reset();
        assert_eq!(take(), (0, 0));
    }
}
