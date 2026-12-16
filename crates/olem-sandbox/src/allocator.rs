use rquickjs::allocator::{Allocator as JsAllocator, RustAllocator};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub const DEFAULT_JS_QUOTA_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MANAGED_QUOTA_BYTES: usize = 128 * 1024 * 1024;

/// Shared dual-tier quota counters updated deterministically per sandbox instance without
/// installing a process-wide `#[global_allocator]`.
#[derive(Debug)]
pub struct JsQuotaCounters {
    pub js_limit: usize,
    pub managed_limit: usize,
    pub js_current: AtomicUsize,
    pub js_peak: AtomicUsize,
    pub native_current: AtomicUsize,
    pub managed_peak: AtomicUsize,
    pub js_tripped: AtomicBool,
    pub managed_tripped: AtomicBool,
}

impl JsQuotaCounters {
    pub fn new(js_limit: usize, managed_limit: usize) -> Arc<Self> {
        Arc::new(Self {
            js_limit,
            managed_limit,
            js_current: AtomicUsize::new(0),
            js_peak: AtomicUsize::new(0),
            native_current: AtomicUsize::new(0),
            managed_peak: AtomicUsize::new(0),
            js_tripped: AtomicBool::new(false),
            managed_tripped: AtomicBool::new(false),
        })
    }

    #[inline]
    pub fn record_managed_peak(&self, total: usize) {
        let mut peak = self.managed_peak.load(Ordering::Relaxed);
        while total > peak {
            match self.managed_peak.compare_exchange_weak(
                peak,
                total,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }
    }

    pub fn try_reserve_native(&self, add: usize) -> bool {
        let js_cur = self.js_current.load(Ordering::Relaxed);
        let prev_native = self.native_current.fetch_add(add, Ordering::Relaxed);
        let total = js_cur.saturating_add(prev_native).saturating_add(add);
        if total > self.managed_limit {
            self.native_current.fetch_sub(add, Ordering::Relaxed);
            self.managed_tripped.store(true, Ordering::Release);
            return false;
        }
        self.record_managed_peak(total);
        true
    }

    pub fn js_peak_bytes(&self) -> usize {
        self.js_peak.load(Ordering::Relaxed)
    }

    pub fn js_current_bytes(&self) -> usize {
        self.js_current.load(Ordering::Relaxed)
    }

    pub fn managed_peak_bytes(&self) -> usize {
        self.managed_peak
            .load(Ordering::Relaxed)
            .max(self.js_peak.load(Ordering::Relaxed))
    }

    pub fn is_js_tripped(&self) -> bool {
        self.js_tripped.load(Ordering::Acquire)
    }

    pub fn is_managed_tripped(&self) -> bool {
        self.managed_tripped.load(Ordering::Acquire)
    }
}

/// Thin quota-enforcing wrapper over `rquickjs::allocator::RustAllocator`.
/// Strictly enforces both the `64 MB` JS sub-quota AND the `128 MB` combined JS+native quota.
pub struct QuotaRustAllocator {
    inner: RustAllocator,
    counters: Arc<JsQuotaCounters>,
}

impl QuotaRustAllocator {
    pub fn new(counters: Arc<JsQuotaCounters>) -> Self {
        Self {
            inner: RustAllocator,
            counters,
        }
    }

    #[inline]
    fn try_reserve_js(&self, add: usize) -> bool {
        let prev = self.counters.js_current.fetch_add(add, Ordering::Relaxed);
        let next = prev.saturating_add(add);
        if next > self.counters.js_limit {
            self.counters.js_current.fetch_sub(add, Ordering::Relaxed);
            self.counters.js_tripped.store(true, Ordering::Release);
            return false;
        }
        let total = next.saturating_add(self.counters.native_current.load(Ordering::Relaxed));
        if total > self.counters.managed_limit {
            self.counters.js_current.fetch_sub(add, Ordering::Relaxed);
            self.counters.managed_tripped.store(true, Ordering::Release);
            return false;
        }
        let mut peak = self.counters.js_peak.load(Ordering::Relaxed);
        while next > peak {
            match self.counters.js_peak.compare_exchange_weak(
                peak,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }
        self.counters.record_managed_peak(total);
        true
    }

    #[inline]
    fn release_js(&self, sub: usize) {
        let mut cur = self.counters.js_current.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(sub);
            match self.counters.js_current.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

const JS_ALLOC_ALIGN: usize = std::mem::align_of::<u64>();

#[inline]
fn charged_js_size(size: usize) -> Option<usize> {
    let rem = size % JS_ALLOC_ALIGN;
    if rem == 0 {
        Some(size)
    } else {
        size.checked_add(JS_ALLOC_ALIGN - rem)
    }
}

unsafe impl JsAllocator for QuotaRustAllocator {
    fn calloc(&mut self, count: usize, size: usize) -> *mut u8 {
        let Some(total) = count.checked_mul(size).and_then(charged_js_size) else {
            self.counters.js_tripped.store(true, Ordering::Release);
            return std::ptr::null_mut();
        };
        if total == 0 {
            return std::ptr::null_mut();
        }
        if !self.try_reserve_js(total) {
            return std::ptr::null_mut();
        }
        let ptr = self.inner.calloc(count, size);
        if ptr.is_null() {
            self.release_js(total);
        } else {
            debug_assert_eq!(unsafe { RustAllocator::usable_size(ptr) }, total);
        }
        ptr
    }

    fn alloc(&mut self, size: usize) -> *mut u8 {
        let Some(charged) = charged_js_size(size) else {
            self.counters.js_tripped.store(true, Ordering::Release);
            return std::ptr::null_mut();
        };
        if !self.try_reserve_js(charged) {
            return std::ptr::null_mut();
        }
        let ptr = self.inner.alloc(size);
        if ptr.is_null() {
            self.release_js(charged);
        } else {
            debug_assert_eq!(unsafe { RustAllocator::usable_size(ptr) }, charged);
        }
        ptr
    }

    unsafe fn dealloc(&mut self, ptr: *mut u8) {
        if ptr.is_null() {
            return;
        }
        let old = unsafe { RustAllocator::usable_size(ptr) };
        self.release_js(old);
        unsafe { self.inner.dealloc(ptr) };
    }

    unsafe fn realloc(&mut self, ptr: *mut u8, new_size: usize) -> *mut u8 {
        if ptr.is_null() {
            return self.alloc(new_size);
        }
        let Some(charged_new) = charged_js_size(new_size) else {
            self.counters.js_tripped.store(true, Ordering::Release);
            return std::ptr::null_mut();
        };
        let old = unsafe { RustAllocator::usable_size(ptr) };
        let added = charged_new.saturating_sub(old);
        if added > 0 && !self.try_reserve_js(added) {
            return std::ptr::null_mut();
        }
        let new_ptr = unsafe { self.inner.realloc(ptr, new_size) };
        if new_ptr.is_null() {
            if added > 0 {
                self.release_js(added);
            }
            return std::ptr::null_mut();
        }
        debug_assert_eq!(unsafe { RustAllocator::usable_size(new_ptr) }, charged_new);
        if old > charged_new {
            self.release_js(old - charged_new);
        }
        new_ptr
    }

    unsafe fn usable_size(ptr: *mut u8) -> usize {
        unsafe { RustAllocator::usable_size(ptr) }
    }
}

/// Returns current OS resident set size (RSS) in bytes, reported separately from managed heap.
pub fn current_process_rss_bytes() -> u64 {
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        struct TimeValueT {
            seconds: i32,
            microseconds: i32,
        }
        #[repr(C)]
        struct MachTaskBasicInfo {
            virtual_size: u64,
            resident_size: u64,
            resident_size_max: u64,
            user_time: TimeValueT,
            system_time: TimeValueT,
            policy: i32,
            suspend_count: i32,
        }
        const MACH_TASK_BASIC_INFO: u32 = 20;
        const KERN_SUCCESS: i32 = 0;

        unsafe extern "C" {
            fn mach_task_self() -> u32;
            fn task_info(
                target_task: u32,
                flavor: u32,
                task_info_out: *mut MachTaskBasicInfo,
                task_info_out_cnt: *mut u32,
            ) -> i32;
        }

        let mut info = std::mem::MaybeUninit::<MachTaskBasicInfo>::zeroed();
        let mut count =
            (std::mem::size_of::<MachTaskBasicInfo>() / std::mem::size_of::<u32>()) as u32;
        let kr = unsafe {
            task_info(
                mach_task_self(),
                MACH_TASK_BASIC_INFO,
                info.as_mut_ptr(),
                &mut count,
            )
        };
        if kr == KERN_SUCCESS {
            return unsafe { info.assume_init().resident_size };
        }
        0
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm")
            && let Some(res_pages) = statm
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
        {
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
            return res_pages.saturating_mul(page);
        }
        0
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::ProcessStatus::{
            K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        unsafe {
            let mut counters: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
            counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) != 0 {
                return counters.WorkingSetSize as u64;
            }
        }
        0
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_accounting_stays_exact_under_odd_size_churn_and_trips_at_limit() {
        let limit = 64 * 1024;
        let counters = JsQuotaCounters::new(limit, limit * 2);
        let mut alloc = QuotaRustAllocator::new(Arc::clone(&counters));

        // 50,000 rounds of odd-sized alloc / realloc / dealloc must never drift `js_current` down.
        for i in 0..50_000usize {
            let sz = (i % 23) + 1;
            let p = alloc.alloc(sz);
            assert!(!p.is_null());
            let p2 = unsafe { alloc.realloc(p, sz + 5) };
            assert!(!p2.is_null());
            let p3 = unsafe { alloc.realloc(p2, sz) };
            assert!(!p3.is_null());
            unsafe { alloc.dealloc(p3) };
        }
        assert_eq!(
            counters.js_current_bytes(),
            0,
            "odd-size churn leaked or drifted js_current"
        );

        // Now allocate live odd-sized chunks up to `limit`: must trip instead of exceeding `limit`.
        let mut live = Vec::new();
        for _ in 0..20_000 {
            let p = alloc.alloc(17); // charged as 24B
            if p.is_null() {
                break;
            }
            live.push(p);
        }
        assert!(counters.is_js_tripped());
        assert!(
            live.len() * 24 <= limit,
            "live bytes {} exceeded limit {limit}",
            live.len() * 24
        );
        for p in live {
            unsafe { alloc.dealloc(p) };
        }
        assert_eq!(counters.js_current_bytes(), 0);
    }
}
