use rquickjs::allocator::{Allocator as JsAllocator, RustAllocator};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub const DEFAULT_JS_QUOTA_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MANAGED_QUOTA_BYTES: usize = 128 * 1024 * 1024;

static MANAGED_ARMED: AtomicBool = AtomicBool::new(false);
static MANAGED_TRIPPED: AtomicBool = AtomicBool::new(false);
static MANAGED_CURRENT: AtomicUsize = AtomicUsize::new(0);
static MANAGED_PEAK: AtomicUsize = AtomicUsize::new(0);
static MANAGED_LIMIT: AtomicUsize = AtomicUsize::new(DEFAULT_MANAGED_QUOTA_BYTES);
/// Count of active fallible-allocation scopes (QuickJS `RustAllocator` or `Vec::try_reserve_exact`).
/// Only returns `null_mut()` at the exact `MANAGED_LIMIT` boundary while in a fallible scope
/// (or past a 16 MB runaway backstop), preventing infallible Rust `String`/`Box`/`bumpalo`
/// bookkeeping from triggering `SIGABRT` before writing the structured JSON response.
static FALLIBLE_ALLOC_DEPTH: AtomicUsize = AtomicUsize::new(0);
const RUNAWAY_BACKSTOP_GRACE_BYTES: usize = 16 * 1024 * 1024;

pub struct EnterFallibleAlloc;

impl Default for EnterFallibleAlloc {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl EnterFallibleAlloc {
    #[inline]
    pub fn new() -> Self {
        FALLIBLE_ALLOC_DEPTH.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for EnterFallibleAlloc {
    #[inline]
    fn drop(&mut self) {
        FALLIBLE_ALLOC_DEPTH.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Global tracking allocator installed in `olem-cli`.
/// When unarmed (normal CLI, MCP, daemon), it adds only a single relaxed atomic load over `System`.
/// When armed inside `olem __code-mode-worker`, it tracks ALL Rust heap allocations — including
/// QuickJS heap via `RustAllocator` AND native Rust AST/parse allocations — against the combined
/// `128 MB` managed heap quota.
pub struct ManagedTrackingAllocator;

impl ManagedTrackingAllocator {
    #[inline]
    fn record_add(size: usize) -> bool {
        let limit = MANAGED_LIMIT.load(Ordering::Relaxed);
        let prev = MANAGED_CURRENT.fetch_add(size, Ordering::Relaxed);
        let next = prev.saturating_add(size);
        if next > limit {
            MANAGED_TRIPPED.store(true, Ordering::Release);
            let in_fallible = FALLIBLE_ALLOC_DEPTH.load(Ordering::Relaxed) > 0;
            let hard_cap = limit.saturating_add(RUNAWAY_BACKSTOP_GRACE_BYTES);
            if in_fallible || next > hard_cap {
                MANAGED_CURRENT.fetch_sub(size, Ordering::Relaxed);
                return false;
            }
        }
        let mut peak = MANAGED_PEAK.load(Ordering::Relaxed);
        while next > peak {
            match MANAGED_PEAK.compare_exchange_weak(
                peak,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }
        true
    }

    #[inline]
    fn record_sub(size: usize) {
        let mut cur = MANAGED_CURRENT.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(size);
            match MANAGED_CURRENT.compare_exchange_weak(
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

unsafe impl GlobalAlloc for ManagedTrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !MANAGED_ARMED.load(Ordering::Relaxed) {
            return unsafe { System.alloc(layout) };
        }
        let sz = layout.size();
        if !Self::record_add(sz) {
            return std::ptr::null_mut();
        }
        let ptr = unsafe { System.alloc(layout) };
        if ptr.is_null() {
            Self::record_sub(sz);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if !MANAGED_ARMED.load(Ordering::Relaxed) {
            return unsafe { System.alloc_zeroed(layout) };
        }
        let sz = layout.size();
        if !Self::record_add(sz) {
            return std::ptr::null_mut();
        }
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if ptr.is_null() {
            Self::record_sub(sz);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if MANAGED_ARMED.load(Ordering::Relaxed) {
            Self::record_sub(layout.size());
        }
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !MANAGED_ARMED.load(Ordering::Relaxed) {
            return unsafe { System.realloc(ptr, layout, new_size) };
        }
        let old_sz = layout.size();
        let added = new_size.saturating_sub(old_sz);
        if added > 0 && !Self::record_add(added) {
            return std::ptr::null_mut();
        }
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if new_ptr.is_null() {
            if added > 0 {
                Self::record_sub(added);
            }
            return std::ptr::null_mut();
        }
        if old_sz > new_size {
            Self::record_sub(old_sz - new_size);
        }
        new_ptr
    }
}

pub fn arm_managed_quota(limit_bytes: usize) {
    MANAGED_CURRENT.store(0, Ordering::SeqCst);
    MANAGED_PEAK.store(0, Ordering::SeqCst);
    MANAGED_TRIPPED.store(false, Ordering::SeqCst);
    MANAGED_LIMIT.store(limit_bytes, Ordering::SeqCst);
    MANAGED_ARMED.store(true, Ordering::SeqCst);
}

pub fn disarm_managed_quota() {
    MANAGED_ARMED.store(false, Ordering::SeqCst);
}

pub fn managed_heap_current() -> usize {
    MANAGED_CURRENT.load(Ordering::Relaxed)
}

pub fn managed_heap_peak() -> usize {
    MANAGED_PEAK.load(Ordering::Relaxed)
}

pub fn managed_heap_limit() -> usize {
    MANAGED_LIMIT.load(Ordering::Relaxed)
}

pub fn managed_quota_tripped() -> bool {
    MANAGED_TRIPPED.load(Ordering::Acquire)
}

pub fn mark_managed_tripped() {
    MANAGED_TRIPPED.store(true, Ordering::Release);
}

pub fn managed_is_armed() -> bool {
    MANAGED_ARMED.load(Ordering::Relaxed)
}

/// Shared JS sub-quota counters updated by `QuotaRustAllocator`.
#[derive(Debug)]
pub struct JsQuotaCounters {
    pub js_limit: usize,
    pub managed_limit: usize,
    pub js_current: AtomicUsize,
    pub js_peak: AtomicUsize,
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
            js_tripped: AtomicBool::new(false),
            managed_tripped: AtomicBool::new(false),
        })
    }

    pub fn js_peak_bytes(&self) -> usize {
        self.js_peak.load(Ordering::Relaxed)
    }

    pub fn js_current_bytes(&self) -> usize {
        self.js_current.load(Ordering::Relaxed)
    }

    pub fn is_js_tripped(&self) -> bool {
        self.js_tripped.load(Ordering::Acquire)
    }

    pub fn is_managed_tripped(&self) -> bool {
        self.managed_tripped.load(Ordering::Acquire) || managed_quota_tripped()
    }
}

/// Thin quota-enforcing wrapper over `rquickjs::allocator::RustAllocator`.
/// Because `rquickjs::Runtime::set_memory_limit` is a no-op under custom allocators (`rust-alloc`),
/// this delegates every allocation to `RustAllocator` (which routes through Rust's global
/// `ManagedTrackingAllocator`) while strictly enforcing the `64 MB` JS sub-quota AND the
/// `128 MB` combined JS+native managed heap quota.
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
        // Also enforce combined managed cap even in unit tests where `ManagedTrackingAllocator`
        // might not be installed as `#[global_allocator]`!
        if managed_is_armed()
            && managed_heap_current().saturating_add(add) > self.counters.managed_limit
        {
            self.counters.js_current.fetch_sub(add, Ordering::Relaxed);
            self.counters.managed_tripped.store(true, Ordering::Release);
            mark_managed_tripped();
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

unsafe impl JsAllocator for QuotaRustAllocator {
    fn calloc(&mut self, count: usize, size: usize) -> *mut u8 {
        let Some(total) = count.checked_mul(size) else {
            self.counters.js_tripped.store(true, Ordering::Release);
            return std::ptr::null_mut();
        };
        if total == 0 {
            return std::ptr::null_mut();
        }
        if !self.try_reserve_js(total) {
            return std::ptr::null_mut();
        }
        let ptr = {
            let _fallible = EnterFallibleAlloc::new();
            self.inner.calloc(count, size)
        };
        if ptr.is_null() {
            self.release_js(total);
            if managed_quota_tripped() {
                self.counters.managed_tripped.store(true, Ordering::Release);
            }
        }
        ptr
    }

    fn alloc(&mut self, size: usize) -> *mut u8 {
        if !self.try_reserve_js(size) {
            return std::ptr::null_mut();
        }
        let ptr = {
            let _fallible = EnterFallibleAlloc::new();
            self.inner.alloc(size)
        };
        if ptr.is_null() {
            self.release_js(size);
            if managed_quota_tripped() {
                self.counters.managed_tripped.store(true, Ordering::Release);
            }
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
        let old = if ptr.is_null() {
            0
        } else {
            unsafe { RustAllocator::usable_size(ptr) }
        };
        let added = new_size.saturating_sub(old);
        if added > 0 && !self.try_reserve_js(added) {
            return std::ptr::null_mut();
        }
        let new_ptr = {
            let _fallible = EnterFallibleAlloc::new();
            unsafe { self.inner.realloc(ptr, new_size) }
        };
        if new_ptr.is_null() {
            if added > 0 {
                self.release_js(added);
            }
            if managed_quota_tripped() {
                self.counters.managed_tripped.store(true, Ordering::Release);
            }
            return std::ptr::null_mut();
        }
        if old > new_size {
            self.release_js(old - new_size);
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
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(res_pages) = statm
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
            {
                let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
                return res_pages.saturating_mul(page);
            }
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
