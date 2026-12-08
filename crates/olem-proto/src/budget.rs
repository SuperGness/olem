use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct CallBudget {
    started_at: Instant,
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
}

impl CallBudget {
    pub fn new(timeout: Duration) -> Self {
        let now = Instant::now();
        Self {
            started_at: now,
            deadline: now + timeout,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn cancel_token(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst) || Instant::now() >= self.deadline
    }

    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_cancel_works() {
        let b = CallBudget::new(Duration::from_secs(30));
        assert!(!b.is_cancelled());
        b.cancel();
        assert!(b.is_cancelled());
    }
}
