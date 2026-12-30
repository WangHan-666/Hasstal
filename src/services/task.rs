//! Background job runner: every long operation (scan, uninstall, cleanup) runs on a
//! blocking thread while the UI stays responsive. Jobs report progress through a `watch`
//! channel that the UI polls once per frame; cancellation is a shared flag that the job
//! observes at safe points. Only one *mutating* operation (uninstall, cleanup, restore,
//! purge) may run at a time.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use uuid::Uuid;

use crate::utils::Result;

/// Progress reporter handed to a job.
#[derive(Clone)]
pub struct ProgressSender<P: Clone + Send + Sync + 'static> {
    tx: watch::Sender<Option<P>>,
}

impl<P: Clone + Send + Sync + 'static> ProgressSender<P> {
    /// A sender nobody listens to (tests, synchronous callers).
    pub fn detached() -> Self {
        ProgressSender {
            tx: watch::channel(None).0,
        }
    }

    pub fn send(&self, progress: P) {
        let _ = self.tx.send(Some(progress));
    }
}

/// State of a job as seen by the UI.
#[derive(Debug, Clone, PartialEq)]
pub enum JobState<T: Clone + Send + Sync + 'static, P: Clone + Send + Sync + 'static> {
    Queued,
    Running { progress: Option<P> },
    Finished(T),
    Failed(String),
    Cancelled,
}

impl<T: Clone + Send + Sync + 'static, P: Clone + Send + Sync + 'static> JobState<T, P> {
    pub fn is_finished(&self) -> bool {
        matches!(
            self,
            JobState::Finished(_) | JobState::Failed(_) | JobState::Cancelled
        )
    }

    pub fn is_running(&self) -> bool {
        matches!(self, JobState::Queued | JobState::Running { .. })
    }

    pub fn result(&self) -> Option<&T> {
        match self {
            JobState::Finished(value) => Some(value),
            _ => None,
        }
    }

    pub fn error(&self) -> Option<&str> {
        match self {
            JobState::Failed(message) => Some(message),
            _ => None,
        }
    }

    pub fn progress(&self) -> Option<&P> {
        match self {
            JobState::Running { progress } => progress.as_ref(),
            _ => None,
        }
    }
}

/// Handle to a running or finished job.
pub struct JobHandle<T: Clone + Send + Sync + 'static, P: Clone + Send + Sync + 'static> {
    pub id: Uuid,
    pub name: String,
    pub mutating: bool,
    rx: watch::Receiver<JobState<T, P>>,
    cancel: Arc<AtomicBool>,
}

impl<T: Clone + Send + Sync + 'static, P: Clone + Send + Sync + 'static> JobHandle<T, P> {
    /// The current state without waiting.
    pub fn state(&self) -> JobState<T, P> {
        self.rx.borrow().clone()
    }

    /// Request cancellation. The job decides when it is safe to stop.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        self.cancel.clone()
    }

    /// Wait asynchronously until the job state changes.
    pub async fn changed(&mut self) {
        let _ = self.rx.changed().await;
    }
}

/// The runner owns the Tokio runtime used for blocking jobs.
pub struct TaskRunner {
    runtime: Option<tokio::runtime::Runtime>,
    mutation_lock: Arc<AtomicBool>,
    active: Arc<Mutex<Vec<String>>>,
}

impl Default for TaskRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskRunner {
    pub fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("deep-uninstaller-worker")
            .build()
            .expect("tokio runtime");
        TaskRunner {
            runtime: Some(runtime),
            mutation_lock: Arc::new(AtomicBool::new(false)),
            active: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Names of the jobs that are currently running (for the header indicator).
    pub fn active(&self) -> Vec<String> {
        self.active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Whether a mutating job (uninstall, cleanup, restore, purge) is running.
    pub fn mutation_in_progress(&self) -> bool {
        self.mutation_lock.load(Ordering::Relaxed)
    }

    /// Spawn a blocking job. `mutating` jobs are refused while another mutating job runs.
    pub fn spawn<T, F>(
        &self,
        name: &str,
        mutating: bool,
        work: F,
    ) -> std::result::Result<JobHandle<T, crate::core::scanner::ScanPhase>, String>
    where
        T: Clone + Send + Sync + 'static,
        F: FnOnce(Arc<AtomicBool>) -> Result<T> + Send + 'static,
    {
        self.spawn_with_progress::<T, crate::core::scanner::ScanPhase, _>(
            name,
            mutating,
            move |cancel, _progress| work(cancel),
        )
    }

    /// Spawn a blocking job that reports progress of type `P`. The job runs once and may
    /// move captured values into it.
    pub fn spawn_with_progress<T, P, F>(
        &self,
        name: &str,
        mutating: bool,
        work: F,
    ) -> std::result::Result<JobHandle<T, P>, String>
    where
        T: Clone + Send + Sync + 'static,
        P: Clone + Send + Sync + 'static,
        F: FnOnce(Arc<AtomicBool>, ProgressSender<P>) -> Result<T> + Send + 'static,
    {
        if mutating
            && self
                .mutation_lock
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err("another uninstall or cleanup operation is still running".to_string());
        }
        let id = Uuid::new_v4();
        let (state_tx, state_rx) = watch::channel(JobState::Queued);
        let (progress_tx, mut progress_rx) = watch::channel(None::<P>);
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_in = cancel.clone();
        let lock = self.mutation_lock.clone();
        let active = self.active.clone();
        active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(name.to_string());
        let label = name.to_string();
        self.runtime
            .as_ref()
            .expect("runner alive")
            .spawn(async move {
                let _ = state_tx.send(JobState::Running { progress: None });
                let sender = ProgressSender { tx: progress_tx };
                let progress_task = {
                    let state_tx = state_tx.clone();
                    tokio::spawn(async move {
                        while progress_rx.changed().await.is_ok() {
                            let value = progress_rx.borrow().clone();
                            let _ = state_tx.send(JobState::Running { progress: value });
                        }
                    })
                };
                let cancel_for_job = cancel_in.clone();
                let result =
                    tokio::task::spawn_blocking(move || work(cancel_for_job, sender)).await;
                progress_task.abort();
                let final_state = match result {
                    Ok(Ok(value)) => {
                        if cancel_in.load(Ordering::Relaxed) {
                            JobState::Cancelled
                        } else {
                            JobState::Finished(value)
                        }
                    }
                    Ok(Err(error)) => {
                        JobState::Failed(crate::utils::validator::redact(&error.to_string()))
                    }
                    Err(join) => JobState::Failed(format!("job panicked or was cancelled: {join}")),
                };
                if cancel_in.load(Ordering::Relaxed) && matches!(final_state, JobState::Failed(_)) {
                    let _ = state_tx.send(JobState::Cancelled);
                } else {
                    let _ = state_tx.send(final_state);
                }
                active
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .retain(|n| *n != label);
                if mutating {
                    lock.store(false, Ordering::Release);
                }
            });
        Ok(JobHandle {
            id,
            name: name.to_string(),
            mutating,
            rx: state_rx,
            cancel,
        })
    }

    /// Run a future on the runtime (used for non-blocking helpers).
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime
            .as_ref()
            .expect("runner alive")
            .block_on(future)
    }
}

impl Drop for TaskRunner {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(2));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn jobs_report_progress_and_results() {
        let runner = TaskRunner::new();
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_in = counter.clone();
        let job = runner
            .spawn_with_progress::<String, String, _>("scan", false, move |cancel, progress| {
                for index in 0..3 {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(crate::utils::Error::Cancelled);
                    }
                    progress.send(format!("step {index}"));
                    counter_in.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok("done".to_string())
            })
            .unwrap();
        assert_eq!(job.state(), JobState::Queued);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match job.state() {
                JobState::Finished(value) => {
                    assert_eq!(value, "done");
                    break;
                }
                JobState::Failed(message) => panic!("{message}"),
                _ => {}
            }
            assert!(std::time::Instant::now() < deadline, "job did not finish");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(counter.load(Ordering::SeqCst), 3);
        assert!(job.state().is_finished() && !job.state().is_running());
        assert!(job.state().result().is_some() && job.state().error().is_none());
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !runner.active().is_empty() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!runner.mutation_in_progress());
    }

    #[test]
    fn cancellation_and_failures_are_reported() {
        let runner = TaskRunner::new();
        let job = runner
            .spawn::<(), _>("cancel", false, |cancel| {
                while !cancel.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(crate::utils::Error::Cancelled)
            })
            .unwrap();
        job.cancel();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if job.state().is_finished() {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(job.state(), JobState::Cancelled);
        assert!(job.is_cancelled());
        let failed = runner
            .spawn::<(), _>("boom", false, |_| panic!("exploded"))
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if failed.state().is_finished() {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            failed
                .state()
                .error()
                .is_some_and(|e| e.contains("panicked")),
            "{:?}",
            failed.state()
        );
        let error = runner
            .spawn::<(), _>("x", false, |_| {
                Err(crate::utils::Error::Validation("nope".into()))
            })
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if error.state().is_finished() {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(error.state().error().is_some_and(|e| e.contains("nope")));
    }

    #[test]
    fn mutating_jobs_are_exclusive() {
        let runner = TaskRunner::new();
        let gate = Arc::new(AtomicBool::new(false));
        let gate_in = gate.clone();
        let first = runner
            .spawn::<(), _>("uninstall", true, move |cancel| {
                while !cancel.load(Ordering::Relaxed) && !gate_in.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(())
            })
            .unwrap();
        // Wait until the lock is taken (the job starts asynchronously).
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !runner.mutation_in_progress() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        }
        let second = runner.spawn::<(), _>("cleanup", true, |_| Ok(()));
        assert!(second.is_err(), "a second mutating job is refused");
        assert!(
            runner.spawn::<(), _>("scan", false, |_| Ok(())).is_ok(),
            "read-only jobs still run"
        );
        gate.store(true, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if first.state().is_finished() {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(matches!(first.state(), JobState::Finished(())));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while runner.mutation_in_progress() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            runner.spawn::<(), _>("cleanup", true, |_| Ok(())).is_ok(),
            "the lock is released"
        );
        runner.block_on(async { tokio::time::sleep(Duration::from_millis(1)).await });
    }
}
