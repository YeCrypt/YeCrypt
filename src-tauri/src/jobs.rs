//! Background task queue for long-running operations (encrypt, shred, cloud upload).
//!
//! Jobs run one at a time on a worker. Cancellation is cooperative: the running job's
//! [`JobHandle`] is stored in a thread-local so deep code (chunk loops, writers, upload bodies)
//! can call [`check_cancelled`] / [`report`] without any signature changes. Outside a job
//! those helpers are no-ops.

use std::cell::RefCell;
use std::io::{self, Cursor, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};

use crate::cloud_sync::{upload_bytes_to_cloud, CloudProvider, CloudSyncStore};
use crate::crypto::container::encrypt_to_binary;
use crate::crypto::shredder::shred_path;
use crate::crypto::types::EncryptRequest;
use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;

const MAX_RETAINED_JOBS: usize = 200;
const EMIT_INTERVAL: Duration = Duration::from_millis(100);

// ───────────────────────────── cooperative cancellation ─────────────────────────────

type ReportFn = dyn Fn(&str, u8, u64, u64) + Send + Sync;

/// Cancellation flag + progress sink of the job running on the current thread.
#[derive(Clone)]
pub struct JobHandle {
    cancel: Arc<AtomicBool>,
    report: Arc<ReportFn>,
}

thread_local! {
    static CURRENT: RefCell<Option<JobHandle>> = const { RefCell::new(None) };
}

struct HandleGuard;

impl HandleGuard {
    fn enter(handle: JobHandle) -> Self {
        CURRENT.with(|c| *c.borrow_mut() = Some(handle));
        HandleGuard
    }
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        CURRENT.with(|c| *c.borrow_mut() = None);
    }
}

fn current() -> Option<JobHandle> {
    CURRENT.with(|c| c.borrow().clone())
}

/// True when the job running on this thread was asked to stop.
pub fn cancelled() -> bool {
    CURRENT.with(|c| {
        c.borrow()
            .as_ref()
            .is_some_and(|h| h.cancel.load(Ordering::Relaxed))
    })
}

pub fn check_cancelled() -> Result<()> {
    if cancelled() {
        Err(YeCryptError::Cancelled)
    } else {
        Ok(())
    }
}

/// Report progress of the current job (no-op outside a job).
pub fn report(stage: &str, processed: u64, total: u64) {
    if let Some(h) = current() {
        let percent = if total == 0 {
            0
        } else {
            ((processed.min(total) * 100) / total) as u8
        };
        (h.report)(stage, percent, processed, total);
    }
}

fn cancel_io_error() -> io::Error {
    io::Error::new(io::ErrorKind::Other, "operation cancelled")
}

/// `Write` adapter that fails as soon as the current job is cancelled, so opaque
/// library loops (tar, zstd, `io::copy`) become interruptible.
pub struct CancelWriter<W>(pub W);

impl<W: Write> Write for CancelWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if cancelled() {
            return Err(cancel_io_error());
        }
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

struct TrackedReader {
    inner: Cursor<Vec<u8>>,
    total: u64,
    sent: u64,
    handle: JobHandle,
}

impl Read for TrackedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.handle.cancel.load(Ordering::Relaxed) {
            return Err(cancel_io_error());
        }
        let n = self.inner.read(buf)?;
        self.sent += n as u64;
        let percent = if self.total == 0 {
            100
        } else {
            ((self.sent * 100) / self.total) as u8
        };
        (self.handle.report)("Uploading", percent, self.sent, self.total);
        Ok(n)
    }
}

/// HTTP request body that reports upload progress and aborts on cancel when called from
/// inside a job; a plain in-memory body otherwise. The handle is captured here because
/// reqwest's blocking client reads the body from its own thread.
pub fn tracked_body(data: Vec<u8>) -> reqwest::blocking::Body {
    match current() {
        Some(handle) => {
            let total = data.len() as u64;
            reqwest::blocking::Body::sized(
                TrackedReader {
                    inner: Cursor::new(data),
                    total,
                    sent: 0,
                    handle,
                },
                total,
            )
        }
        None => reqwest::blocking::Body::from(data),
    }
}

// ───────────────────────────── queue state ─────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum JobStatus {
    Queued,
    Running,
    Done,
    Failed,
    Cancelled,
}

impl JobStatus {
    fn is_finished(self) -> bool {
        matches!(self, JobStatus::Done | JobStatus::Failed | JobStatus::Cancelled)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobInfo {
    pub id: u64,
    pub kind: String,
    pub label: String,
    pub status: JobStatus,
    pub percent: u8,
    pub stage: String,
    pub processed_bytes: u64,
    pub total_bytes: u64,
    pub cancel_requested: bool,
    pub error: Option<String>,
    pub result: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum JobSpec {
    Encrypt { req: EncryptRequest },
    Shred { path: String, passes: u8 },
    CloudUpload { provider: CloudProvider, local_path: String },
}

fn file_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string())
}

impl JobSpec {
    fn kind(&self) -> &'static str {
        match self {
            JobSpec::Encrypt { .. } => "encrypt",
            JobSpec::Shred { .. } => "shred",
            JobSpec::CloudUpload { .. } => "cloudUpload",
        }
    }

    fn label(&self) -> String {
        match self {
            JobSpec::Encrypt { req } => format!("Encrypt {}", file_name(&req.input_path)),
            JobSpec::Shred { path, passes } => {
                format!("Shred {} ({passes}-pass)", file_name(path))
            }
            JobSpec::CloudUpload { provider, local_path } => {
                format!("Upload {} to {}", file_name(local_path), provider.label())
            }
        }
    }
}

struct Entry {
    info: JobInfo,
    spec: Option<JobSpec>,
    cancel: Arc<AtomicBool>,
    last_emit: Instant,
}

#[derive(Default)]
struct Inner {
    next_id: u64,
    jobs: Vec<Entry>,
    worker_running: bool,
}

#[derive(Clone, Default)]
pub struct JobQueue(Arc<Mutex<Inner>>);

const SHRED_CANCEL_NOTE: &str = "Cancelled. Files already wiped stay deleted; the file being wiped when you cancelled may be left partially overwritten.";

impl JobQueue {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>> {
        self.0
            .lock()
            .map_err(|_| YeCryptError::InvalidPath("Job queue lock poisoned".into()))
    }

    fn enqueue(&self, spec: JobSpec) -> Result<(JobInfo, bool)> {
        let mut g = self.lock()?;
        g.next_id += 1;
        let info = JobInfo {
            id: g.next_id,
            kind: spec.kind().to_string(),
            label: spec.label(),
            status: JobStatus::Queued,
            percent: 0,
            stage: "Waiting in queue".into(),
            processed_bytes: 0,
            total_bytes: 0,
            cancel_requested: false,
            error: None,
            result: None,
        };
        g.jobs.push(Entry {
            info: info.clone(),
            spec: Some(spec),
            cancel: Arc::new(AtomicBool::new(false)),
            last_emit: Instant::now(),
        });

        // Keep memory bounded: drop the oldest finished jobs.
        while g.jobs.len() > MAX_RETAINED_JOBS {
            match g.jobs.iter().position(|e| e.info.status.is_finished()) {
                Some(i) => {
                    g.jobs.remove(i);
                }
                None => break,
            }
        }

        let start_worker = !g.worker_running;
        g.worker_running = true;
        Ok((info, start_worker))
    }

    /// Next queued job, marked running. Clears `worker_running` atomically when empty.
    fn take_next(&self) -> Option<(JobInfo, JobSpec, Arc<AtomicBool>)> {
        let mut g = self.lock().ok()?;
        let pos = g
            .jobs
            .iter()
            .position(|e| e.info.status == JobStatus::Queued && e.spec.is_some());
        match pos {
            Some(i) => {
                let e = &mut g.jobs[i];
                e.info.status = JobStatus::Running;
                e.info.stage = "Starting".into();
                let spec = e.spec.take()?;
                Some((e.info.clone(), spec, e.cancel.clone()))
            }
            None => {
                g.worker_running = false;
                None
            }
        }
    }

    fn update<F: FnOnce(&mut JobInfo)>(&self, id: u64, force_emit: bool, f: F) -> Option<JobInfo> {
        let mut g = self.lock().ok()?;
        let e = g.jobs.iter_mut().find(|e| e.info.id == id)?;
        let before = (e.info.percent, e.info.status, e.info.cancel_requested);
        f(&mut e.info);
        let changed = before != (e.info.percent, e.info.status, e.info.cancel_requested);
        if force_emit || (changed && e.last_emit.elapsed() >= EMIT_INTERVAL) {
            e.last_emit = Instant::now();
            Some(e.info.clone())
        } else {
            None
        }
    }

    /// Jobs that are waiting or running. The app must stay alive (and keep its keys) for them.
    pub fn active_count(&self) -> usize {
        self.lock()
            .map(|g| {
                g.jobs
                    .iter()
                    .filter(|e| matches!(e.info.status, JobStatus::Queued | JobStatus::Running))
                    .count()
            })
            .unwrap_or(0)
    }

    pub fn list(&self) -> Vec<JobInfo> {
        self.lock()
            .map(|g| g.jobs.iter().map(|e| e.info.clone()).collect())
            .unwrap_or_default()
    }
}

fn emit(app: &AppHandle, info: JobInfo) {
    let _ = app.emit("jobs://update", info);
    refresh_tray(app);
}

const TRAY_BASE_TOOLTIP: &str = "YeCrypt — Post-Quantum Vault";

/// What the tray icon says: the idle name, or how many tasks are working and how far along.
pub fn tray_tooltip(active: usize, percent: Option<u8>) -> String {
    match (active, percent) {
        (0, _) => TRAY_BASE_TOOLTIP.to_string(),
        (n, Some(p)) => format!("YeCrypt — {n} task{} running · {p}%", if n == 1 { "" } else { "s" }),
        (n, None) => format!("YeCrypt — {n} task{} waiting", if n == 1 { "" } else { "s" }),
    }
}

/// Keeps the tray tooltip honest, so a hidden window still shows that work is going on.
fn refresh_tray(app: &AppHandle) {
    let Some(queue) = app.try_state::<JobQueue>() else { return };
    let jobs = queue.list();
    let active = jobs
        .iter()
        .filter(|j| matches!(j.status, JobStatus::Queued | JobStatus::Running))
        .count();
    let percent = jobs.iter().find(|j| j.status == JobStatus::Running).map(|j| j.percent);
    if let Some(tray) = app.tray_by_id("main") {
        let _ = tray.set_tooltip(Some(tray_tooltip(active, percent)));
    }
}

/// Outcomes since the queue last went idle, for the "tasks finished" notification.
static FINISHED_OK: AtomicUsize = AtomicUsize::new(0);
static FINISHED_FAILED: AtomicUsize = AtomicUsize::new(0);

/// The wording of the notification for a batch; generic on purpose (no file names or errors).
pub fn finished_message(ok: usize, failed: usize) -> Option<(String, String)> {
    let plural = |n: usize| if n == 1 { "task" } else { "tasks" };
    match (ok, failed) {
        (0, 0) => None,
        (ok, 0) => Some(("Tasks finished".into(), format!("{ok} {} completed in the background.", plural(ok)))),
        (0, f) => Some(("Tasks failed".into(), format!("{f} {} failed. Open the Task Queue to see why.", plural(f)))),
        (ok, f) => Some((
            "Tasks finished with errors".into(),
            format!("{ok} completed, {f} failed. Open the Task Queue to see why."),
        )),
    }
}

fn announce_idle(app: &AppHandle) {
    let ok = FINISHED_OK.swap(0, Ordering::SeqCst);
    let failed = FINISHED_FAILED.swap(0, Ordering::SeqCst);
    if let Some((title, body)) = finished_message(ok, failed) {
        let key = format!("jobs:{}", chrono::Utc::now().to_rfc3339());
        crate::notify::notify(app, crate::notify::Category::JobsFinished, &key, &title, &body);
    }
    refresh_tray(app);
}

// ───────────────────────────── worker ─────────────────────────────

fn run_spec(app: &AppHandle, spec: JobSpec, handle: JobHandle) -> Result<serde_json::Value> {
    let _guard = HandleGuard::enter(handle.clone());

    match spec {
        JobSpec::Encrypt { req } => {
            let target = file_name(&req.input_path);
            let cipher = format!("{:?}", req.cipher);
            let progress_app = app.clone();
            let h = handle.clone();
            let res = encrypt_to_binary(&req, |p| {
                (h.report)(&p.stage, p.percent, p.processed_bytes, p.total_bytes);
                let _ = progress_app.emit("crypto://progress", p);
            });
            match res {
                Ok(res) => {
                    app.state::<OperationHistory>().record(
                        "Encrypt",
                        &target,
                        Some(&res.output_path),
                        &format!("{cipher} · {} bytes", res.output_size),
                    );
                    serde_json::to_value(&res)
                        .map_err(|e| YeCryptError::Serialization(e.to_string()))
                }
                Err(e) => {
                    if handle.cancel.load(Ordering::Relaxed) {
                        // Never leave a truncated container behind.
                        let _ = std::fs::remove_file(&req.output_path);
                    }
                    Err(e)
                }
            }
        }
        JobSpec::Shred { path, passes } => {
            let target = file_name(&path);
            let wiped = shred_path(Path::new(&path), passes)?;
            app.state::<OperationHistory>().record(
                "Shredder",
                &target,
                None,
                &format!("{passes}-pass wipe · {wiped} file(s)"),
            );
            Ok(serde_json::json!(wiped))
        }
        JobSpec::CloudUpload { provider, local_path } => {
            let p = Path::new(&local_path);
            if !p.is_file() {
                return Err(YeCryptError::InvalidPath(format!("File not found: {local_path}")));
            }
            let name = file_name(&local_path);
            (handle.report)("Reading file", 0, 0, 0);
            let bytes = std::fs::read(p)?;
            check_cancelled()?;
            let store = app.state::<CloudSyncStore>().inner().clone();
            let item = upload_bytes_to_cloud(&store, provider, &name, bytes)?;
            app.state::<OperationHistory>().record(
                "Cloud Upload",
                &item.name,
                None,
                &format!("{} · {} bytes", provider.label(), item.size),
            );
            serde_json::to_value(&item).map_err(|e| YeCryptError::Serialization(e.to_string()))
        }
    }
}

async fn worker(app: AppHandle) {
    loop {
        let queue = app.state::<JobQueue>().inner().clone();
        let Some((info, spec, cancel)) = queue.take_next() else {
            announce_idle(&app);
            break;
        };
        let id = info.id;
        let kind = info.kind.clone();
        emit(&app, info);

        let report_queue = queue.clone();
        let report_app = app.clone();
        let handle = JobHandle {
            cancel: cancel.clone(),
            report: Arc::new(move |stage, percent, processed, total| {
                let stage = stage.to_string();
                if let Some(info) = report_queue.update(id, false, |j| {
                    j.stage = stage;
                    j.percent = percent;
                    j.processed_bytes = processed;
                    j.total_bytes = total;
                }) {
                    emit(&report_app, info);
                }
            }),
        };

        let run_app = app.clone();
        let outcome = tokio::task::spawn_blocking(move || run_spec(&run_app, spec, handle)).await;

        let was_cancelled = cancel.load(Ordering::Relaxed);
        let finished = queue.update(id, true, move |j| match outcome {
            // A job that completed before it noticed the cancel request is still a success.
            Ok(Ok(value)) => {
                j.status = JobStatus::Done;
                j.percent = 100;
                j.stage = "Done".into();
                j.result = Some(value);
            }
            Ok(Err(_)) if was_cancelled => {
                j.status = JobStatus::Cancelled;
                j.stage = "Cancelled".into();
                if kind == "shred" {
                    j.error = Some(SHRED_CANCEL_NOTE.into());
                }
            }
            Ok(Err(e)) => {
                j.status = JobStatus::Failed;
                j.stage = "Failed".into();
                j.error = Some(e.to_string());
            }
            Err(e) => {
                j.status = JobStatus::Failed;
                j.stage = "Failed".into();
                j.error = Some(format!("Task crashed: {e}"));
            }
        });
        if let Some(info) = finished {
            match info.status {
                JobStatus::Done => {
                    FINISHED_OK.fetch_add(1, Ordering::SeqCst);
                }
                JobStatus::Failed => {
                    FINISHED_FAILED.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
            emit(&app, info);
        }
    }
}

// ───────────────────────────── commands ─────────────────────────────

#[tauri::command]
pub fn enqueue_job(
    app: AppHandle,
    queue: State<'_, JobQueue>,
    spec: JobSpec,
) -> Result<JobInfo> {
    let (info, start_worker) = queue.enqueue(spec)?;
    emit(&app, info.clone());
    if start_worker {
        tauri::async_runtime::spawn(worker(app));
    }
    Ok(info)
}

#[tauri::command]
pub fn list_jobs(queue: State<'_, JobQueue>) -> Vec<JobInfo> {
    queue.list()
}

fn cancel_one(queue: &JobQueue, app: &AppHandle, id: u64) {
    let flag = {
        let Ok(mut g) = queue.lock() else { return };
        let Some(e) = g.jobs.iter_mut().find(|e| e.info.id == id) else {
            return;
        };
        match e.info.status {
            JobStatus::Queued => {
                e.spec = None;
                e.info.status = JobStatus::Cancelled;
                e.info.stage = "Cancelled".into();
                let info = e.info.clone();
                drop(g);
                emit(app, info);
                return;
            }
            JobStatus::Running => e.cancel.clone(),
            _ => return,
        }
    };
    flag.store(true, Ordering::Relaxed);
    if let Some(info) = queue.update(id, true, |j| {
        j.cancel_requested = true;
        j.stage = "Cancelling…".into();
    }) {
        emit(app, info);
    }
}

#[tauri::command]
pub fn cancel_job(app: AppHandle, queue: State<'_, JobQueue>, id: u64) {
    cancel_one(&queue, &app, id);
}

#[tauri::command]
pub fn cancel_all_jobs(app: AppHandle, queue: State<'_, JobQueue>) -> usize {
    let active: Vec<u64> = queue
        .list()
        .into_iter()
        .filter(|j| !j.status.is_finished())
        .map(|j| j.id)
        .collect();
    for id in &active {
        cancel_one(&queue, &app, *id);
    }
    active.len()
}

#[tauri::command]
pub fn clear_finished_jobs(queue: State<'_, JobQueue>) -> Vec<JobInfo> {
    if let Ok(mut g) = queue.lock() {
        g.jobs.retain(|e| !e.info.status.is_finished());
    }
    queue.list()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::types::{CipherSuite, CompressionAlgo, KdfPreset, KeyMode};

    #[test]
    fn tray_tooltip_reflects_the_queue() {
        assert_eq!(tray_tooltip(0, None), "YeCrypt — Post-Quantum Vault");
        assert_eq!(tray_tooltip(1, Some(42)), "YeCrypt — 1 task running · 42%");
        assert_eq!(tray_tooltip(3, Some(7)), "YeCrypt — 3 tasks running · 7%");
        assert_eq!(tray_tooltip(2, None), "YeCrypt — 2 tasks waiting");
    }

    #[test]
    fn finished_message_is_generic_and_skips_empty_batches() {
        assert_eq!(finished_message(0, 0), None);
        assert_eq!(finished_message(1, 0).unwrap().1, "1 task completed in the background.");
        assert!(finished_message(0, 2).unwrap().0.contains("failed"));
        let mixed = finished_message(3, 1).unwrap();
        assert!(mixed.0.contains("errors") && mixed.1.starts_with("3 completed, 1 failed"));
    }

    fn handle(cancelled: bool) -> (JobHandle, Arc<Mutex<Vec<(u8, u64, u64)>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = log.clone();
        let h = JobHandle {
            cancel: Arc::new(AtomicBool::new(cancelled)),
            report: Arc::new(move |_, pct, done, total| sink.lock().unwrap().push((pct, done, total))),
        };
        (h, log)
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("yec_jobs_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn helpers_are_noops_outside_a_job() {
        assert!(!cancelled());
        assert!(check_cancelled().is_ok());
        report("x", 1, 2);
        let mut w = CancelWriter(Vec::new());
        w.write_all(b"abc").unwrap();
        assert_eq!(w.0, b"abc");
    }

    #[test]
    fn shred_reports_progress_and_deletes() {
        let dir = temp_dir("shred_ok");
        let f = dir.join("big.bin");
        std::fs::write(&f, vec![7u8; 3 * 1024 * 1024]).unwrap();
        let (h, log) = handle(false);
        {
            let _g = HandleGuard::enter(h);
            assert_eq!(shred_path(&f, 2).unwrap(), 1);
        }
        assert!(!f.exists());
        let log = log.lock().unwrap();
        let last = log.last().unwrap();
        assert_eq!((last.0, last.1, last.2), (100, 6 * 1024 * 1024, 6 * 1024 * 1024));
        assert!(log.windows(2).all(|w| w[0].1 <= w[1].1), "progress must be monotonic");
        assert!(!cancelled(), "guard must clear the thread-local handle");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn cancelled_shred_stops_and_keeps_the_file() {
        let dir = temp_dir("shred_cancel");
        let f = dir.join("keep.bin");
        std::fs::write(&f, vec![1u8; 1024 * 1024]).unwrap();
        let (h, _) = handle(true);
        let res = {
            let _g = HandleGuard::enter(h);
            shred_path(&f, 3)
        };
        assert!(matches!(res, Err(YeCryptError::Cancelled)));
        assert!(f.exists(), "a cancelled shred must not unlink the file");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn cancelled_encrypt_returns_cancelled() {
        let dir = temp_dir("enc_cancel");
        let src = dir.join("a.txt");
        std::fs::write(&src, b"payload").unwrap();
        let req = EncryptRequest {
            input_path: src.display().to_string(),
            output_path: dir.join("a.txt.yec").display().to_string(),
            cipher: CipherSuite::XChaCha20Poly1305,
            key_mode: KeyMode::Passphrase,
            kdf_preset: KdfPreset::Standard,
            compress: false,
            compression_algo: Some(CompressionAlgo::None),
            zstd_level: None,
            passphrase: Some("JobsTestPass99!".into()),
            recipient_public_keys_b64: vec![],
            keyfile_path: None,
            shred_original: false,
            shred_passes: 3,
            max_failed_attempts: 0,
            expires_at_unix: 0,
            shred_on_expiry: false,
            anonymize_metadata: false,
        };
        let (h, _) = handle(true);
        let res = {
            let _g = HandleGuard::enter(h);
            encrypt_to_binary(&req, |_| {})
        };
        assert!(matches!(res, Err(YeCryptError::Cancelled)), "got {res:?}");

        // The same request succeeds when not cancelled.
        let (h, _) = handle(false);
        let ok = {
            let _g = HandleGuard::enter(h);
            encrypt_to_binary(&req, |_| {})
        };
        assert!(ok.is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn queue_lifecycle_without_a_worker() {
        let q = JobQueue::default();
        let spec = || JobSpec::Shred { path: "x/y.bin".into(), passes: 3 };
        let (a, start) = q.enqueue(spec()).unwrap();
        assert!(start);
        let (b, start2) = q.enqueue(spec()).unwrap();
        assert!(!start2, "only one worker at a time");
        assert_eq!((a.id, b.id), (1, 2));
        assert_eq!(a.label, "Shred y.bin (3-pass)");

        let (first, _spec, _flag) = q.take_next().unwrap();
        assert_eq!(first.id, 1);
        assert_eq!(q.list()[0].status, JobStatus::Running);
        assert_eq!(q.take_next().unwrap().0.id, 2);
        assert!(q.take_next().is_none());
        assert!(q.enqueue(spec()).unwrap().1, "worker restarts after it drained the queue");
    }
}
