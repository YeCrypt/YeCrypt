//! Archive inspector: tells whether a compressed file is safe to open, without extracting it.
//!
//! It reads the index, then *measures*: it decompresses into nothing, counting bytes, under a
//! budget of output size and time. Declared sizes can lie, so they are checked against what really
//! comes out. It looks for the usual tricks:
//!
//! - a huge expansion ratio (a few kilobytes that become gigabytes),
//! - entries whose real size is far above the size they declare,
//! - overlapping entries that share the same compressed bytes (the "non-recursive" zip bomb),
//! - archives inside archives, opened a few levels deep,
//! - millions of entries, and paths that climb out of the folder (`../`) or point outside by link.
//!
//! The verdict is a heuristic and the report shows the numbers behind it. Nothing is written to disk.

use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::crypto::compress::{self, human, MAX_RATIO, RATIO_FLOOR_BYTES};
use crate::crypto::types::CompressionAlgo;
use crate::error::{Result, YeCryptError};

/// Most output bytes the inspection will produce across the whole file, nested archives included.
const MAX_SCAN_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_SCAN_TIME: Duration = Duration::from_secs(30);
/// How many archive levels inside archives are opened.
const MAX_DEPTH: u32 = 4;
/// A nested archive is read into memory to look inside, up to this size.
const MAX_NESTED_BYTES: u64 = 256 * 1024 * 1024;
const MANY_ENTRIES: u64 = 1_000_000;
const ABSURD_ENTRIES: u64 = 10_000_000;
const SUSPICIOUS_RATIO: u64 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Severity {
    Info,
    Warning,
    Danger,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub severity: Severity,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveReport {
    pub path: String,
    pub format: String,
    /// "safe", "suspicious" or "dangerous".
    pub verdict: String,
    pub compressed_size: u64,
    /// Sum of the sizes the entries declare, when the format has an index.
    pub declared_size: Option<u64>,
    /// What really came out, counted while decompressing.
    pub measured_size: u64,
    /// False when the scan hit its size or time budget before the end.
    pub complete: bool,
    /// Output bytes per compressed byte, from the larger of the declared and measured sizes.
    pub ratio: Option<u64>,
    pub entries: u64,
    pub nested_archives: u32,
    pub max_depth: u32,
    pub elapsed_ms: u64,
    pub findings: Vec<Finding>,
}

// ───────────────────────────── scan state ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Zip,
    Gzip,
    Algo(CompressionAlgo),
    PlainTar,
    /// Recognised by its signature but not opened: no safe pure-Rust reader is bundled.
    SevenZip,
    Rar,
}

/// Output bytes and time spent so far, shared with the readers that count them.
#[derive(Clone)]
struct Budget {
    start: Instant,
    produced: Arc<AtomicU64>,
}

impl Budget {
    fn new() -> Self {
        Budget { start: Instant::now(), produced: Arc::new(AtomicU64::new(0)) }
    }
    fn produced(&self) -> u64 {
        self.produced.load(Ordering::Relaxed)
    }
    fn add(&self, n: u64) {
        self.produced.fetch_add(n, Ordering::Relaxed);
    }
    fn remaining(&self) -> u64 {
        MAX_SCAN_BYTES.saturating_sub(self.produced())
    }
    fn out_of_budget(&self) -> bool {
        self.produced() >= MAX_SCAN_BYTES || self.start.elapsed() >= MAX_SCAN_TIME
    }
}

struct Ctx {
    budget: Budget,
    entries: u64,
    declared: u64,
    nested: u32,
    max_depth: u32,
    truncated: bool,
    findings: Vec<Finding>,
    traversal: Vec<String>,
    traversal_count: u64,
    link_count: u64,
    encrypted: u64,
    encrypted_archives: u64,
    /// The format was recognised but its contents were not looked at (RAR).
    unopened: bool,
    overlaps: u64,
    liars: Vec<String>,
    liar_count: u64,
    absurd_nested_ratio: bool,
    unreadable: Vec<String>,
}

impl Ctx {
    fn new() -> Self {
        Ctx {
            budget: Budget::new(),
            entries: 0,
            declared: 0,
            nested: 0,
            max_depth: 0,
            truncated: false,
            findings: Vec::new(),
            traversal: Vec::new(),
            traversal_count: 0,
            link_count: 0,
            encrypted: 0,
            encrypted_archives: 0,
            unopened: false,
            overlaps: 0,
            liars: Vec::new(),
            liar_count: 0,
            absurd_nested_ratio: false,
            unreadable: Vec::new(),
        }
    }

    fn note(&mut self, severity: Severity, message: impl Into<String>) {
        if self.findings.len() < 60 {
            self.findings.push(Finding { severity, message: message.into() });
        }
    }

    fn check_path(&mut self, name: &str, is_link_outside: bool) {
        let norm = name.replace('\\', "/");
        let escapes = norm.starts_with('/')
            || norm.split('/').any(|p| p == "..")
            || (norm.len() >= 2 && norm.as_bytes()[1] == b':' && norm.as_bytes()[0].is_ascii_alphabetic());
        if escapes {
            self.traversal_count += 1;
            if self.traversal.len() < 3 {
                self.traversal.push(name.chars().take(120).collect());
            }
        }
        if is_link_outside {
            self.link_count += 1;
        }
    }
}

/// Counts bytes read through it and stops the read once the scan budget is spent.
struct Metered<R> {
    inner: R,
    budget: Budget,
    hit: Arc<AtomicBool>,
    local: Arc<AtomicU64>,
}

impl<R: Read> Read for Metered<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.budget.out_of_budget() {
            self.hit.store(true, Ordering::Relaxed);
            return Err(io::Error::other("scan budget reached"));
        }
        let cap = (buf.len() as u64).min(self.budget.remaining().max(1)) as usize;
        let n = self.inner.read(&mut buf[..cap])?;
        self.budget.add(n as u64);
        self.local.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

// ───────────────────────────── format detection ─────────────────────────────

fn sniff(head: &[u8], name: &str) -> Option<Kind> {
    let lower = name.to_ascii_lowercase();
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        return Some(Kind::Zip);
    }
    if head.starts_with(&[b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c]) {
        return Some(Kind::SevenZip);
    }
    if head.starts_with(b"Rar!\x1a\x07") {
        return Some(Kind::Rar);
    }
    if head.starts_with(&[0x1f, 0x8b]) {
        return Some(Kind::Gzip);
    }
    if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Some(Kind::Algo(CompressionAlgo::Zstd));
    }
    if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        return Some(Kind::Algo(CompressionAlgo::Xz));
    }
    if head.starts_with(b"BZh") {
        return Some(Kind::Algo(CompressionAlgo::Bzip2));
    }
    if head.starts_with(&[0x04, 0x22, 0x4d, 0x18]) {
        return Some(Kind::Algo(CompressionAlgo::Lz4));
    }
    if head.len() >= 262 && &head[257..262] == b"ustar" {
        return Some(Kind::PlainTar);
    }
    // Brotli has no signature: only trusted by its extension.
    if lower.ends_with(".br") || lower.ends_with(".tar.br") {
        return Some(Kind::Algo(CompressionAlgo::Brotli));
    }
    None
}

fn kind_label(k: Kind) -> &'static str {
    match k {
        Kind::Zip => "ZIP",
        Kind::Gzip => "Gzip",
        Kind::PlainTar => "TAR",
        Kind::SevenZip => "7-Zip",
        Kind::Rar => "RAR",
        Kind::Algo(a) => match a {
            CompressionAlgo::Zstd => "Zstandard",
            CompressionAlgo::Xz => "XZ",
            CompressionAlgo::Bzip2 => "Bzip2",
            CompressionAlgo::Brotli => "Brotli",
            CompressionAlgo::Lz4 => "LZ4",
            CompressionAlgo::Deflate => "Deflate",
            CompressionAlgo::None => "Plain",
        },
    }
}

fn is_archive_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    [".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".gz", ".tgz", ".tar", ".zst", ".xz", ".bz2", ".tbz2", ".lz4", ".br", ".7z", ".rar"]
        .iter()
        .any(|e| l.ends_with(e))
}

// ───────────────────────────── inspecting ─────────────────────────────

/// Reads from `r` (length `len`) and records everything found in `ctx`. `depth` is 0 for the file
/// itself and grows for archives found inside it.
fn inspect_any<R: Read + Seek>(r: &mut R, len: u64, name: &str, depth: u32, ctx: &mut Ctx) -> Result<Kind> {
    ctx.max_depth = ctx.max_depth.max(depth);
    let mut head = vec![0u8; 512];
    r.seek(SeekFrom::Start(0))?;
    let got = read_up_to(r, &mut head)?;
    head.truncate(got);
    r.seek(SeekFrom::Start(0))?;
    let kind = sniff(&head, name).ok_or_else(|| {
        YeCryptError::InvalidFormat(
            "Not a recognised archive. Supported: ZIP, TAR, Gzip, Zstandard, XZ, Bzip2, LZ4, Brotli (.br), 7-Zip and RAR.".into(),
        )
    })?;
    match kind {
        Kind::Zip => inspect_zip(r, len, depth, ctx)?,
        Kind::SevenZip => inspect_7z(r, ctx)?,
        Kind::Rar => {
            ctx.unopened = true;
            ctx.note(
                Severity::Info,
                "RAR archives are recognised but not opened, so expansion, nesting and paths were not checked. This is not a safety verdict: extract only if you trust the source.",
            );
        }
        Kind::PlainTar => inspect_stream(Box::new(&mut *r), len, kind, name, depth, ctx)?,
        Kind::Gzip | Kind::Algo(_) => {
            let codec: Box<dyn Read + '_> = match kind {
                Kind::Gzip => Box::new(flate2::read::GzDecoder::new(&mut *r)),
                Kind::Algo(a) => compress::decoder(a, &mut *r)?,
                _ => unreachable!(),
            };
            inspect_stream(codec, len, kind, name, depth, ctx)?;
        }
    }
    Ok(kind)
}

/// 7-Zip: reads the header only (nothing is decompressed), so sizes are what the archive declares.
fn inspect_7z<R: Read + Seek>(r: &mut R, ctx: &mut Ctx) -> Result<()> {
    use sevenz_rust2::{Archive, Password};
    r.seek(SeekFrom::Start(0))?;
    let archive = match Archive::read(r, &Password::empty()) {
        Ok(a) => a,
        Err(e) => {
            ctx.note(
                Severity::Warning,
                format!("The 7z header could not be read ({e}). It may be corrupt or have encrypted file names."),
            );
            return Ok(());
        }
    };
    for (i, f) in archive.files.iter().enumerate() {
        ctx.entries += 1;
        ctx.check_path(f.name(), false);
        if f.is_directory() || !f.has_stream() {
            continue;
        }
        ctx.declared = ctx.declared.saturating_add(f.size());
        if archive.is_file_encrypted(i) {
            ctx.encrypted += 1;
            if is_archive_name(f.name()) {
                ctx.encrypted_archives += 1;
            }
        }
    }
    ctx.note(
        Severity::Info,
        "7z sizes come from the archive header and were not decompressed to confirm them.",
    );
    Ok(())
}

fn read_up_to<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = r.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

/// A compressed stream, or a plain tar: count what comes out and walk the tar inside if there is one.
fn inspect_stream(
    codec: Box<dyn Read + '_>,
    compressed_len: u64,
    kind: Kind,
    name: &str,
    depth: u32,
    ctx: &mut Ctx,
) -> Result<()> {
    let hit = Arc::new(AtomicBool::new(false));
    let local = Arc::new(AtomicU64::new(0));
    let mut metered = Metered { inner: codec, budget: ctx.budget.clone(), hit: hit.clone(), local: local.clone() };

    // The first block says whether this is a tar.
    let mut head = vec![0u8; 512];
    let got = read_up_to(&mut metered, &mut head).unwrap_or(0);
    head.truncate(got);
    let is_tar = head.len() >= 262 && &head[257..262] == b"ustar";

    let mut finished = true;
    if is_tar {
        let chained = Cursor::new(head).chain(&mut metered);
        let mut archive = tar::Archive::new(chained);
        let mut walk_err = None;
        match archive.entries() {
            Ok(entries) => {
                for entry in entries {
                    match entry {
                        Ok(mut e) => {
                            let size = e.header().size().unwrap_or(0);
                            let path = e.path().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                            let ty = e.header().entry_type();
                            let link_outside = (ty.is_symlink() || ty.is_hard_link())
                                && e.link_name()
                                    .ok()
                                    .flatten()
                                    .map(|l| {
                                        let l = l.to_string_lossy().replace('\\', "/");
                                        l.starts_with('/') || l.split('/').any(|p| p == "..")
                                    })
                                    .unwrap_or(false);
                            ctx.entries += 1;
                            ctx.declared = ctx.declared.saturating_add(size);
                            ctx.check_path(&path, link_outside);
                            if is_archive_name(&path) && size > 0 {
                                ctx.nested += 1;
                            }
                            // Drain the entry so the stream advances and is counted.
                            let _ = io::copy(&mut e, &mut io::sink());
                            if ctx.entries >= ABSURD_ENTRIES {
                                break;
                            }
                        }
                        Err(e) => {
                            walk_err = Some(e);
                            break;
                        }
                    }
                }
            }
            Err(e) => walk_err = Some(e),
        }
        if let Some(e) = walk_err {
            if !hit.load(Ordering::Relaxed) {
                // A broken tar is reported, not fatal.
                finished = false;
                ctx.note(Severity::Warning, format!("The tar inside could not be read to the end: {e}"));
            }
        }
    } else {
        let mut sink = [0u8; 64 * 1024];
        loop {
            match metered.read(&mut sink) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => {
                    finished = !hit.load(Ordering::Relaxed);
                    break;
                }
            }
        }
    }
    if hit.load(Ordering::Relaxed) {
        finished = false;
    }

    let local_total = local.load(Ordering::Relaxed);
    let ratio = local_total / compressed_len.max(1);
    if !finished {
        ctx.truncated = true;
        let why = if ctx.budget.start.elapsed() >= MAX_SCAN_TIME { "time" } else { "size" };
        ctx.note(
            if ratio > MAX_RATIO { Severity::Danger } else { Severity::Warning },
            format!(
                "The scan stopped at its {why} limit after {} of output from {} of input ({ratio}:1). It was still going.",
                human(local_total),
                human(compressed_len)
            ),
        );
        if ratio > MAX_RATIO {
            ctx.absurd_nested_ratio = true;
        }
    } else if local_total > RATIO_FLOOR_BYTES && ratio > MAX_RATIO {
        ctx.absurd_nested_ratio = true;
        ctx.note(
            Severity::Danger,
            format!("{} {} expands to {} ({ratio}:1).", kind_label(kind), name, human(local_total)),
        );
    } else if local_total > 256 * 1024 * 1024 && ratio > SUSPICIOUS_RATIO {
        ctx.note(
            Severity::Warning,
            format!("Expansion of {ratio}:1 ({} from {}).", human(local_total), human(compressed_len)),
        );
    }
    if depth == 0 && !is_tar && finished {
        ctx.declared = ctx.declared.max(local_total);
    }
    Ok(())
}

fn inspect_zip<R: Read + Seek>(r: &mut R, len: u64, depth: u32, ctx: &mut Ctx) -> Result<()> {
    let mut archive = zip::ZipArchive::new(&mut *r).map_err(|e| YeCryptError::InvalidFormat(format!("Not a readable ZIP: {e}")))?;
    let count = archive.len();
    ctx.entries += count as u64;
    if count as u64 >= ABSURD_ENTRIES {
        ctx.note(Severity::Danger, format!("{count} entries: far more than any real archive holds."));
    } else if count as u64 >= MANY_ENTRIES {
        ctx.note(Severity::Warning, format!("{count} entries."));
    }

    // First pass: the index only (no decompression). Sizes, paths, and where each entry's bytes sit.
    struct Row {
        index: usize,
        name: String,
        size: u64,
        packed: u64,
        start: Option<u64>,
        encrypted: bool,
        dir: bool,
    }
    let mut rows: Vec<Row> = Vec::with_capacity(count.min(1 << 20));
    for i in 0..count {
        let (name, link, encrypted, size, packed, mut start, dir) = {
            let Ok(f) = archive.by_index_raw(i) else {
                ctx.unreadable.push(format!("entry {i}"));
                continue;
            };
            (
                f.name().map(|s| s.to_string()).unwrap_or_default(),
                f.unix_mode().map(|m| m & 0o170000 == 0o120000).unwrap_or(false),
                f.encrypted(),
                f.size(),
                f.compressed_size(),
                f.data_start(),
                f.is_dir(),
            )
        };
        // Where the entry's bytes sit is only known after its local header has been read.
        if start.is_none() && !encrypted {
            start = archive.by_index(i).ok().and_then(|g| g.data_start());
        }
        ctx.check_path(&name, false);
        if link {
            ctx.link_count += 1;
        }
        if encrypted {
            ctx.encrypted += 1;
            if is_archive_name(&name) {
                ctx.encrypted_archives += 1;
            }
        }
        ctx.declared = ctx.declared.saturating_add(size);
        rows.push(Row { index: i, name, size, packed, start, encrypted, dir });
    }

    // Overlapping entries: two entries whose compressed bytes share the same stretch of the file.
    let mut spans: Vec<(u64, u64)> = rows
        .iter()
        .filter(|r| r.packed > 0)
        .filter_map(|r| r.start.map(|s| (s, s.saturating_add(r.packed))))
        .collect();
    spans.sort_unstable();
    for w in spans.windows(2) {
        if w[1].0 < w[0].1 {
            ctx.overlaps += 1;
        }
    }
    if spans.iter().any(|(_, e)| *e > len) {
        ctx.note(Severity::Danger, "An entry claims bytes beyond the end of the file.");
    }

    // Second pass: measure each file entry against what it declares.
    for row in &rows {
        if row.dir || row.encrypted {
            continue;
        }
        let nested = is_archive_name(&row.name);
        if ctx.budget.out_of_budget() {
            ctx.truncated = true;
            ctx.note(Severity::Warning, "The scan ran out of budget before every entry was measured.");
            break;
        }
        // A declared size above the budget is enough to flag it; the measure only needs to confirm.
        let want_nested = nested && depth < MAX_DEPTH && row.size > 0 && row.size <= MAX_NESTED_BYTES;
        if want_nested {
            let mut file = match archive.by_index(row.index) {
                Ok(f) => f,
                Err(_) => continue,
            };
            let mut buf = Vec::with_capacity((row.size as usize).min(64 * 1024 * 1024));
            let cap = (row.size + (1 << 20)).min(ctx.budget.remaining());
            let n = (&mut file).take(cap).read_to_end(&mut buf).unwrap_or(0) as u64;
            ctx.budget.add(n);
            if n > row.size.saturating_add(1 << 20) - 1 && n > row.size {
                note_liar(ctx, &row.name);
            }
            drop(file);
            ctx.nested += 1;
            if ctx.nested as usize > 200 {
                continue;
            }
            let mut cur = Cursor::new(buf);
            let blen = cur.get_ref().len() as u64;
            if let Err(e) = inspect_any(&mut cur, blen, &row.name, depth + 1, ctx) {
                // A docx/jar that is not itself bomb material still opens as a zip; others are skipped.
                let _ = e;
            }
        } else {
            let mut file = match archive.by_index(row.index) {
                Ok(f) => f,
                Err(_) => continue,
            };
            let cap = row.size.saturating_add(1 << 20).min(ctx.budget.remaining());
            let hit = Arc::new(AtomicBool::new(false));
            let local = Arc::new(AtomicU64::new(0));
            let mut metered = Metered { inner: &mut file, budget: ctx.budget.clone(), hit: hit.clone(), local: local.clone() }.take(cap);
            let _ = io::copy(&mut metered, &mut io::sink());
            let n = local.load(Ordering::Relaxed);
            if n > row.size.saturating_add(1 << 20) - 1 && n > row.size {
                note_liar(ctx, &row.name);
            }
            if hit.load(Ordering::Relaxed) {
                ctx.truncated = true;
            }
        }
    }
    let _ = len;
    Ok(())
}

fn note_liar(ctx: &mut Ctx, name: &str) {
    ctx.liar_count += 1;
    if ctx.liars.len() < 3 {
        ctx.liars.push(name.chars().take(120).collect());
    }
}

// ───────────────────────────── the report ─────────────────────────────

fn finish(path: &str, kind: Kind, compressed: u64, mut ctx: Ctx) -> ArchiveReport {
    let measured = ctx.budget.produced();
    let declared = if ctx.declared > 0 { Some(ctx.declared) } else { None };
    let biggest = declared.unwrap_or(0).max(measured);
    let ratio = if compressed > 0 && biggest > 0 { Some(biggest / compressed) } else { None };

    if ctx.overlaps > 0 {
        ctx.note(
            Severity::Danger,
            format!("{} entries share the same compressed bytes. This is how a small ZIP can claim terabytes without nesting.", ctx.overlaps),
        );
    }
    if ctx.liar_count > 0 {
        ctx.note(
            Severity::Danger,
            format!("{} entry(ies) hold far more data than their header says, e.g. {}.", ctx.liar_count, ctx.liars.join(", ")),
        );
    }
    if ctx.traversal_count > 0 {
        ctx.note(
            Severity::Danger,
            format!(
                "{} path(s) climb out of the destination folder (../ or absolute), e.g. {}. Extracting could overwrite files elsewhere.",
                ctx.traversal_count,
                ctx.traversal.join(", ")
            ),
        );
    }
    if ctx.link_count > 0 {
        ctx.note(Severity::Warning, format!("{} link(s) (symlink or hard link) inside the archive.", ctx.link_count));
    }
    if ctx.encrypted_archives > 0 {
        ctx.note(
            Severity::Danger,
            format!(
                "{} password-protected archive(s) sit inside this archive. Encryption hides what they hold from every scanner, including this one, and is how known bombs such as 42.zip are built.",
                ctx.encrypted_archives
            ),
        );
    }
    if ctx.encrypted > ctx.encrypted_archives {
        ctx.note(
            Severity::Warning,
            format!(
                "{} entry(ies) are password-protected, so their real size could not be measured.",
                ctx.encrypted - ctx.encrypted_archives
            ),
        );
    }
    if ctx.nested > 0 {
        ctx.note(Severity::Info, format!("{} archive(s) inside the archive, opened up to {} levels deep.", ctx.nested, MAX_DEPTH));
    }
    if ctx.max_depth >= 3 {
        ctx.note(Severity::Warning, format!("Archives nested {} levels deep, a layout bombs use.", ctx.max_depth));
    }
    if ctx.entries >= ABSURD_ENTRIES {
        ctx.note(Severity::Danger, format!("{} entries.", ctx.entries));
    } else if ctx.entries >= MANY_ENTRIES && !ctx.findings.iter().any(|f| f.message.contains("entries.")) {
        ctx.note(Severity::Warning, format!("{} entries.", ctx.entries));
    }
    if let Some(r) = ratio {
        if biggest > RATIO_FLOOR_BYTES && r > MAX_RATIO {
            ctx.note(
                Severity::Danger,
                format!("Overall expansion of {r}:1: {} from a {} file.", human(biggest), human(compressed)),
            );
        } else if biggest > 256 * 1024 * 1024 && r > SUSPICIOUS_RATIO {
            ctx.note(Severity::Warning, format!("Overall expansion of {r}:1: {} from a {} file.", human(biggest), human(compressed)));
        }
    }
    if !ctx.unreadable.is_empty() {
        ctx.note(Severity::Warning, format!("{} index entr(ies) could not be read.", ctx.unreadable.len()));
    }

    let worst = ctx.findings.iter().map(|f| f.severity).max().unwrap_or(Severity::Info);
    let verdict = match worst {
        Severity::Danger => "dangerous",
        Severity::Warning => "suspicious",
        Severity::Info if ctx.unopened => "unchecked",
        Severity::Info => "safe",
    };
    if verdict == "safe" {
        ctx.note(Severity::Info, "Nothing alarming: expansion, sizes and paths look normal.");
    }
    ArchiveReport {
        path: path.to_string(),
        format: kind_label(kind).to_string(),
        verdict: verdict.into(),
        compressed_size: compressed,
        declared_size: declared,
        measured_size: measured,
        complete: !ctx.truncated,
        ratio,
        entries: ctx.entries,
        nested_archives: ctx.nested,
        max_depth: ctx.max_depth,
        elapsed_ms: ctx.budget.start.elapsed().as_millis() as u64,
        findings: ctx.findings,
    }
}

/// Inspects the archive at `path`. Blocking: it can take up to the scan's time budget.
pub fn inspect_archive_file(path: &Path) -> Result<ArchiveReport> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut ctx = Ctx::new();
    let kind = inspect_any(&mut file, len, &name, 0, &mut ctx)?;
    Ok(finish(&path.display().to_string(), kind, len, ctx))
}

#[tauri::command]
pub async fn inspect_archive(path: String) -> Result<ArchiveReport> {
    tauri::async_runtime::spawn_blocking(move || inspect_archive_file(Path::new(&path)))
        .await
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
}

/// What the Binary Inspector found: a YeCrypt container or an ordinary archive.
#[derive(Serialize)]
#[serde(tag = "kind", content = "report", rename_all = "camelCase")]
pub enum AnyInspection {
    Yec(crate::crypto::types::InspectReport),
    Archive(ArchiveReport),
}

/// Opens `path` as a YeCrypt container when it starts with the YECR signature, otherwise as an archive.
pub fn inspect_any_file(path: &Path) -> Result<AnyInspection> {
    let mut magic = [0u8; 4];
    let n = std::fs::File::open(path)?.read(&mut magic)?;
    if n == 4 && &magic == crate::crypto::types::MAGIC {
        let rep = crate::crypto::container::inspect_binary(&path.display().to_string())?;
        return Ok(AnyInspection::Yec(rep));
    }
    inspect_archive_file(path).map(AnyInspection::Archive)
}

#[tauri::command]
pub async fn inspect_file(path: String) -> Result<AnyInspection> {
    tauri::async_runtime::spawn_blocking(move || inspect_any_file(Path::new(&path)))
        .await
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("yecrypt_guard_{}_{}", std::process::id(), name));
        let _ = std::fs::remove_file(&d);
        d
    }

    fn zip_with(entries: &[(&str, Vec<u8>)], method: zip::CompressionMethod) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut w = zip::ZipWriter::new(Cursor::new(&mut buf));
            let opts = zip::write::SimpleFileOptions::default().compression_method(method);
            for (n, data) in entries {
                w.start_file(*n, opts).unwrap();
                w.write_all(data).unwrap();
            }
            w.finish().unwrap();
        }
        buf
    }

    fn scan(name: &str, bytes: &[u8]) -> ArchiveReport {
        let p = tmp(name);
        std::fs::write(&p, bytes).unwrap();
        let r = inspect_archive_file(&p);
        let _ = std::fs::remove_file(&p);
        r.unwrap()
    }

    #[test]
    fn rar_is_unknown_and_a_bad_7z_header_is_flagged() {
        let mut rar = b"Rar!\x1a\x07\x01\x00".to_vec();
        rar.extend_from_slice(&[0u8; 64]);
        let r = scan("a.rar", &rar);
        assert_eq!(r.format, "RAR");
        assert_eq!(r.verdict, "unchecked");
        let mut sz = vec![b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4];
        sz.extend_from_slice(&[0u8; 64]);
        let r = scan("a.7z", &sz);
        assert_eq!(r.format, "7-Zip");
        assert_eq!(r.verdict, "suspicious");
    }

    #[test]
    fn the_any_inspector_routes_by_signature() {
        let p = tmp("route.bin");
        std::fs::write(&p, b"not yecr at all, and not an archive").unwrap();
        assert!(inspect_any_file(&p).is_err());
        let z = zip_with(&[("a.txt", b"hi".to_vec())], zip::CompressionMethod::Stored);
        std::fs::write(&p, z).unwrap();
        assert!(matches!(inspect_any_file(&p).unwrap(), AnyInspection::Archive(_)));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn an_encrypted_archive_inside_a_zip_is_dangerous() {
        // Entries named like archives that cannot be opened: the 42.zip layout.
        let z = zip_with(&[("lib 0.zip", vec![1u8; 100])], zip::CompressionMethod::Stored);
        // Set the "encrypted" bit (bit 0) in both the local and central headers.
        let mut z = z;
        for i in 0..z.len().saturating_sub(10) {
            if z[i..i + 4] == [0x50, 0x4b, 0x03, 0x04] {
                z[i + 6] |= 1;
            }
            if z[i..i + 4] == [0x50, 0x4b, 0x01, 0x02] {
                z[i + 8] |= 1;
            }
        }
        let r = scan("enc.zip", &z);
        assert_eq!(r.verdict, "dangerous", "{:?}", r.findings);
    }

    #[test]
    fn an_ordinary_zip_is_safe() {
        let text: Vec<u8> = (0..20000).flat_map(|i| format!("row {i}\n").into_bytes()).collect();
        let z = zip_with(&[("a/notes.txt", text.clone()), ("b/data.csv", text)], zip::CompressionMethod::Deflated);
        let r = scan("ok.zip", &z);
        assert_eq!(r.verdict, "safe", "{:?}", r.findings);
        assert_eq!(r.format, "ZIP");
        assert_eq!(r.entries, 2);
        assert!(r.complete);
    }

    #[test]
    fn a_path_that_climbs_out_is_dangerous() {
        let z = zip_with(&[("../../evil.txt", b"x".to_vec())], zip::CompressionMethod::Stored);
        let r = scan("slip.zip", &z);
        assert_eq!(r.verdict, "dangerous");
        assert!(r.findings.iter().any(|f| f.message.contains("climb out")));
    }

    #[test]
    fn a_stream_that_keeps_expanding_is_flagged_and_stops() {
        // 6 GiB of zeros is too slow for a test, so the scan runs on a smaller bomb and checks the
        // numbers: a big ratio on a gigabyte-scale output is what the verdict needs.
        let mut packed = Vec::new();
        compress::encode_with(CompressionAlgo::Zstd, 3, &mut packed, |w| {
            let zeros = vec![0u8; 1024 * 1024];
            for _ in 0..1100 {
                w.write_all(&zeros)?;
            }
            Ok(())
        })
        .unwrap();
        let r = scan("bomb.zst", &packed);
        assert_eq!(r.verdict, "dangerous", "{:?}", r.findings);
        assert!(r.ratio.unwrap() > MAX_RATIO);
    }

    #[test]
    fn a_tar_with_a_traversal_path_is_found_inside_gzip() {
        let mut tarbuf = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tarbuf);
            let mut h = tar::Header::new_gnu();
            h.set_size(3);
            h.set_mode(0o644);
            // Written raw: the builder refuses `..` paths.
            let name = b"../escape.txt";
            h.as_old_mut().name[..name.len()].copy_from_slice(name);
            h.set_cksum();
            b.append(&h, &b"abc"[..]).unwrap();
            b.finish().unwrap();
        }
        let mut gz = Vec::new();
        {
            let mut e = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
            e.write_all(&tarbuf).unwrap();
            e.finish().unwrap();
        }
        let r = scan("evil.tar.gz", &gz);
        assert_eq!(r.format, "Gzip");
        assert_eq!(r.verdict, "dangerous", "{:?}", r.findings);
        assert_eq!(r.entries, 1);
    }

    #[test]
    fn unknown_files_are_refused_politely() {
        let p = tmp("plain.txt");
        std::fs::write(&p, b"just text").unwrap();
        let e = inspect_archive_file(&p).unwrap_err();
        let _ = std::fs::remove_file(&p);
        assert!(e.to_string().contains("Not a recognised archive"));
    }

    #[test]
    fn two_entries_sharing_the_same_bytes_are_flagged() {
        let z = zip_with(&[("a.txt", vec![b'x'; 4096])], zip::CompressionMethod::Stored);
        // Add a second central-directory entry that points at the same local header and data: the
        // trick that lets a small ZIP claim huge sizes without nesting.
        let eocd = z.len() - 22;
        assert_eq!(&z[eocd..eocd + 4], &[0x50, 0x4b, 0x05, 0x06]);
        let cd_size = u32::from_le_bytes(z[eocd + 12..eocd + 16].try_into().unwrap()) as usize;
        let cd_off = u32::from_le_bytes(z[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        let mut copy = z[cd_off..cd_off + cd_size].to_vec();
        copy[46] = b'b';
        let mut out = z[..cd_off + cd_size].to_vec();
        out.extend_from_slice(&copy);
        let mut tail = z[eocd..].to_vec();
        tail[8..10].copy_from_slice(&2u16.to_le_bytes());
        tail[10..12].copy_from_slice(&2u16.to_le_bytes());
        tail[12..16].copy_from_slice(&((cd_size * 2) as u32).to_le_bytes());
        out.extend_from_slice(&tail);
        let r = scan("overlap.zip", &out);
        assert_eq!(r.entries, 2, "{:?}", r.findings);
        assert_eq!(r.verdict, "dangerous", "{:?}", r.findings);
        assert!(r.findings.iter().any(|f| f.message.contains("share the same compressed bytes")), "{:?}", r.findings);
    }

    #[test]
    fn nested_zip_is_opened_and_counted() {
        let inner = zip_with(&[("x.txt", b"hello".to_vec())], zip::CompressionMethod::Stored);
        let outer = zip_with(&[("inner.zip", inner)], zip::CompressionMethod::Stored);
        let r = scan("nested.zip", &outer);
        assert_eq!(r.max_depth, 1);
        assert!(r.nested_archives >= 1);
        assert_eq!(r.entries, 2);
    }
}
