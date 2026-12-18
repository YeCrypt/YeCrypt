use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use walkdir::WalkDir;

use crate::error::{Result, YeCryptError};

/// Overwrites a single file with `passes` passes (random / 0xFF / 0x00), flushes & syncs,
/// truncates to 0, renames to a random name to scrub directory entry, and deletes it.
pub fn shred_file(path: &Path, passes: u8) -> Result<()> {
    if !path.is_file() {
        return Err(YeCryptError::InvalidPath(path.display().to_string()));
    }
    let total = fs::metadata(path)?.len() * passes.max(1) as u64;
    shred_file_tracked(path, passes, &mut 0, total)
}

/// Bytes of overwrite work between two progress reports.
const REPORT_STEP: u64 = 1 << 20;

/// `done`/`total` are overwrite-bytes (file length x passes) across the whole job so a folder
/// shows one continuous progress. Checks for cancellation before every chunk.
fn shred_file_tracked(path: &Path, passes: u8, done: &mut u64, total: u64) -> Result<()> {
    let len = fs::metadata(path)?.len();
    let total_passes = passes.max(1);
    let mut since_report = 0u64;
    let mut rng = UnwrapErr(SysRng);
    let mut buf = vec![0u8; 64 * 1024];

    {
        let mut file = OpenOptions::new().write(true).open(path)?;
        for pass in 0..total_passes {
            file.seek(SeekFrom::Start(0))?;
            let mut remaining = len;
            while remaining > 0 {
                crate::jobs::check_cancelled()?;
                let to_write = remaining.min(buf.len() as u64) as usize;
                if pass == total_passes - 1 && total_passes > 1 {
                    buf[..to_write].fill(0x00);
                } else if pass % 2 == 1 {
                    buf[..to_write].fill(0xFF);
                } else {
                    rng.fill_bytes(&mut buf[..to_write]);
                }
                file.write_all(&buf[..to_write])?;
                remaining -= to_write as u64;
                *done += to_write as u64;
                since_report += to_write as u64;
                if since_report >= REPORT_STEP {
                    since_report = 0;
                    crate::jobs::report("Overwriting", *done, total);
                }
            }
            file.flush()?;
            file.sync_all()?;
        }
        file.set_len(0)?;
        file.sync_all()?;
    }

    // Rename to random name before unlinking to obscure original filename metadata
    let mut rnd = [0u8; 8];
    rng.fill_bytes(&mut rnd);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let renamed = parent.join(format!(".shred_{}.tmp", hex::encode(rnd)));
    if fs::rename(path, &renamed).is_ok() {
        fs::remove_file(&renamed)?;
    } else {
        fs::remove_file(path)?;
    }

    Ok(())
}

/// Securely shreds a file or an entire folder recursively (files first, then directories).
pub fn shred_path(path: &Path, passes: u8) -> Result<u64> {
    if !path.exists() {
        return Err(YeCryptError::InvalidPath(path.display().to_string()));
    }

    if path.is_file() {
        let total = fs::metadata(path)?.len() * passes.max(1) as u64;
        shred_file_tracked(path, passes, &mut 0, total)?;
        crate::jobs::report("Overwriting", total, total);
        return Ok(1);
    }

    if path.is_dir() {
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        for entry in WalkDir::new(path).into_iter().filter_map(|e| e.ok()) {
            let p = entry.into_path();
            if p.is_file() {
                files.push(p);
            } else if p.is_dir() {
                dirs.push(p);
            }
        }

        let count = files.len() as u64;
        let total: u64 = files
            .iter()
            .map(|f| fs::metadata(f).map(|m| m.len()).unwrap_or(0))
            .sum::<u64>()
            * passes.max(1) as u64;
        let mut done = 0u64;
        for f in files {
            crate::jobs::check_cancelled()?;
            shred_file_tracked(&f, passes, &mut done, total)?;
            crate::jobs::report("Overwriting", done, total);
        }

        // Remove subdirectories deepest-first
        dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
        for d in dirs {
            let _ = fs::remove_dir(&d);
        }
        return Ok(count);
    }

    Err(YeCryptError::InvalidPath(path.display().to_string()))
}
