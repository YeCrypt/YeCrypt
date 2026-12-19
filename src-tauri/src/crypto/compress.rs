//! Compression back ends, in one place, and the guard that stops a decompression bomb.
//!
//! Every algorithm is reached through [`encode_with`] and [`decoder`], so adding one means touching
//! this file and the `CompressionAlgo` enum, not each place that packs or unpacks.
//!
//! The guard ([`guarded_decoder`]) watches how much comes out of a decoder compared with how many
//! compressed bytes it has read. A legitimate file almost never expands thousands of times once it
//! has produced a gigabyte; a bomb does it by design. Past that point the read fails and nothing more
//! is written.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use flate2::{read::DeflateDecoder, write::DeflateEncoder, Compression};

use crate::crypto::types::CompressionAlgo;
use crate::error::Result;

/// Output stays unchecked until it passes this much, so small files never trip the guard.
pub const RATIO_FLOOR_BYTES: u64 = 1 << 30;
/// Expansion (output bytes per compressed byte) beyond which a stream is treated as a bomb.
pub const MAX_RATIO: u64 = 5_000;

/// Every algorithm that can be chosen to pack with, in the order the app lists them.
pub const ALL: [CompressionAlgo; 7] = [
    CompressionAlgo::None,
    CompressionAlgo::Zstd,
    CompressionAlgo::Deflate,
    CompressionAlgo::Xz,
    CompressionAlgo::Bzip2,
    CompressionAlgo::Brotli,
    CompressionAlgo::Lz4,
];

pub fn label(algo: CompressionAlgo) -> &'static str {
    match algo {
        CompressionAlgo::None => "None",
        CompressionAlgo::Deflate => "Deflate",
        CompressionAlgo::Zstd => "Zstandard (zstd)",
        CompressionAlgo::Xz => "XZ (LZMA2)",
        CompressionAlgo::Bzip2 => "Bzip2",
        CompressionAlgo::Brotli => "Brotli",
        CompressionAlgo::Lz4 => "LZ4",
    }
}

/// Parses the names the command line accepts.
pub fn from_name(name: &str) -> Option<CompressionAlgo> {
    Some(match name.to_ascii_lowercase().as_str() {
        "none" | "off" => CompressionAlgo::None,
        "deflate" => CompressionAlgo::Deflate,
        "zstd" | "zstandard" => CompressionAlgo::Zstd,
        "xz" | "lzma" | "lzma2" => CompressionAlgo::Xz,
        "bzip2" | "bz2" => CompressionAlgo::Bzip2,
        "brotli" | "br" => CompressionAlgo::Brotli,
        "lz4" => CompressionAlgo::Lz4,
        _ => return None,
    })
}

const XZ_PRESET: u32 = 6;
const BZIP2_LEVEL: u32 = 6;
const BROTLI_QUALITY: u32 = 5;
const BROTLI_WINDOW_BITS: u32 = 22;

fn finish_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// Wraps `dst` in the chosen encoder, hands `body` a writer for the plain bytes, and finishes the
/// stream (so the trailer is written) once `body` returns.
pub fn encode_with<W: Write>(
    algo: CompressionAlgo,
    zstd_level: i32,
    mut dst: W,
    body: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    match algo {
        CompressionAlgo::None => {
            body(&mut dst)?;
            dst.flush()?;
        }
        CompressionAlgo::Zstd => {
            let mut enc = zstd::stream::write::Encoder::new(dst, zstd_level)?;
            body(&mut enc)?;
            enc.finish()?.flush()?;
        }
        CompressionAlgo::Deflate => {
            let mut enc = DeflateEncoder::new(dst, Compression::fast());
            body(&mut enc)?;
            enc.finish()?.flush()?;
        }
        CompressionAlgo::Xz => {
            let mut enc = liblzma::write::XzEncoder::new(dst, XZ_PRESET);
            body(&mut enc)?;
            enc.finish()?.flush()?;
        }
        CompressionAlgo::Bzip2 => {
            let mut enc = bzip2::write::BzEncoder::new(dst, bzip2::Compression::new(BZIP2_LEVEL));
            body(&mut enc)?;
            enc.finish()?.flush()?;
        }
        CompressionAlgo::Brotli => {
            let mut enc = brotli::CompressorWriter::new(dst, 64 * 1024, BROTLI_QUALITY, BROTLI_WINDOW_BITS);
            body(&mut enc)?;
            enc.flush()?;
            // Dropping the writer ends the stream; `into_inner` hands the destination back to flush.
            enc.into_inner().flush()?;
        }
        CompressionAlgo::Lz4 => {
            let mut enc = lz4_flex::frame::FrameEncoder::new(dst);
            body(&mut enc)?;
            enc.finish().map_err(finish_err)?.flush()?;
        }
    }
    Ok(())
}

/// A decoder for `algo` over `r`, with no limits. Prefer [`guarded_decoder`] for anything that
/// writes the result somewhere.
pub fn decoder<'a, R: Read + 'a>(algo: CompressionAlgo, r: R) -> Result<Box<dyn Read + 'a>> {
    Ok(match algo {
        CompressionAlgo::None => Box::new(r),
        CompressionAlgo::Zstd => Box::new(zstd::stream::read::Decoder::new(r)?),
        CompressionAlgo::Deflate => Box::new(DeflateDecoder::new(r)),
        CompressionAlgo::Xz => Box::new(liblzma::read::XzDecoder::new(r)),
        CompressionAlgo::Bzip2 => Box::new(bzip2::read::BzDecoder::new(r)),
        CompressionAlgo::Brotli => Box::new(brotli::Decompressor::new(r, 64 * 1024)),
        CompressionAlgo::Lz4 => Box::new(lz4_flex::frame::FrameDecoder::new(r)),
    })
}

// ───────────────────────────── the bomb guard ─────────────────────────────

/// How strict the guard is. `ratio == 0` switches the check off.
#[derive(Debug, Clone, Copy)]
pub struct Guard {
    pub ratio: u64,
    pub floor_bytes: u64,
}

impl Guard {
    pub const DEFAULT: Guard = Guard { ratio: MAX_RATIO, floor_bytes: RATIO_FLOOR_BYTES };
    pub const OFF: Guard = Guard { ratio: 0, floor_bytes: 0 };

    pub fn new(allow_extreme_ratio: bool) -> Guard {
        if allow_extreme_ratio {
            Guard::OFF
        } else {
            Guard::DEFAULT
        }
    }
}

struct Counting<R> {
    inner: R,
    n: Arc<AtomicU64>,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.n.fetch_add(k as u64, Ordering::Relaxed);
        Ok(k)
    }
}

struct Guarded<R> {
    inner: R,
    produced: u64,
    consumed: Arc<AtomicU64>,
    guard: Guard,
}

pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

impl<R: Read> Read for Guarded<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.produced += k as u64;
        if self.guard.ratio > 0 && self.produced > self.guard.floor_bytes {
            let consumed = self.consumed.load(Ordering::Relaxed).max(1);
            if self.produced / consumed > self.guard.ratio {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Decompression bomb suspected: {} came out of only {} of compressed data ({}:1). Extraction was stopped. \
                         If you trust this file, allow extreme compression ratios and try again.",
                        human(self.produced),
                        human(consumed),
                        self.produced / consumed
                    ),
                ));
            }
        }
        Ok(k)
    }
}

/// Like [`decoder`], but the output is cut off when it expands past the guard's ratio.
pub fn guarded_decoder_with<'a, R: Read + 'a>(algo: CompressionAlgo, r: R, guard: Guard) -> Result<Box<dyn Read + 'a>> {
    if algo == CompressionAlgo::None || guard.ratio == 0 {
        return decoder(algo, r);
    }
    let consumed = Arc::new(AtomicU64::new(0));
    let counting = Counting { inner: r, n: consumed.clone() };
    let inner = decoder(algo, counting)?;
    Ok(Box::new(Guarded { inner, produced: 0, consumed, guard }))
}

pub fn guarded_decoder<'a, R: Read + 'a>(algo: CompressionAlgo, r: R, allow_extreme_ratio: bool) -> Result<Box<dyn Read + 'a>> {
    guarded_decoder_with(algo, r, Guard::new(allow_extreme_ratio))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        (0..300_000u32).flat_map(|i| format!("line {i} of some text {}\n", i % 97).into_bytes()).collect()
    }

    fn pack(algo: CompressionAlgo, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_with(algo, 3, &mut out, |w| {
            w.write_all(data)?;
            Ok(())
        })
        .unwrap();
        out
    }

    #[test]
    fn every_algorithm_round_trips() {
        let data = sample();
        for algo in ALL {
            let packed = pack(algo, &data);
            if algo != CompressionAlgo::None {
                assert!(packed.len() < data.len() / 2, "{algo:?} should shrink repetitive text");
            }
            let mut back = Vec::new();
            decoder(algo, packed.as_slice()).unwrap().read_to_end(&mut back).unwrap();
            assert_eq!(back, data, "{algo:?}");
        }
    }

    #[test]
    fn names_and_header_codes_agree() {
        for algo in ALL {
            assert_eq!(CompressionAlgo::try_from(algo as u8).unwrap(), algo);
            assert!(!label(algo).is_empty());
        }
        assert_eq!(from_name("XZ"), Some(CompressionAlgo::Xz));
        assert_eq!(from_name("bz2"), Some(CompressionAlgo::Bzip2));
        assert_eq!(from_name("br"), Some(CompressionAlgo::Brotli));
        assert_eq!(from_name("nope"), None);
        assert!(CompressionAlgo::try_from(99).is_err());
    }

    #[test]
    fn the_guard_stops_a_bomb_and_lets_real_data_through() {
        // A small floor so the test does not need gigabytes.
        let guard = Guard { ratio: MAX_RATIO, floor_bytes: 256 * 1024 };
        let bomb_plain = vec![0u8; 64 * 1024 * 1024];
        // LZ4 (about 255:1) and Deflate (about 1032:1) cannot expand past the limit at all, so only
        // the algorithms that can reach it are tested here.
        for algo in [CompressionAlgo::Zstd, CompressionAlgo::Xz, CompressionAlgo::Bzip2, CompressionAlgo::Brotli] {
            let bomb = pack(algo, &bomb_plain);
            let mut sink = io::sink();
            let err = io::copy(&mut guarded_decoder_with(algo, bomb.as_slice(), guard).unwrap(), &mut sink).unwrap_err();
            assert!(err.to_string().contains("Decompression bomb"), "{algo:?}: {err}");
            // Switched off, the same stream is read to the end.
            let n = io::copy(&mut guarded_decoder_with(algo, bomb.as_slice(), Guard::OFF).unwrap(), &mut io::sink()).unwrap();
            assert_eq!(n, bomb_plain.len() as u64, "{algo:?}");
        }
        for algo in [CompressionAlgo::Lz4, CompressionAlgo::Deflate] {
            let packed = pack(algo, &bomb_plain);
            assert!(bomb_plain.len() as u64 / (packed.len() as u64) < MAX_RATIO, "{algo:?} stays under the limit by construction");
        }
        let text = sample();
        let packed = pack(CompressionAlgo::Zstd, &text);
        let n = io::copy(&mut guarded_decoder_with(CompressionAlgo::Zstd, packed.as_slice(), guard).unwrap(), &mut io::sink()).unwrap();
        assert_eq!(n, text.len() as u64);
    }

    #[test]
    fn human_sizes_read_well() {
        assert_eq!(human(10), "10 B");
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(human(5 * 1024 * 1024 * 1024), "5.0 GiB");
    }
}
