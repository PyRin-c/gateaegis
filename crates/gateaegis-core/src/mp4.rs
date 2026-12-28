//! 100% Pure Safe Rust ISO BMFF (ISO/IEC 14496-12) MP4 pseudo-streaming trimmer
//! (`ngx_http_mp4_module` equivalent supporting `?start=` and `?end=` time-offset seeking).
//!
//! # Security Invariants
//! - `#![forbid(unsafe_code)]`, zero external C parsers, zero `unwrap`/`expect`/`panic`.
//! - Every box header (`size` and 64-bit `largesize`), table entry count, and sample offset is
//!   strictly bounds-checked with checked arithmetic, eliminating the heap-overflow and
//!   out-of-bounds read CVE classes historically seen in C MP4 pseudo-streaming modules.

#![allow(clippy::similar_names)]

use core::fmt;

/// Error returned when an MP4 input is malformed, unsupported, or requested seek range is empty.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Mp4Error {
    /// Input is truncated or contains invalid/overflowing box sizes.
    MalformedBox(&'static str),
    /// Required box (`moov`, `mvhd`, `mdat`, or `stbl` child) is absent.
    MissingRequiredBox(&'static str),
    /// Requested `?start=` / `?end=` falls outside media duration or yields zero samples.
    EmptyTimeRange,
    /// Estimated sample-table working memory exceeds the configured MP4 live memory budget.
    MemoryBudgetExceeded,
}

impl fmt::Display for Mp4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedBox(msg) => write!(f, "malformed MP4 box: {msg}"),
            Self::MissingRequiredBox(name) => write!(f, "missing required MP4 box: {name}"),
            Self::EmptyTimeRange => write!(f, "requested MP4 time range contains no media samples"),
            Self::MemoryBudgetExceeded => {
                write!(
                    f,
                    "MP4 working-set sample table estimate exceeds memory budget"
                )
            }
        }
    }
}

impl std::error::Error for Mp4Error {}

/// Parsed ISO BMFF box slice.
#[derive(Clone, Copy, Debug)]
struct BoxSpan<'a> {
    kind: [u8; 4],
    raw: &'a [u8],
    payload: &'a [u8],
    payload_offset: usize,
}

const MAX_MP4_TRACKS: usize = 16;
const MAX_MP4_TOTAL_SAMPLES: usize = 1_000_000;
/// Conservative upper bound on working-set memory allocated per MP4 sample across `parse_trak`
/// (`sizes`, `durations`, `ctts`, `sync_flags`, `SampleInfo`) and `build_trimmed_track` (M19).
const MP4_WORKING_BYTES_PER_SAMPLE: usize = 160;
const MP4_WORKING_BYTES_PER_CHUNK: usize = 16;

/// Walks ISO BMFF box headers (`moov -> trak -> mdia -> minf -> stbl -> stsz/stco/co64`) with
/// ZERO heap allocations (`BoxCursor`) to compute a conservative peak working-set memory estimate
/// (in bytes) BEFORE `trim_mp4_by_time` expands any sample table (M19, M8).
///
/// Accounts for raw input + single-pass direct trimmed output (`3 * data.len()`), per-sample table
/// expansion (`160 B * total_samples`), and chunk-offset tables (`16 B * total_chunks`).
pub fn estimate_mp4_working_memory_bytes(data: &[u8]) -> Result<usize, Mp4Error> {
    let mut top = BoxCursor::new(data, 0);
    let mut moov_payload: Option<(&[u8], usize)> = None;
    while let Some(b) = top.next_box()? {
        if &b.kind == b"moov" {
            if moov_payload.is_some() {
                return Err(Mp4Error::MalformedBox("duplicate moov box"));
            }
            moov_payload = Some((b.payload, b.payload_offset));
        }
    }
    let (moov_bytes, moov_off) = moov_payload.ok_or(Mp4Error::MissingRequiredBox("moov"))?;
    let mut total_samples: usize = 0;
    let mut total_chunks: usize = 0;
    let mut track_count: usize = 0;
    let mut moov_cur = BoxCursor::new(moov_bytes, moov_off);
    while let Some(child) = moov_cur.next_box()? {
        if &child.kind != b"trak" {
            continue;
        }
        track_count = track_count.saturating_add(1);
        if track_count > MAX_MP4_TRACKS {
            return Err(Mp4Error::MalformedBox("excessive track count"));
        }
        let mut trak_cur = BoxCursor::new(child.payload, child.payload_offset);
        while let Some(tch) = trak_cur.next_box()? {
            if &tch.kind != b"mdia" {
                continue;
            }
            let mut mdia_cur = BoxCursor::new(tch.payload, tch.payload_offset);
            while let Some(mch) = mdia_cur.next_box()? {
                if &mch.kind != b"minf" {
                    continue;
                }
                let mut minf_cur = BoxCursor::new(mch.payload, mch.payload_offset);
                while let Some(minf_ch) = minf_cur.next_box()? {
                    if &minf_ch.kind != b"stbl" {
                        continue;
                    }
                    let mut stbl_cur = BoxCursor::new(minf_ch.payload, minf_ch.payload_offset);
                    while let Some(stbl_ch) = stbl_cur.next_box()? {
                        match &stbl_ch.kind {
                            b"stsz" => {
                                let sc = usize::try_from(read_u32(stbl_ch.payload, 8)?)
                                    .map_err(|_| Mp4Error::MalformedBox("stsz count"))?;
                                total_samples = total_samples
                                    .checked_add(sc)
                                    .ok_or(Mp4Error::MalformedBox("total sample count overflow"))?;
                                if total_samples > MAX_MP4_TOTAL_SAMPLES {
                                    return Err(Mp4Error::MalformedBox("excessive total samples"));
                                }
                            }
                            b"stco" | b"co64" => {
                                let cc = usize::try_from(read_u32(stbl_ch.payload, 4)?)
                                    .map_err(|_| Mp4Error::MalformedBox("chunk count overflow"))?;
                                total_chunks = total_chunks.saturating_add(cc);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    let base = data.len().saturating_mul(3);
    let sample_mem = total_samples.saturating_mul(MP4_WORKING_BYTES_PER_SAMPLE);
    let chunk_mem = total_chunks.saturating_mul(MP4_WORKING_BYTES_PER_CHUNK);
    Ok(base
        .saturating_add(sample_mem)
        .saturating_add(chunk_mem)
        .max(256 * 1024))
}

fn try_alloc_vec<T>(cap: usize) -> Result<Vec<T>, Mp4Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(cap)
        .map_err(|_| Mp4Error::MalformedBox("allocation limit exceeded"))?;
    Ok(v)
}

fn try_push<T>(vec: &mut Vec<T>, val: T) -> Result<(), Mp4Error> {
    vec.try_reserve(1)
        .map_err(|_| Mp4Error::MalformedBox("allocation limit exceeded"))?;
    vec.push(val);
    Ok(())
}

fn try_extend_slice(vec: &mut Vec<u8>, slice: &[u8]) -> Result<(), Mp4Error> {
    vec.try_reserve(slice.len())
        .map_err(|_| Mp4Error::MalformedBox("allocation limit exceeded"))?;
    vec.extend_from_slice(slice);
    Ok(())
}

fn try_copy_slice(slice: &[u8]) -> Result<Vec<u8>, Mp4Error> {
    let mut out = try_alloc_vec(slice.len())?;
    out.extend_from_slice(slice);
    Ok(out)
}

/// Zero-allocation cursor over contiguous ISO BMFF boxes within a slice (M8).
struct BoxCursor<'a> {
    data: &'a [u8],
    base_offset: usize,
    pos: usize,
    guard: usize,
}

impl<'a> BoxCursor<'a> {
    fn new(data: &'a [u8], base_offset: usize) -> Self {
        Self {
            data,
            base_offset,
            pos: 0,
            guard: 0,
        }
    }

    fn next_box(&mut self) -> Result<Option<BoxSpan<'a>>, Mp4Error> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        self.guard += 1;
        if self.guard > 4096 {
            return Err(Mp4Error::MalformedBox("excessive box count"));
        }
        let data = self.data;
        let pos = self.pos;
        if data.len().saturating_sub(pos) < 8 {
            return Err(Mp4Error::MalformedBox("truncated box header"));
        }
        let size32 = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let kind = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];
        let (hdr_len, total_size) = if size32 == 1 {
            if data.len().saturating_sub(pos) < 16 {
                return Err(Mp4Error::MalformedBox("truncated 64-bit box size"));
            }
            let sz64 = u64::from_be_bytes([
                data[pos + 8],
                data[pos + 9],
                data[pos + 10],
                data[pos + 11],
                data[pos + 12],
                data[pos + 13],
                data[pos + 14],
                data[pos + 15],
            ]);
            let sz = usize::try_from(sz64)
                .map_err(|_| Mp4Error::MalformedBox("64-bit box size exceeds usize"))?;
            if sz < 16 {
                return Err(Mp4Error::MalformedBox("64-bit box size < 16"));
            }
            (16usize, sz)
        } else if size32 == 0 {
            (8usize, data.len() - pos)
        } else {
            let sz = usize::try_from(size32).unwrap_or(0);
            if sz < 8 {
                return Err(Mp4Error::MalformedBox("box size < 8"));
            }
            (8usize, sz)
        };
        let end = pos
            .checked_add(total_size)
            .ok_or(Mp4Error::MalformedBox("box end overflow"))?;
        if end > data.len() {
            return Err(Mp4Error::MalformedBox("box extends beyond input"));
        }
        let payload_offset = self
            .base_offset
            .checked_add(pos)
            .and_then(|v| v.checked_add(hdr_len))
            .ok_or(Mp4Error::MalformedBox("box payload offset overflow"))?;
        self.pos = end;
        Ok(Some(BoxSpan {
            kind,
            raw: &data[pos..end],
            payload: &data[pos + hdr_len..end],
            payload_offset,
        }))
    }
}

fn iter_boxes(data: &[u8], base_offset: usize) -> Result<Vec<BoxSpan<'_>>, Mp4Error> {
    let mut out = Vec::new();
    let mut cursor = BoxCursor::new(data, base_offset);
    while let Some(b) = cursor.next_box()? {
        try_push(&mut out, b)?;
    }
    Ok(out)
}

fn read_u32(slice: &[u8], off: usize) -> Result<u32, Mp4Error> {
    let b: [u8; 4] = slice
        .get(off..off + 4)
        .ok_or(Mp4Error::MalformedBox("unexpected EOF reading u32"))?
        .try_into()
        .map_err(|_| Mp4Error::MalformedBox("u32 slice mismatch"))?;
    Ok(u32::from_be_bytes(b))
}

fn read_u64(slice: &[u8], off: usize) -> Result<u64, Mp4Error> {
    let b: [u8; 8] = slice
        .get(off..off + 8)
        .ok_or(Mp4Error::MalformedBox("unexpected EOF reading u64"))?
        .try_into()
        .map_err(|_| Mp4Error::MalformedBox("u64 slice mismatch"))?;
    Ok(u64::from_be_bytes(b))
}

fn build_box(kind: [u8; 4], payload: &[u8]) -> Result<Vec<u8>, Mp4Error> {
    let total = payload
        .len()
        .checked_add(8)
        .ok_or(Mp4Error::MalformedBox("box size overflow"))?;
    let total_u32 =
        u32::try_from(total).map_err(|_| Mp4Error::MalformedBox("rebuilt box > 4 GiB"))?;
    let mut out = try_alloc_vec(total)?;
    out.extend_from_slice(&total_u32.to_be_bytes());
    out.extend_from_slice(&kind);
    out.extend_from_slice(payload);
    Ok(out)
}

#[derive(Clone, Debug)]
struct SampleRecord {
    dts: u64,
    duration: u32,
    size: u32,
    file_offset: u64,
    is_sync: bool,
    ctts_offset: Option<u32>,
    sample_desc_idx: u32,
}

struct ParsedTrack<'a> {
    tkhd_payload: &'a [u8],
    mdhd_payload: &'a [u8],
    mdhd_timescale: u32,
    is_video_handler: bool,
    stsd_raw: &'a [u8],
    other_trak_children: Vec<&'a [u8]>,
    other_mdia_children: Vec<&'a [u8]>,
    other_minf_children: Vec<&'a [u8]>,
    has_stss: bool,
    has_ctts: bool,
    ctts_version: u8,
    samples: Vec<SampleRecord>,
}

fn parse_mvhd_timescale(payload: &[u8]) -> Result<u32, Mp4Error> {
    let version = *payload
        .first()
        .ok_or(Mp4Error::MalformedBox("empty mvhd"))?;
    let ts = match version {
        0 => read_u32(payload, 12)?,
        1 => read_u32(payload, 20)?,
        _ => return Err(Mp4Error::MalformedBox("unsupported mvhd version")),
    };
    if ts == 0 {
        return Err(Mp4Error::MalformedBox("zero mvhd timescale"));
    }
    Ok(ts)
}

fn patch_mvhd_duration(payload: &[u8], new_duration: u64) -> Result<Vec<u8>, Mp4Error> {
    let mut out = try_copy_slice(payload)?;
    let version = *out.first().ok_or(Mp4Error::MalformedBox("empty mvhd"))?;
    match version {
        0 => {
            let d = u32::try_from(new_duration).unwrap_or(u32::MAX);
            let slot = out
                .get_mut(16..20)
                .ok_or(Mp4Error::MalformedBox("truncated mvhd v0"))?;
            slot.copy_from_slice(&d.to_be_bytes());
        }
        1 => {
            let slot = out
                .get_mut(24..32)
                .ok_or(Mp4Error::MalformedBox("truncated mvhd v1"))?;
            slot.copy_from_slice(&new_duration.to_be_bytes());
        }
        _ => return Err(Mp4Error::MalformedBox("unsupported mvhd version")),
    }
    build_box(*b"mvhd", &out)
}

fn patch_tkhd_duration(
    tkhd_payload: &[u8],
    new_track_movie_duration: u64,
) -> Result<Vec<u8>, Mp4Error> {
    let mut payload = try_copy_slice(tkhd_payload)?;
    let version = *payload
        .first()
        .ok_or(Mp4Error::MalformedBox("empty tkhd"))?;
    match version {
        0 => {
            let d = u32::try_from(new_track_movie_duration).unwrap_or(u32::MAX);
            let slot = payload
                .get_mut(20..24)
                .ok_or(Mp4Error::MalformedBox("truncated tkhd v0"))?;
            slot.copy_from_slice(&d.to_be_bytes());
        }
        1 => {
            let slot = payload
                .get_mut(28..36)
                .ok_or(Mp4Error::MalformedBox("truncated tkhd v1"))?;
            slot.copy_from_slice(&new_track_movie_duration.to_be_bytes());
        }
        _ => return Err(Mp4Error::MalformedBox("unsupported tkhd version")),
    }
    build_box(*b"tkhd", &payload)
}

fn parse_mdhd_timescale(payload: &[u8]) -> Result<u32, Mp4Error> {
    let version = *payload
        .first()
        .ok_or(Mp4Error::MalformedBox("empty mdhd"))?;
    let ts = match version {
        0 => read_u32(payload, 12)?,
        1 => read_u32(payload, 20)?,
        _ => return Err(Mp4Error::MalformedBox("unsupported mdhd version")),
    };
    if ts == 0 {
        return Err(Mp4Error::MalformedBox("zero mdhd timescale"));
    }
    Ok(ts)
}

fn patch_mdhd_duration(mdhd_payload: &[u8], new_track_duration: u64) -> Result<Vec<u8>, Mp4Error> {
    let mut payload = try_copy_slice(mdhd_payload)?;
    let version = *payload
        .first()
        .ok_or(Mp4Error::MalformedBox("empty mdhd"))?;
    match version {
        0 => {
            let d = u32::try_from(new_track_duration).unwrap_or(u32::MAX);
            let slot = payload
                .get_mut(16..20)
                .ok_or(Mp4Error::MalformedBox("truncated mdhd v0"))?;
            slot.copy_from_slice(&d.to_be_bytes());
        }
        1 => {
            let slot = payload
                .get_mut(24..32)
                .ok_or(Mp4Error::MalformedBox("truncated mdhd v1"))?;
            slot.copy_from_slice(&new_track_duration.to_be_bytes());
        }
        _ => return Err(Mp4Error::MalformedBox("unsupported mdhd version")),
    }
    build_box(*b"mdhd", &payload)
}

#[allow(clippy::too_many_lines)]
fn parse_trak(trak_payload: &[u8], base_off: usize) -> Result<ParsedTrack<'_>, Mp4Error> {
    let children = iter_boxes(trak_payload, base_off)?;
    let mut tkhd_payload = None;
    let mut mdia_span = None;
    let mut other_trak_children = Vec::new();
    for ch in children {
        match &ch.kind {
            b"tkhd" => {
                if tkhd_payload.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate tkhd box"));
                }
                tkhd_payload = Some(ch.payload);
            }
            b"mdia" => {
                if mdia_span.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate mdia box"));
                }
                mdia_span = Some(ch);
            }
            b"edts" => {
                return Err(Mp4Error::MalformedBox(
                    "edit lists (edts) are unsupported for MP4 pseudo-streaming",
                ));
            }
            _ => try_push(&mut other_trak_children, ch.raw)?,
        }
    }
    let tkhd_payload = tkhd_payload.ok_or(Mp4Error::MissingRequiredBox("tkhd"))?;
    let mdia = mdia_span.ok_or(Mp4Error::MissingRequiredBox("mdia"))?;

    let mut mdhd_span = None;
    let mut minf_span = None;
    let mut is_video_handler = false;
    let mut other_mdia_children = Vec::new();
    for ch in iter_boxes(mdia.payload, mdia.payload_offset)? {
        match &ch.kind {
            b"mdhd" => {
                if mdhd_span.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate mdhd box"));
                }
                mdhd_span = Some(ch);
            }
            b"minf" => {
                if minf_span.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate minf box"));
                }
                minf_span = Some(ch);
            }
            b"hdlr" => {
                if ch.payload.get(8..12) == Some(b"vide") {
                    is_video_handler = true;
                }
                try_push(&mut other_mdia_children, ch.raw)?;
            }
            _ => try_push(&mut other_mdia_children, ch.raw)?,
        }
    }
    let mdhd = mdhd_span.ok_or(Mp4Error::MissingRequiredBox("mdhd"))?;
    let minf = minf_span.ok_or(Mp4Error::MissingRequiredBox("minf"))?;
    let mdhd_timescale = parse_mdhd_timescale(mdhd.payload)?;

    let mut stbl_span = None;
    let mut other_minf_children = Vec::new();
    for ch in iter_boxes(minf.payload, minf.payload_offset)? {
        if &ch.kind == b"stbl" {
            if stbl_span.is_some() {
                return Err(Mp4Error::MalformedBox("duplicate stbl box"));
            }
            stbl_span = Some(ch);
        } else {
            try_push(&mut other_minf_children, ch.raw)?;
        }
    }
    let stbl = stbl_span.ok_or(Mp4Error::MissingRequiredBox("stbl"))?;

    let mut stsd_span = None;
    let mut stts_payload = None;
    let mut stss_payload = None;
    let mut ctts_payload = None;
    let mut stsc_payload = None;
    let mut stsz_payload = None;
    let mut stco_payload = None;
    let mut co64_payload = None;

    for ch in iter_boxes(stbl.payload, stbl.payload_offset)? {
        match &ch.kind {
            b"stsd" => {
                if stsd_span.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate stsd box"));
                }
                stsd_span = Some(ch);
            }
            b"stts" => {
                if stts_payload.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate stts box"));
                }
                stts_payload = Some(ch.payload);
            }
            b"stss" => {
                if stss_payload.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate stss box"));
                }
                stss_payload = Some(ch.payload);
            }
            b"ctts" => {
                if ctts_payload.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate ctts box"));
                }
                ctts_payload = Some(ch.payload);
            }
            b"stsc" => {
                if stsc_payload.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate stsc box"));
                }
                stsc_payload = Some(ch.payload);
            }
            b"stsz" => {
                if stsz_payload.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate stsz box"));
                }
                stsz_payload = Some(ch.payload);
            }
            b"stco" => {
                if stco_payload.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate stco box"));
                }
                stco_payload = Some(ch.payload);
            }
            b"co64" => {
                if co64_payload.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate co64 box"));
                }
                co64_payload = Some(ch.payload);
            }
            _ => {}
        }
    }
    // M18: Reject ambiguous tracks containing BOTH `stco` and `co64`.
    if stco_payload.is_some() && co64_payload.is_some() {
        return Err(Mp4Error::MalformedBox("both stco and co64 present in stbl"));
    }

    let stsd = stsd_span.ok_or(Mp4Error::MissingRequiredBox("stsd"))?;
    let stsd_raw = stsd.raw;
    let stsd_entry_count = read_u32(stsd.payload, 4)?;
    let stsd_entry_count_usize = usize::try_from(stsd_entry_count)
        .map_err(|_| Mp4Error::MalformedBox("stsd entry_count overflow"))?;
    if stsd_entry_count == 0 {
        return Err(Mp4Error::MalformedBox("stsd entry_count is zero"));
    }
    // M4: Parse actual `SampleEntry` boxes inside `stsd` and verify both exact count and minimum
    // ISO BMFF `SampleEntry` payload size (6B reserved + 2B data_reference_index = 8B, covering
    // BOTH standard 8B and extended 64-bit 16B box headers!).
    let stsd_children_slice = stsd
        .payload
        .get(8..)
        .ok_or(Mp4Error::MalformedBox("truncated stsd payload"))?;
    let stsd_entries = iter_boxes(stsd_children_slice, stsd.payload_offset.saturating_add(8))?;
    if stsd_entries.len() != stsd_entry_count_usize
        || stsd_entries.iter().any(|e| e.payload.len() < 8)
    {
        return Err(Mp4Error::MalformedBox(
            "stsd sample entry count or structure mismatch",
        ));
    }
    let stts = stts_payload.ok_or(Mp4Error::MissingRequiredBox("stts"))?;
    let stsc = stsc_payload.ok_or(Mp4Error::MissingRequiredBox("stsc"))?;
    let stsz = stsz_payload.ok_or(Mp4Error::MissingRequiredBox("stsz"))?;

    // Parse sample sizes (`stsz`) after validating table byte bounds.
    let default_sample_size = read_u32(stsz, 4)?;
    let sample_count =
        usize::try_from(read_u32(stsz, 8)?).map_err(|_| Mp4Error::MalformedBox("stsz count"))?;
    if sample_count == 0 || sample_count > MAX_MP4_TOTAL_SAMPLES {
        return Err(Mp4Error::MalformedBox("invalid sample count"));
    }
    if default_sample_size == 0 {
        let needed = sample_count
            .checked_mul(4)
            .and_then(|v| v.checked_add(12))
            .ok_or(Mp4Error::MalformedBox("stsz size overflow"))?;
        if stsz.len() < needed {
            return Err(Mp4Error::MalformedBox("truncated stsz table"));
        }
    }
    let mut sizes = try_alloc_vec(sample_count)?;
    if default_sample_size > 0 {
        sizes.resize(sample_count, default_sample_size);
    } else {
        for i in 0..sample_count {
            sizes.push(read_u32(stsz, 12 + i * 4)?);
        }
    }

    // Parse decoding durations (`stts`) after validating table byte bounds.
    let stts_count = usize::try_from(read_u32(stts, 4)?)
        .map_err(|_| Mp4Error::MalformedBox("stts count overflow"))?;
    let stts_needed = stts_count
        .checked_mul(8)
        .and_then(|v| v.checked_add(8))
        .ok_or(Mp4Error::MalformedBox("stts size overflow"))?;
    if stts.len() < stts_needed {
        return Err(Mp4Error::MalformedBox("truncated stts table"));
    }
    let mut durations = try_alloc_vec(sample_count)?;
    for i in 0..stts_count {
        let cnt = usize::try_from(read_u32(stts, 8 + i * 8)?).unwrap_or(usize::MAX);
        let delta = read_u32(stts, 12 + i * 8)?;
        if durations.len().saturating_add(cnt) > sample_count {
            return Err(Mp4Error::MalformedBox("stts exceeds sample count"));
        }
        durations.resize(durations.len() + cnt, delta);
    }
    if durations.len() != sample_count {
        return Err(Mp4Error::MalformedBox("stts length mismatch"));
    }

    // Parse optional composition offsets (`ctts`), preserving version (0 unsigned / 1 signed).
    let mut ctts_vals = Vec::new();
    let mut ctts_version = 0u8;
    if let Some(ctts) = ctts_payload {
        ctts_version = *ctts.first().ok_or(Mp4Error::MalformedBox("empty ctts"))?;
        if ctts_version > 1 {
            return Err(Mp4Error::MalformedBox("unsupported ctts version"));
        }
        let ctts_count = usize::try_from(read_u32(ctts, 4)?)
            .map_err(|_| Mp4Error::MalformedBox("ctts count overflow"))?;
        let ctts_needed = ctts_count
            .checked_mul(8)
            .and_then(|v| v.checked_add(8))
            .ok_or(Mp4Error::MalformedBox("ctts size overflow"))?;
        if ctts.len() < ctts_needed {
            return Err(Mp4Error::MalformedBox("truncated ctts table"));
        }
        ctts_vals = try_alloc_vec(sample_count)?;
        for i in 0..ctts_count {
            let cnt = usize::try_from(read_u32(ctts, 8 + i * 8)?).unwrap_or(usize::MAX);
            let off = read_u32(ctts, 12 + i * 8)?;
            if ctts_vals.len().saturating_add(cnt) > sample_count {
                return Err(Mp4Error::MalformedBox("ctts exceeds sample count"));
            }
            ctts_vals.resize(ctts_vals.len() + cnt, off);
        }
        if ctts_vals.len() != sample_count {
            return Err(Mp4Error::MalformedBox("ctts length mismatch"));
        }
    }

    // Parse optional sync/keyframe sample indices (`stss`, 1-indexed).
    let mut sync_flags = try_alloc_vec(sample_count)?;
    sync_flags.resize(sample_count, stss_payload.is_none());
    if let Some(stss) = stss_payload {
        let stss_count = usize::try_from(read_u32(stss, 4)?)
            .map_err(|_| Mp4Error::MalformedBox("stss count overflow"))?;
        let stss_needed = stss_count
            .checked_mul(4)
            .and_then(|v| v.checked_add(8))
            .ok_or(Mp4Error::MalformedBox("stss size overflow"))?;
        if stss.len() < stss_needed {
            return Err(Mp4Error::MalformedBox("truncated stss table"));
        }
        for i in 0..stss_count {
            let sample_num = usize::try_from(read_u32(stss, 8 + i * 4)?).unwrap_or(0);
            // M18: Reject out-of-range sync sample indices instead of silently ignoring them!
            if sample_num < 1 || sample_num > sample_count {
                return Err(Mp4Error::MalformedBox("stss sample number out of range"));
            }
            sync_flags[sample_num - 1] = true;
        }
    }

    // Parse chunk offsets (`stco` or `co64`) strictly validating byte bounds BEFORE reservation (H11).
    let chunk_offsets: Vec<u64> = if let Some(stco) = stco_payload {
        let n = usize::try_from(read_u32(stco, 4)?)
            .map_err(|_| Mp4Error::MalformedBox("stco count overflow"))?;
        if n == 0 || n > MAX_MP4_TOTAL_SAMPLES {
            return Err(Mp4Error::MalformedBox("invalid stco chunk count"));
        }
        let needed = n
            .checked_mul(4)
            .and_then(|v| v.checked_add(8))
            .ok_or(Mp4Error::MalformedBox("stco size overflow"))?;
        if stco.len() < needed {
            return Err(Mp4Error::MalformedBox("truncated stco table"));
        }
        let mut offs = try_alloc_vec(n)?;
        for i in 0..n {
            offs.push(u64::from(read_u32(stco, 8 + i * 4)?));
        }
        offs
    } else if let Some(co64) = co64_payload {
        let n = usize::try_from(read_u32(co64, 4)?)
            .map_err(|_| Mp4Error::MalformedBox("co64 count overflow"))?;
        if n == 0 || n > MAX_MP4_TOTAL_SAMPLES {
            return Err(Mp4Error::MalformedBox("invalid co64 chunk count"));
        }
        let needed = n
            .checked_mul(8)
            .and_then(|v| v.checked_add(8))
            .ok_or(Mp4Error::MalformedBox("co64 size overflow"))?;
        if co64.len() < needed {
            return Err(Mp4Error::MalformedBox("truncated co64 table"));
        }
        let mut offs = try_alloc_vec(n)?;
        for i in 0..n {
            offs.push(read_u64(co64, 8 + i * 8)?);
        }
        offs
    } else {
        return Err(Mp4Error::MissingRequiredBox("stco/co64"));
    };

    // Expand `stsc` (sample-to-chunk) strictly validating byte bounds, ascending `first_chunk`,
    // and preserving `sample_description_index` (H11, M4).
    let total_chunks = chunk_offsets.len();
    let stsc_count = usize::try_from(read_u32(stsc, 4)?)
        .map_err(|_| Mp4Error::MalformedBox("stsc count overflow"))?;
    if stsc_count == 0 || stsc_count > total_chunks {
        return Err(Mp4Error::MalformedBox("invalid stsc count"));
    }
    let stsc_needed = stsc_count
        .checked_mul(12)
        .and_then(|v| v.checked_add(8))
        .ok_or(Mp4Error::MalformedBox("stsc size overflow"))?;
    if stsc.len() < stsc_needed {
        return Err(Mp4Error::MalformedBox("truncated stsc table"));
    }
    let mut stsc_entries = try_alloc_vec(stsc_count)?;
    let mut prev_first_chunk = 0usize;
    for i in 0..stsc_count {
        let first_chunk = usize::try_from(read_u32(stsc, 8 + i * 12)?).unwrap_or(0);
        let spc = usize::try_from(read_u32(stsc, 12 + i * 12)?).unwrap_or(0);
        let sdi = read_u32(stsc, 16 + i * 12)?;
        if first_chunk == 0
            || first_chunk > total_chunks
            || first_chunk <= prev_first_chunk
            || (i == 0 && first_chunk != 1)
            || spc == 0
            || sdi == 0
            || sdi > stsd_entry_count
        {
            return Err(Mp4Error::MalformedBox(
                "invalid stsc entry ordering or values",
            ));
        }
        prev_first_chunk = first_chunk;
        stsc_entries.push((first_chunk, spc, sdi));
    }

    // M4: Verify exact `stsc` total sample coverage against `sample_count` (never silently
    // truncate excess chunk-to-sample mappings!).
    let mut total_stsc_mapped = 0usize;
    for (ei, &(first_chunk, spc, _)) in stsc_entries.iter().enumerate() {
        let next_first = stsc_entries
            .get(ei + 1)
            .map_or(total_chunks + 1, |&(fc, _, _)| fc);
        let chunks_in_run = next_first.saturating_sub(first_chunk);
        let run_samples = chunks_in_run
            .checked_mul(spc)
            .ok_or(Mp4Error::MalformedBox("stsc sample mapping overflow"))?;
        total_stsc_mapped = total_stsc_mapped
            .checked_add(run_samples)
            .ok_or(Mp4Error::MalformedBox("stsc total sample mapping overflow"))?;
    }
    if total_stsc_mapped != sample_count {
        return Err(Mp4Error::MalformedBox(
            "stsc sample count does not match stsz sample count",
        ));
    }

    let mut sample_offsets = try_alloc_vec(sample_count)?;
    let mut sample_descs = try_alloc_vec(sample_count)?;
    for (ei, &(first_chunk, spc, sdi)) in stsc_entries.iter().enumerate() {
        let next_first = stsc_entries
            .get(ei + 1)
            .map_or(total_chunks + 1, |&(fc, _, _)| fc);
        for chunk_1 in first_chunk..next_first {
            let mut off = chunk_offsets[chunk_1 - 1];
            for _ in 0..spc {
                let sidx = sample_offsets.len();
                sample_offsets.push(off);
                sample_descs.push(sdi);
                off = off
                    .checked_add(u64::from(sizes[sidx]))
                    .ok_or(Mp4Error::MalformedBox("sample offset overflow"))?;
            }
        }
    }

    let mut samples = try_alloc_vec(sample_count)?;
    let mut dts = 0u64;
    for i in 0..sample_count {
        samples.push(SampleRecord {
            dts,
            duration: durations[i],
            size: sizes[i],
            file_offset: sample_offsets[i],
            is_sync: sync_flags[i],
            ctts_offset: ctts_vals.get(i).copied(),
            sample_desc_idx: sample_descs[i],
        });
        dts = dts.saturating_add(u64::from(durations[i]));
    }

    Ok(ParsedTrack {
        tkhd_payload,
        mdhd_payload: mdhd.payload,
        mdhd_timescale,
        is_video_handler,
        stsd_raw,
        other_trak_children,
        other_mdia_children,
        other_minf_children,
        has_stss: stss_payload.is_some(),
        has_ctts: ctts_payload.is_some(),
        ctts_version,
        samples,
    })
}

#[allow(clippy::too_many_lines)]
fn build_trimmed_stbl_tail(
    track: &ParsedTrack<'_>,
    trimmed: &[SampleRecord],
    new_offsets: &[u64],
) -> Result<Vec<u8>, Mp4Error> {
    // A8: Never copy `track.stsd_raw` into an intermediate `stbl_payload` buffer (which could
    // double a 40 MiB `stsd` box to 80 MiB when appending `stts`/`stsc`/`stsz`/`stco`!). Build
    // ONLY the compact trailing sample-table boxes and stream `track.stsd_raw` directly from
    // `data` into `result` in one pass!
    let mut stbl_tail = Vec::new();

    // 1. Run-length encoded `stts`.
    let mut stts_runs: Vec<(u32, u32)> = Vec::new();
    for s in trimmed {
        if let Some(last) = stts_runs.last_mut()
            && last.1 == s.duration
        {
            last.0 = last.0.saturating_add(1);
        } else {
            try_push(&mut stts_runs, (1, s.duration))?;
        }
    }
    let mut stts_body = try_alloc_vec(8usize.saturating_add(stts_runs.len().saturating_mul(8)))?;
    stts_body.extend_from_slice(&0u32.to_be_bytes());
    let stts_cnt = u32::try_from(stts_runs.len()).unwrap_or(0);
    stts_body.extend_from_slice(&stts_cnt.to_be_bytes());
    for (cnt, delta) in stts_runs {
        stts_body.extend_from_slice(&cnt.to_be_bytes());
        stts_body.extend_from_slice(&delta.to_be_bytes());
    }
    try_extend_slice(&mut stbl_tail, &build_box(*b"stts", &stts_body)?)?;

    // 2. Optional `stss` (1-indexed sync samples).
    if track.has_stss {
        let mut syncs: Vec<u32> = Vec::new();
        for (i, s) in trimmed.iter().enumerate() {
            if s.is_sync {
                try_push(&mut syncs, u32::try_from(i + 1).unwrap_or(1))?;
            }
        }
        let mut stss_body = try_alloc_vec(8usize.saturating_add(syncs.len().saturating_mul(4)))?;
        stss_body.extend_from_slice(&0u32.to_be_bytes());
        stss_body.extend_from_slice(&u32::try_from(syncs.len()).unwrap_or(0).to_be_bytes());
        for idx in syncs {
            stss_body.extend_from_slice(&idx.to_be_bytes());
        }
        try_extend_slice(&mut stbl_tail, &build_box(*b"stss", &stss_body)?)?;
    }

    // 3. Optional `ctts` (preserving original version 0/1 for signed negative offsets, M4).
    if track.has_ctts {
        let mut ctts_runs: Vec<(u32, u32)> = Vec::new();
        for s in trimmed {
            let off = s.ctts_offset.unwrap_or(0);
            if let Some(last) = ctts_runs.last_mut()
                && last.1 == off
            {
                last.0 = last.0.saturating_add(1);
            } else {
                try_push(&mut ctts_runs, (1, off))?;
            }
        }
        let mut ctts_body =
            try_alloc_vec(8usize.saturating_add(ctts_runs.len().saturating_mul(8)))?;
        ctts_body.extend_from_slice(&[track.ctts_version, 0, 0, 0]);
        ctts_body.extend_from_slice(&u32::try_from(ctts_runs.len()).unwrap_or(0).to_be_bytes());
        for (cnt, off) in ctts_runs {
            ctts_body.extend_from_slice(&cnt.to_be_bytes());
            ctts_body.extend_from_slice(&off.to_be_bytes());
        }
        try_extend_slice(&mut stbl_tail, &build_box(*b"ctts", &ctts_body)?)?;
    }

    // 4. Compact `stsc` & `stco`/`co64`: because all kept samples for a track are packed
    //    contiguously in `mdat`, coalesce consecutive samples sharing `sample_desc_idx` into a
    //    single chunk! This avoids O(N) chunk-offset expansion for many small samples (M19).
    let mut chunks: Vec<(u64, u32, u32)> = Vec::new(); // (chunk_offset, samples_in_chunk, sdi)
    for (s, &off) in trimmed.iter().zip(new_offsets.iter()) {
        if let Some(last) = chunks.last_mut()
            && last.2 == s.sample_desc_idx
            && last.1 < u32::MAX
        {
            last.1 = last.1.saturating_add(1);
        } else {
            try_push(&mut chunks, (off, 1, s.sample_desc_idx))?;
        }
    }
    let mut stsc_runs: Vec<(u32, u32, u32)> = Vec::new(); // (first_chunk_1based, spc, sdi)
    for (cidx, &(_, spc, sdi)) in chunks.iter().enumerate() {
        let chunk_num = u32::try_from(cidx + 1).unwrap_or(u32::MAX);
        if stsc_runs
            .last()
            .is_none_or(|&(_, p_spc, p_sdi)| p_spc != spc || p_sdi != sdi)
        {
            try_push(&mut stsc_runs, (chunk_num, spc, sdi))?;
        }
    }
    let mut stsc_body = try_alloc_vec(8usize.saturating_add(stsc_runs.len().saturating_mul(12)))?;
    stsc_body.extend_from_slice(&0u32.to_be_bytes());
    stsc_body.extend_from_slice(&u32::try_from(stsc_runs.len()).unwrap_or(0).to_be_bytes());
    for (first_chunk, spc, sdi) in stsc_runs {
        stsc_body.extend_from_slice(&first_chunk.to_be_bytes());
        stsc_body.extend_from_slice(&spc.to_be_bytes());
        stsc_body.extend_from_slice(&sdi.to_be_bytes());
    }
    try_extend_slice(&mut stbl_tail, &build_box(*b"stsc", &stsc_body)?)?;

    // 5. Compact `stsz`: emit 12-byte fixed-size `stsz` when all samples share the same nonzero
    //    size (preventing 4x-9x amplification on many tiny samples; M19).
    let uniform_size = trimmed
        .first()
        .map(|s| s.size)
        .filter(|&sz| sz > 0 && trimmed.iter().all(|s| s.size == sz));
    let stsz_body = if let Some(usz) = uniform_size {
        let mut b = try_alloc_vec(12)?;
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&usz.to_be_bytes());
        b.extend_from_slice(&u32::try_from(trimmed.len()).unwrap_or(0).to_be_bytes());
        b
    } else {
        let mut b = try_alloc_vec(12usize.saturating_add(trimmed.len().saturating_mul(4)))?;
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes()); // variable sample size
        b.extend_from_slice(&u32::try_from(trimmed.len()).unwrap_or(0).to_be_bytes());
        for s in trimmed {
            b.extend_from_slice(&s.size.to_be_bytes());
        }
        b
    };
    try_extend_slice(&mut stbl_tail, &build_box(*b"stsz", &stsz_body)?)?;

    // 6. `stco` (or `co64` if any chunk offset exceeds u32::MAX).
    let needs_co64 = chunks.iter().any(|&(o, _, _)| o > u64::from(u32::MAX));
    if needs_co64 {
        let mut co64_body = try_alloc_vec(8usize.saturating_add(chunks.len().saturating_mul(8)))?;
        co64_body.extend_from_slice(&0u32.to_be_bytes());
        co64_body.extend_from_slice(&u32::try_from(chunks.len()).unwrap_or(0).to_be_bytes());
        for &(o, _, _) in &chunks {
            co64_body.extend_from_slice(&o.to_be_bytes());
        }
        try_extend_slice(&mut stbl_tail, &build_box(*b"co64", &co64_body)?)?;
    } else {
        let mut stco_body = try_alloc_vec(8usize.saturating_add(chunks.len().saturating_mul(4)))?;
        stco_body.extend_from_slice(&0u32.to_be_bytes());
        stco_body.extend_from_slice(&u32::try_from(chunks.len()).unwrap_or(0).to_be_bytes());
        for &(o, _, _) in &chunks {
            stco_body.extend_from_slice(&u32::try_from(o).unwrap_or(0).to_be_bytes());
        }
        try_extend_slice(&mut stbl_tail, &build_box(*b"stco", &stco_body)?)?;
    }

    Ok(stbl_tail)
}

/// Trims an ISO BMFF MP4 buffer to `[start_secs, end_secs]`, snapping `start_secs` to the
/// nearest preceding video keyframe (`stss`), rebuilding `moov` with updated durations and
/// recalculated `stco`/`co64` chunk offsets, and emitting only the required `mdat` bytes.
#[allow(clippy::too_many_lines)]
pub fn trim_mp4_by_time(
    data: &[u8],
    start_secs: Option<f64>,
    end_secs: Option<f64>,
) -> Result<Vec<u8>, Mp4Error> {
    let start_s = start_secs.unwrap_or(0.0);
    if !start_s.is_finite() || start_s < 0.0 {
        return Err(Mp4Error::EmptyTimeRange);
    }
    if let Some(end_s) = end_secs
        && (!end_s.is_finite() || end_s <= start_s)
    {
        return Err(Mp4Error::EmptyTimeRange);
    }

    let top_boxes = iter_boxes(data, 0)?;
    let mut ftyp_raw: Option<&[u8]> = None;
    let mut moov_span: Option<BoxSpan<'_>> = None;
    let mut mdat_spans: Vec<(usize, usize)> = Vec::new();
    let mut total_mdat_bytes = 0usize;
    for b in top_boxes {
        match &b.kind {
            b"ftyp" => {
                if ftyp_raw.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate ftyp box"));
                }
                ftyp_raw = Some(b.raw);
            }
            b"moov" => {
                if moov_span.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate moov box"));
                }
                moov_span = Some(b);
            }
            b"mdat" => {
                let end = b
                    .payload_offset
                    .checked_add(b.payload.len())
                    .ok_or(Mp4Error::MalformedBox("mdat span overflow"))?;
                try_push(&mut mdat_spans, (b.payload_offset, end))?;
                total_mdat_bytes = total_mdat_bytes.saturating_add(b.payload.len());
            }
            _ => {}
        }
    }
    let moov = moov_span.ok_or(Mp4Error::MissingRequiredBox("moov"))?;
    if mdat_spans.is_empty() {
        return Err(Mp4Error::MissingRequiredBox("mdat"));
    }
    // H11: Sort `mdat_spans` so per-sample containment verification runs in O(log M) via binary
    // search instead of O(samples * mdats).
    mdat_spans.sort_unstable_by_key(|&(start, _)| start);

    let mut mvhd_payload: Option<&[u8]> = None;
    let mut tracks: Vec<ParsedTrack<'_>> = Vec::new();
    let mut total_samples_all_tracks = 0usize;
    let mut other_moov_children: Vec<&[u8]> = Vec::new();
    for ch in iter_boxes(moov.payload, moov.payload_offset)? {
        match &ch.kind {
            b"mvhd" => {
                if mvhd_payload.is_some() {
                    return Err(Mp4Error::MalformedBox("duplicate mvhd box"));
                }
                mvhd_payload = Some(ch.payload);
            }
            b"trak" => {
                if tracks.len() >= MAX_MP4_TRACKS {
                    return Err(Mp4Error::MalformedBox("excessive track count"));
                }
                let tr = parse_trak(ch.payload, ch.payload_offset)?;
                total_samples_all_tracks =
                    total_samples_all_tracks.saturating_add(tr.samples.len());
                if total_samples_all_tracks > MAX_MP4_TOTAL_SAMPLES {
                    return Err(Mp4Error::MalformedBox(
                        "total sample count across tracks exceeds limit",
                    ));
                }
                try_push(&mut tracks, tr)?;
            }
            _ => try_push(&mut other_moov_children, ch.raw)?,
        }
    }
    let mvhd_payload = mvhd_payload.ok_or(Mp4Error::MissingRequiredBox("mvhd"))?;
    let movie_timescale = parse_mvhd_timescale(mvhd_payload)?;
    if tracks.is_empty() {
        return Err(Mp4Error::MissingRequiredBox("trak"));
    }

    // M18: Reject multi-video-track MP4 containers so seeking never leaves secondary video tracks
    // starting on undecodable non-keyframe deltas.
    let video_track_count = tracks.iter().filter(|t| t.is_video_handler).count();
    if video_track_count > 1 {
        return Err(Mp4Error::MalformedBox(
            "multiple video tracks unsupported for MP4 time seek",
        ));
    }

    // Align start time to the video track's (`hdlr == "vide"`, falling back to first track with
    // `stss`) keyframe at or before `start_secs`, so audio and video remain lip-synced after seek.
    // M18: Capture BOTH `(vid_track_idx, chosen_sample_idx, chosen_dts)` so the video track slices
    // strictly from `chosen_sample_idx` (never pulling in a zero-duration preceding non-sync sample
    // that shares the same DTS!).
    let video_track_idx = tracks
        .iter()
        .position(|t| t.is_video_handler && t.has_stss)
        .or_else(|| tracks.iter().position(|t| t.has_stss));
    let (aligned_start_secs, chosen_video_start_idx) = if let Some(vid_idx) = video_track_idx {
        let vid = &tracks[vid_idx];
        let total_ticks: u64 = vid
            .samples
            .last()
            .map_or(0, |s| s.dts.saturating_add(u64::from(s.duration)));
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let target_ticks = (start_s * f64::from(vid.mdhd_timescale)) as u64;
        if target_ticks >= total_ticks {
            return Err(Mp4Error::EmptyTimeRange);
        }
        // M18: Require an explicit valid sync sample at or before `target_ticks` (never silently
        // fall back to `chosen_dts = 0` when `stss` has no valid keyframe <= target!).
        let mut chosen: Option<(usize, u64)> = None;
        for (sample_idx, s) in vid.samples.iter().enumerate() {
            if s.dts <= target_ticks && s.is_sync {
                chosen = Some((sample_idx, s.dts));
            }
            if s.dts > target_ticks {
                break;
            }
        }
        let (chosen_idx, chosen_dts) = chosen.ok_or(Mp4Error::MalformedBox(
            "no valid sync sample at or before requested start",
        ))?;
        #[allow(clippy::cast_precision_loss)]
        let secs = (chosen_dts as f64) / f64::from(vid.mdhd_timescale);
        (secs, Some((vid_idx, chosen_idx)))
    } else {
        (start_s, None)
    };

    // Slice sample records for every track and compute relative `mdat` payload offsets WITHOUT
    // allocating intermediate `mdat_payload` or `mdat_box` copies (M8), while enforcing O(log M)
    // `mdat` span containment, disjoint non-overlapping sample byte ranges, and non-amplifying
    // total output size (H11, M19).
    let mut trimmed_tracks: Vec<(Vec<SampleRecord>, Vec<u64>, u64, u64)> =
        try_alloc_vec(tracks.len())?;
    let mut mdat_payload_len: usize = 0;
    let mut used_sample_spans: Vec<(usize, usize)> = Vec::new();
    let mut max_movie_duration = 0u64;

    for (track_idx, track) in tracks.iter().enumerate() {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let start_ticks = (aligned_start_secs * f64::from(track.mdhd_timescale)) as u64;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let end_ticks = end_secs.map(|e| (e * f64::from(track.mdhd_timescale)) as u64);
        let exact_start_sample_idx = chosen_video_start_idx
            .filter(|&(vid_idx, _)| vid_idx == track_idx)
            .map(|(_, s_idx)| s_idx);

        let mut kept = Vec::new();
        let mut rel_offsets = Vec::new();
        let mut track_dur = 0u64;

        for (sample_idx, s) in track.samples.iter().enumerate() {
            if let Some(min_idx) = exact_start_sample_idx {
                if sample_idx < min_idx {
                    continue;
                }
            } else if s.dts < start_ticks {
                continue;
            }
            if let Some(et) = end_ticks
                && s.dts >= et
            {
                break;
            }
            let src_start = usize::try_from(s.file_offset)
                .map_err(|_| Mp4Error::MalformedBox("sample offset out of range"))?;
            let src_len = usize::try_from(s.size)
                .map_err(|_| Mp4Error::MalformedBox("sample size out of range"))?;
            let src_end = src_start
                .checked_add(src_len)
                .ok_or(Mp4Error::MalformedBox("sample end overflow"))?;
            let pos = mdat_spans.partition_point(|&(m_start, _)| m_start <= src_start);
            let inside_mdat = pos > 0 && {
                let (m_start, m_end) = mdat_spans[pos - 1];
                src_start >= m_start && src_end <= m_end
            };
            if !inside_mdat {
                return Err(Mp4Error::MalformedBox("sample offset outside mdat payload"));
            }
            let next_mdat_len = mdat_payload_len
                .checked_add(src_len)
                .ok_or(Mp4Error::MalformedBox("trimmed mdat length overflow"))?;
            if next_mdat_len > total_mdat_bytes {
                return Err(Mp4Error::MalformedBox(
                    "overlapping sample offsets exceed source mdat size",
                ));
            }
            if data.get(src_start..src_end).is_none() {
                return Err(Mp4Error::MalformedBox("sample bytes out of bounds"));
            }
            if src_len > 0 {
                try_push(&mut used_sample_spans, (src_start, src_end))?;
            }
            try_push(&mut rel_offsets, mdat_payload_len as u64)?;
            mdat_payload_len = next_mdat_len;
            try_push(&mut kept, s.clone())?;
            track_dur = track_dur.saturating_add(u64::from(s.duration));
        }
        if kept.is_empty() {
            return Err(Mp4Error::EmptyTimeRange);
        }
        // M18: Explicitly re-verify that the trimmed video track starts on a real sync sample!
        if exact_start_sample_idx.is_some() && !kept[0].is_sync {
            return Err(Mp4Error::MalformedBox(
                "trimmed video track does not start on sync sample",
            ));
        }
        let track_movie_dur = track_dur
            .saturating_mul(u64::from(movie_timescale))
            .saturating_div(u64::from(track.mdhd_timescale).max(1));
        max_movie_duration = max_movie_duration.max(track_movie_dur);
        try_push(
            &mut trimmed_tracks,
            (kept, rel_offsets, track_dur, track_movie_dur),
        )?;
    }

    // H11: Reject ANY overlapping sample byte intervals across tracks (even when total bytes
    // remain below `total_mdat_bytes`).
    used_sample_spans.sort_unstable_by_key(|&(s, e)| (s, e));
    for pair in used_sample_spans.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(Mp4Error::MalformedBox(
                "overlapping sample byte intervals in mdat",
            ));
        }
    }
    drop(used_sample_spans);

    // R13: Zero-copy container layout calculation + single-pass direct output assembly!
    // Never allocates intermediate `minf_body`/`minf_box`/`mdia_body`/`mdia_box`/`trak_body`/
    // `moov_body` copies of large `other_*_children` (e.g. a 24 MiB `free` box inside `minf`),
    // keeping simultaneous large allocations strictly bounded to `data` + `result` (~2x input)!
    #[allow(clippy::items_after_statements)]
    fn box_encoded_len(payload_len: usize) -> Result<usize, Mp4Error> {
        if payload_len.saturating_add(8) > (u32::MAX as usize) {
            payload_len
                .checked_add(16)
                .ok_or(Mp4Error::MalformedBox("64-bit box size overflow"))
        } else {
            payload_len
                .checked_add(8)
                .ok_or(Mp4Error::MalformedBox("box size overflow"))
        }
    }
    #[allow(clippy::items_after_statements)]
    fn push_box_header(
        out: &mut Vec<u8>,
        kind: [u8; 4],
        payload_len: usize,
    ) -> Result<(), Mp4Error> {
        let total = box_encoded_len(payload_len)?;
        if payload_len.saturating_add(8) > (u32::MAX as usize) {
            out.extend_from_slice(&1u32.to_be_bytes());
            out.extend_from_slice(&kind);
            out.extend_from_slice(&(total as u64).to_be_bytes());
        } else {
            let size32 =
                u32::try_from(total).map_err(|_| Mp4Error::MalformedBox("box size overflow"))?;
            out.extend_from_slice(&size32.to_be_bytes());
            out.extend_from_slice(&kind);
        }
        Ok(())
    }
    #[allow(clippy::items_after_statements)]
    struct PreparedTrackMoov {
        tkhd: Vec<u8>,
        mdhd: Vec<u8>,
        stbl_tail: Vec<u8>,
        stbl_payload_len: usize,
        minf_payload_len: usize,
        mdia_payload_len: usize,
        trak_payload_len: usize,
    }
    #[allow(clippy::items_after_statements)]
    struct PreparedMoovLayout {
        mvhd: Vec<u8>,
        tracks: Vec<PreparedTrackMoov>,
        moov_payload_len: usize,
        moov_total_len: usize,
    }

    let prepare_moov_layout = |mdat_data_base: u64| -> Result<PreparedMoovLayout, Mp4Error> {
        let mvhd = patch_mvhd_duration(mvhd_payload, max_movie_duration)?;
        let mut moov_payload_len = mvhd.len();
        let mut prep_tracks: Vec<PreparedTrackMoov> = try_alloc_vec(tracks.len())?;

        for (track, (kept, rel_offsets, track_dur, track_movie_dur)) in
            tracks.iter().zip(&trimmed_tracks)
        {
            let mut abs_offsets = try_alloc_vec(rel_offsets.len())?;
            for &r in rel_offsets {
                abs_offsets.push(mdat_data_base.saturating_add(r));
            }
            let stbl_tail = build_trimmed_stbl_tail(track, kept, &abs_offsets)?;
            let stbl_payload_len = track
                .stsd_raw
                .len()
                .checked_add(stbl_tail.len())
                .ok_or(Mp4Error::MalformedBox("stbl size overflow"))?;
            let stbl_total_len = box_encoded_len(stbl_payload_len)?;
            let mut minf_payload_len = stbl_total_len;
            for other in &track.other_minf_children {
                minf_payload_len = minf_payload_len
                    .checked_add(other.len())
                    .ok_or(Mp4Error::MalformedBox("minf size overflow"))?;
            }
            let minf_total_len = box_encoded_len(minf_payload_len)?;

            let mdhd = patch_mdhd_duration(track.mdhd_payload, *track_dur)?;
            let mut mdia_payload_len = mdhd
                .len()
                .checked_add(minf_total_len)
                .ok_or(Mp4Error::MalformedBox("mdia size overflow"))?;
            for other in &track.other_mdia_children {
                mdia_payload_len = mdia_payload_len
                    .checked_add(other.len())
                    .ok_or(Mp4Error::MalformedBox("mdia size overflow"))?;
            }
            let mdia_total_len = box_encoded_len(mdia_payload_len)?;

            let tkhd = patch_tkhd_duration(track.tkhd_payload, *track_movie_dur)?;
            let mut trak_payload_len = tkhd
                .len()
                .checked_add(mdia_total_len)
                .ok_or(Mp4Error::MalformedBox("trak size overflow"))?;
            for other in &track.other_trak_children {
                trak_payload_len = trak_payload_len
                    .checked_add(other.len())
                    .ok_or(Mp4Error::MalformedBox("trak size overflow"))?;
            }
            let trak_total_len = box_encoded_len(trak_payload_len)?;
            moov_payload_len = moov_payload_len
                .checked_add(trak_total_len)
                .ok_or(Mp4Error::MalformedBox("moov size overflow"))?;

            prep_tracks.push(PreparedTrackMoov {
                tkhd,
                mdhd,
                stbl_tail,
                stbl_payload_len,
                minf_payload_len,
                mdia_payload_len,
                trak_payload_len,
            });
        }
        for other in &other_moov_children {
            moov_payload_len = moov_payload_len
                .checked_add(other.len())
                .ok_or(Mp4Error::MalformedBox("moov size overflow"))?;
        }
        let moov_total_len = box_encoded_len(moov_payload_len)?;
        Ok(PreparedMoovLayout {
            mvhd,
            tracks: prep_tracks,
            moov_payload_len,
            moov_total_len,
        })
    };

    // Determine exact `mdat` box header length (8 bytes for <= u32::MAX, 16 bytes for largesize).
    let mdat_use_64 = mdat_payload_len.saturating_add(8) > (u32::MAX as usize);
    let mdat_hdr_len = if mdat_use_64 { 16usize } else { 8usize };
    let mdat_total_len = mdat_payload_len
        .checked_add(mdat_hdr_len)
        .ok_or(Mp4Error::MalformedBox("trimmed mdat box size overflow"))?;

    // Two-pass exact offset convergence: compute final `moov` size, then patch final `stco`/`co64`
    // offsets to point directly at `ftyp.len() + moov_total_len + mdat_hdr_len`.
    let ftyp_len = ftyp_raw.map_or(0, <[u8]>::len);
    let pass1_len = prepare_moov_layout(0)?.moov_total_len;
    let mdat_data_base = (ftyp_len + pass1_len + mdat_hdr_len) as u64;
    let final_layout = prepare_moov_layout(mdat_data_base)?;
    // Re-converge once if crossing u32->u64 boundary changed moov length.
    let final_layout = if final_layout.moov_total_len == pass1_len {
        final_layout
    } else {
        let base2 = (ftyp_len + final_layout.moov_total_len + mdat_hdr_len) as u64;
        drop(final_layout);
        prepare_moov_layout(base2)?
    };

    let out_cap = ftyp_len
        .checked_add(final_layout.moov_total_len)
        .and_then(|v| v.checked_add(mdat_total_len))
        .ok_or(Mp4Error::MalformedBox("trimmed MP4 output size overflow"))?;
    // M19: Reject adversarial table amplification exceeding 2x input size (floor 64 KiB).
    let max_allowed_output = data.len().saturating_mul(2).max(64 * 1024);
    if out_cap > max_allowed_output {
        return Err(Mp4Error::MalformedBox(
            "trimmed MP4 output exceeds non-amplification limit",
        ));
    }
    // M8 & R13: Single-pass direct output assembly (`data` + `result` only — ZERO `mdat_payload`,
    // ZERO `mdat_box`, ZERO `minf`/`mdia`/`trak`/`moov` intermediate copies!).
    let mut result = try_alloc_vec(out_cap)?;
    if let Some(ftyp) = ftyp_raw {
        result.extend_from_slice(ftyp);
    }
    push_box_header(&mut result, *b"moov", final_layout.moov_payload_len)?;
    result.extend_from_slice(&final_layout.mvhd);
    for (track, pt) in tracks.iter().zip(&final_layout.tracks) {
        push_box_header(&mut result, *b"trak", pt.trak_payload_len)?;
        result.extend_from_slice(&pt.tkhd);
        for other in &track.other_trak_children {
            result.extend_from_slice(other);
        }
        push_box_header(&mut result, *b"mdia", pt.mdia_payload_len)?;
        result.extend_from_slice(&pt.mdhd);
        for other in &track.other_mdia_children {
            result.extend_from_slice(other);
        }
        push_box_header(&mut result, *b"minf", pt.minf_payload_len)?;
        for other in &track.other_minf_children {
            result.extend_from_slice(other);
        }
        push_box_header(&mut result, *b"stbl", pt.stbl_payload_len)?;
        result.extend_from_slice(track.stsd_raw);
        result.extend_from_slice(&pt.stbl_tail);
    }
    for other in &other_moov_children {
        result.extend_from_slice(other);
    }
    drop(final_layout);
    push_box_header(&mut result, *b"mdat", mdat_payload_len)?;
    for (kept, _, _, _) in &trimmed_tracks {
        for s in kept {
            let src_start = usize::try_from(s.file_offset)
                .map_err(|_| Mp4Error::MalformedBox("sample offset out of range"))?;
            let src_len = usize::try_from(s.size)
                .map_err(|_| Mp4Error::MalformedBox("sample size out of range"))?;
            let src_end = src_start
                .checked_add(src_len)
                .ok_or(Mp4Error::MalformedBox("sample end overflow"))?;
            let sample_bytes = data
                .get(src_start..src_end)
                .ok_or(Mp4Error::MalformedBox("sample bytes out of bounds"))?;
            result.extend_from_slice(sample_bytes);
        }
    }
    Ok(result)
}

/// Strictly parses optional `?start=` and `?end=` floating-point second offsets from a URI
/// query string, rejecting bare keys (`?start`), duplicate keys (`?start=1&start=2`), and
/// non-finite/out-of-range values while distinguishing omitted parameters (`Ok((None, None))`) (L1).
pub fn parse_mp4_seek_query_strict(
    query: Option<&str>,
) -> Result<(Option<f64>, Option<f64>), Mp4Error> {
    let Some(q) = query else {
        return Ok((None, None));
    };
    let mut start = None;
    let mut end = None;
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "start" => {
                    if start.is_some() {
                        return Err(Mp4Error::MalformedBox("duplicate start seek parameter"));
                    }
                    let s = v
                        .parse::<f64>()
                        .map_err(|_| Mp4Error::MalformedBox("invalid start seek value"))?;
                    if !s.is_finite() || s < 0.0 {
                        return Err(Mp4Error::MalformedBox("negative or non-finite start seek"));
                    }
                    start = Some(s);
                }
                "end" => {
                    if end.is_some() {
                        return Err(Mp4Error::MalformedBox("duplicate end seek parameter"));
                    }
                    let e = v
                        .parse::<f64>()
                        .map_err(|_| Mp4Error::MalformedBox("invalid end seek value"))?;
                    if !e.is_finite() || e <= 0.0 {
                        return Err(Mp4Error::MalformedBox(
                            "non-positive or non-finite end seek",
                        ));
                    }
                    end = Some(e);
                }
                _ => {}
            }
        } else if pair == "start" || pair == "end" {
            return Err(Mp4Error::MalformedBox("bare start/end seek parameter"));
        }
    }
    Ok((start, end))
}

/// Parses optional `?start=` and `?end=` floating-point second offsets from a URI query string.
pub fn parse_mp4_seek_query(query: Option<&str>) -> (Option<f64>, Option<f64>) {
    parse_mp4_seek_query_strict(query).unwrap_or((None, None))
}

/// Builds a minimal valid synthetic MP4 (1 video track with 4 x 1-second samples, keyframes at
/// samples 1 & 3) for unit and integration testing.
#[cfg(test)]
#[allow(clippy::expect_used)]
pub fn build_synthetic_test_mp4() -> Vec<u8> {
    build_synthetic_test_mp4_inner()
}

/// Public helper for integration tests to build a valid synthetic MP4 fixture without unsafe code.
#[doc(hidden)]
pub fn build_synthetic_mp4_fixture() -> Vec<u8> {
    build_synthetic_test_mp4_inner()
}

fn build_synthetic_test_mp4_inner() -> Vec<u8> {
    let ftyp = build_box(*b"ftyp", b"isom\x00\x00\x02\x00isommp41").unwrap_or_default();
    let sample_payloads: [&[u8]; 4] = [
        b"FRAME0-KEY-00000",
        b"FRAME1-P---11111",
        b"FRAME2-KEY-22222",
        b"FRAME3-P---33333",
    ];
    let mut mdat_payload = Vec::new();
    let mut rel_offs = Vec::new();
    for s in &sample_payloads {
        rel_offs.push(mdat_payload.len() as u64);
        mdat_payload.extend_from_slice(s);
    }

    let build_moov = |base: u64| -> Vec<u8> {
        let mut mvhd = vec![0u8; 100];
        mvhd[12..16].copy_from_slice(&1000u32.to_be_bytes()); // timescale = 1000
        mvhd[16..20].copy_from_slice(&4000u32.to_be_bytes()); // duration = 4.0s
        let mvhd_box = build_box(*b"mvhd", &mvhd).unwrap_or_default();

        let mut tkhd = vec![0u8; 84];
        tkhd[3] = 3; // flags enabled + in_movie
        tkhd[12..16].copy_from_slice(&1u32.to_be_bytes()); // track_id = 1
        tkhd[20..24].copy_from_slice(&4000u32.to_be_bytes()); // duration = 4.0s
        let tkhd_box = build_box(*b"tkhd", &tkhd).unwrap_or_default();

        let mut mdhd = vec![0u8; 24];
        mdhd[12..16].copy_from_slice(&1000u32.to_be_bytes());
        mdhd[16..20].copy_from_slice(&4000u32.to_be_bytes());
        let mdhd_box = build_box(*b"mdhd", &mdhd).unwrap_or_default();

        let mut stsd_payload = vec![0u8; 8];
        stsd_payload[4..8].copy_from_slice(&1u32.to_be_bytes());
        // Valid minimal ISO BMFF `SampleEntry` box (`avc1`, 16B: 8B header + 6B reserved + 2B data_reference_index=1).
        let sample_entry = build_box(*b"avc1", &[0, 0, 0, 0, 0, 0, 0, 1]).unwrap_or_default();
        stsd_payload.extend_from_slice(&sample_entry);
        let stsd_box = build_box(*b"stsd", &stsd_payload).unwrap_or_default();
        let mut stts = vec![0u8; 16];
        stts[4..8].copy_from_slice(&1u32.to_be_bytes()); // 1 entry
        stts[8..12].copy_from_slice(&4u32.to_be_bytes()); // 4 samples
        stts[12..16].copy_from_slice(&1000u32.to_be_bytes()); // 1000 ticks (1s) each
        let stts_box = build_box(*b"stts", &stts).unwrap_or_default();

        // Keyframes at sample 1 (t=0s) and sample 3 (t=2s).
        let mut stss = vec![0u8; 16];
        stss[4..8].copy_from_slice(&2u32.to_be_bytes());
        stss[8..12].copy_from_slice(&1u32.to_be_bytes());
        stss[12..16].copy_from_slice(&3u32.to_be_bytes());
        let stss_box = build_box(*b"stss", &stss).unwrap_or_default();

        let mut stsc = vec![0u8; 20];
        stsc[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsc[8..12].copy_from_slice(&1u32.to_be_bytes());
        stsc[12..16].copy_from_slice(&1u32.to_be_bytes());
        stsc[16..20].copy_from_slice(&1u32.to_be_bytes());
        let stsc_box = build_box(*b"stsc", &stsc).unwrap_or_default();

        let mut stsz = vec![0u8; 12 + 16];
        stsz[8..12].copy_from_slice(&4u32.to_be_bytes());
        for (i, s) in sample_payloads.iter().enumerate() {
            let sz = u32::try_from(s.len()).unwrap_or(0);
            stsz[12 + i * 4..16 + i * 4].copy_from_slice(&sz.to_be_bytes());
        }
        let stsz_box = build_box(*b"stsz", &stsz).unwrap_or_default();

        let mut stco = vec![0u8; 8 + 16];
        stco[4..8].copy_from_slice(&4u32.to_be_bytes());
        for (i, &ro) in rel_offs.iter().enumerate() {
            let abs = u32::try_from(base + ro).unwrap_or(0);
            stco[8 + i * 4..12 + i * 4].copy_from_slice(&abs.to_be_bytes());
        }
        let stco_box = build_box(*b"stco", &stco).unwrap_or_default();

        let mut stbl_p = Vec::new();
        stbl_p.extend_from_slice(&stsd_box);
        stbl_p.extend_from_slice(&stts_box);
        stbl_p.extend_from_slice(&stss_box);
        stbl_p.extend_from_slice(&stsc_box);
        stbl_p.extend_from_slice(&stsz_box);
        stbl_p.extend_from_slice(&stco_box);
        let stbl = build_box(*b"stbl", &stbl_p).unwrap_or_default();
        let minf = build_box(*b"minf", &stbl).unwrap_or_default();
        let mut mdia_p = Vec::new();
        mdia_p.extend_from_slice(&mdhd_box);
        mdia_p.extend_from_slice(&minf);
        let mdia = build_box(*b"mdia", &mdia_p).unwrap_or_default();
        let mut trak_p = Vec::new();
        trak_p.extend_from_slice(&tkhd_box);
        trak_p.extend_from_slice(&mdia);
        let trak = build_box(*b"trak", &trak_p).unwrap_or_default();
        let mut moov_p = Vec::new();
        moov_p.extend_from_slice(&mvhd_box);
        moov_p.extend_from_slice(&trak);
        build_box(*b"moov", &moov_p).unwrap_or_default()
    };

    let moov1 = build_moov(0);
    let base = (ftyp.len() + moov1.len() + 8) as u64;
    let moov = build_moov(base);
    let mdat = build_box(*b"mdat", &mdat_payload).unwrap_or_default();
    let mut out = Vec::with_capacity(ftyp.len() + moov.len() + mdat.len());
    out.extend_from_slice(&ftyp);
    out.extend_from_slice(&moov);
    out.extend_from_slice(&mdat);
    out
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn trims_mp4_to_keyframe_and_recalculates_exact_chunk_offsets() {
        let mp4 = build_synthetic_test_mp4();
        // Seeking to t=2.5s snaps back to keyframe at t=2.0s (FRAME2 & FRAME3).
        let trimmed = trim_mp4_by_time(&mp4, Some(2.5), None).expect("trim ok");
        assert!(trimmed.len() < mp4.len());

        // Re-parse trimmed MP4 and verify every sample's recalculated offset points to the exact
        // expected bytes inside the rebuilt `mdat`!
        let top = iter_boxes(&trimmed, 0).expect("valid trimmed boxes");
        let moov = top.iter().find(|b| &b.kind == b"moov").expect("moov");
        let moov_kids = iter_boxes(moov.payload, moov.payload_offset).expect("moov kids");
        let trak_box = moov_kids.iter().find(|b| &b.kind == b"trak").expect("trak");
        let parsed = parse_trak(trak_box.payload, trak_box.payload_offset).expect("parse trak");
        assert_eq!(parsed.samples.len(), 2);

        let s0_off = usize::try_from(parsed.samples[0].file_offset).expect("off0");
        let s0_len = usize::try_from(parsed.samples[0].size).expect("len0");
        let s1_off = usize::try_from(parsed.samples[1].file_offset).expect("off1");
        let s1_len = usize::try_from(parsed.samples[1].size).expect("len1");
        assert_eq!(&trimmed[s0_off..s0_off + s0_len], b"FRAME2-KEY-22222");
        assert_eq!(&trimmed[s1_off..s1_off + s1_len], b"FRAME3-P---33333");
    }

    #[test]
    fn rejects_malformed_and_overflowing_mp4_boxes_safely() {
        assert!(trim_mp4_by_time(b"", Some(1.0), None).is_err());
        assert!(trim_mp4_by_time(b"\xff\xff\xff\xffmoov", Some(1.0), None).is_err());
        assert!(trim_mp4_by_time(b"\x00\x00\x00\x04ftyp", Some(1.0), None).is_err());
        assert!(
            trim_mp4_by_time(
                b"\x00\x00\x00\x01moov\xff\xff\xff\xff\xff\xff\xff\xff",
                Some(1.0),
                None
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_invalid_stss_and_missing_sync_sample_for_seek() {
        let mut bad_stss = build_synthetic_test_mp4();
        // Patch the second sync sample number (3) inside `stss` to out-of-range 99 -> MUST fail!
        let pos = bad_stss
            .windows(4)
            .position(|w| w == b"stss")
            .expect("stss box");
        // stss layout: [4B size][4B 'stss'][4B ver/flags][4B count=2][4B s1=1][4B s2=3]
        bad_stss[pos + 16..pos + 20].copy_from_slice(&99u32.to_be_bytes());
        assert!(
            trim_mp4_by_time(&bad_stss, Some(1.0), None).is_err(),
            "M18: out-of-range stss sync sample number must be rejected"
        );

        // Patch sync sample numbers to [3, 3] so NO sync sample exists at or before t=0.5s!
        let mut late_sync = build_synthetic_test_mp4();
        let pos2 = late_sync
            .windows(4)
            .position(|w| w == b"stss")
            .expect("stss box");
        late_sync[pos2 + 12..pos2 + 16].copy_from_slice(&3u32.to_be_bytes());
        assert!(
            trim_mp4_by_time(&late_sync, Some(0.5), None).is_err(),
            "M18: missing sync sample <= requested start must be rejected instead of falling back to 0"
        );
    }
}
