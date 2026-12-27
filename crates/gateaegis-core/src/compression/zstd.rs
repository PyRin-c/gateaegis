//! A single block of match history for buffered dynamic responses.
//! ruzstd still owns the frame format, entropy coding and raw/RLE block choices.

use ruzstd::encoding::{CompressionLevel, FrameCompressor, Matcher, Sequence};

const BLOCK_STRIDE: u32 = 128 * 1024;
const BLOCK_SIZE: usize = BLOCK_STRIDE as usize;
const TABLE_BITS: u32 = 14;
const MIN_MATCH: usize = 5;

pub(super) fn compress(input: &[u8], sink: &mut impl std::io::Write) {
    encode(input, input.len(), sink);
}

struct FrameReader<'a> {
    frames: &'a [bytes::Bytes],
    offset: usize,
}

impl std::io::Read for FrameReader<'_> {
    fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        while let Some((head, rest)) = self.frames.split_first() {
            let src = &head[self.offset..];
            let n = src.len().min(dst.len());
            dst[..n].copy_from_slice(&src[..n]);
            self.offset += n;
            if self.offset == head.len() {
                self.frames = rest;
                self.offset = 0;
            }
            if n > 0 || dst.is_empty() {
                return Ok(n);
            }
        }
        Ok(0)
    }
}

pub(super) fn compress_frames(frames: &[bytes::Bytes], len: usize, sink: &mut impl std::io::Write) {
    encode(FrameReader { frames, offset: 0 }, len, sink);
}

fn encode(input: impl std::io::Read, len: usize, sink: &mut impl std::io::Write) {
    let matcher = BlockMatcher {
        // Leave room for EOF on small responses, avoiding an extra empty block.
        size: len.saturating_add(1).min(BLOCK_SIZE),
        block: Vec::new(),
        positions: Vec::new(),
        base: 0,
    };
    let mut encoder = FrameCompressor::new_with_matcher(matcher, CompressionLevel::Fastest);
    encoder.set_source(input);
    encoder.set_drain(sink);
    encoder.compress();
}

struct BlockMatcher {
    size: usize,
    block: Vec<u8>,
    positions: Vec<u32>,
    base: u32,
}

impl Matcher for BlockMatcher {
    fn window_size(&self) -> u64 {
        BLOCK_SIZE as u64
    }

    fn reset(&mut self, _: CompressionLevel) {
        self.block.clear();
        self.positions.clear();
        self.base = 0;
    }

    fn get_next_space(&mut self) -> Vec<u8> {
        // The previous block is never referenced again. Move its storage back
        // to the encoder instead of keeping two blocks and two match tables.
        self.block.resize(self.size, 0);
        std::mem::take(&mut self.block)
    }

    fn commit_space(&mut self, space: Vec<u8>) {
        self.block = space;
    }

    fn get_last_space(&mut self) -> &[u8] {
        &self.block
    }

    fn skip_matching(&mut self) {
        // A run-length encoded block needs no positions.
    }

    fn start_matching(&mut self, mut emit: impl for<'a> FnMut(Sequence<'a>)) {
        let data = self.block.as_slice();
        let bits = self.size.next_power_of_two().ilog2().min(TABLE_BITS);
        let positions = &mut self.positions;
        // Use disjoint 1-based position ranges. This avoids clearing 64 KiB
        // on each new block without permitting cross-block references.
        if positions.is_empty() {
            *positions = vec![0; 1 << bits];
        } else if let Some(next) = self.base.checked_add(BLOCK_STRIDE) {
            self.base = next;
        } else {
            positions.fill(0);
            self.base = 0;
        }
        let base = self.base;
        let mut literal_start = 0;
        let mut pos = 0;
        while pos + MIN_MATCH <= data.len() {
            let key = slot(&data[pos..], bits);
            let previous = positions[key];
            // The last possible key starts at BLOCK_SIZE - MIN_MATCH.
            positions[key] = base + u32::try_from(pos + 1).unwrap_or_default();
            if previous <= base {
                pos += 1;
                continue;
            }
            let start = (previous - base - 1) as usize;
            // A table collision can only lose a match. Check every byte,
            // including overlapping back-references, against the input.
            let prefix = &data[start..start + MIN_MATCH];
            if !data[pos..].starts_with(prefix) {
                pos += 1;
                continue;
            }
            let length =
                MIN_MATCH + common_prefix(&data[start + MIN_MATCH..], &data[pos + MIN_MATCH..]);
            emit(Sequence::Triple {
                literals: &data[literal_start..pos],
                offset: pos - start,
                match_len: length,
            });
            pos += length;
            literal_start = pos;
        }
        if literal_start < data.len() {
            emit(Sequence::Literals {
                literals: &data[literal_start..],
            });
        }
    }
}

fn slot(bytes: &[u8], bits: u32) -> usize {
    let key = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    (key.wrapping_mul(0x9e37_79b1) >> (32 - bits)) as usize
}

fn common_prefix(left: &[u8], right: &[u8]) -> usize {
    let mut len = 0;
    // Short matches are common in templated HTML. Only enter the wide
    // loop when the first few words match. Never read past either slice.
    if left.len().min(right.len()) >= 256 && left[..32] == right[..32] {
        for (a, b) in left
            .as_chunks::<256>()
            .0
            .iter()
            .zip(right.as_chunks::<256>().0)
        {
            if a != b {
                break;
            }
            len += 256;
        }
    }
    for (a, b) in left[len..]
        .as_chunks::<8>()
        .0
        .iter()
        .zip(right[len..].as_chunks::<8>().0)
    {
        let different = u64::from_le_bytes(*a) ^ u64::from_le_bytes(*b);
        if different != 0 {
            return len + (different.trailing_zeros() / 8) as usize;
        }
        len += 8;
    }
    len + left[len..]
        .iter()
        .zip(&right[len..])
        .take_while(|(a, b)| a == b)
        .count()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::Read;

    fn check(data: &[u8]) {
        let mut out = Vec::new();
        compress(data, &mut out);
        let mut decoder = ruzstd::decoding::StreamingDecoder::new(out.as_slice()).expect("frame");
        let mut restored = Vec::new();
        decoder.read_to_end(&mut restored).expect("decode");
        assert!(data == restored, "mismatch for length {}", data.len());
    }

    #[test]
    fn block_boundaries_and_overlapping_matches() {
        for len in [
            0,
            1,
            4,
            5,
            6,
            7,
            11,
            256,
            1023,
            1024,
            1025,
            65_536,
            BLOCK_SIZE - 1,
            BLOCK_SIZE,
            BLOCK_SIZE + 1,
            2 * BLOCK_SIZE,
            2 * BLOCK_SIZE + 7,
        ] {
            check(&vec![b'x'; len]);
            for period in [2, 3, 5, 7, 16] {
                let data: Vec<_> = (0..len).map(|i| b"0123456789abcdef"[i % period]).collect();
                check(&data);
            }
        }
    }

    #[test]
    fn mixed_data_roundtrips_without_cross_block_state() {
        let mut seed = 73_u32;
        let mut input = vec![0; BLOCK_SIZE * 5 + 731];
        for byte in &mut input {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            *byte = seed.to_le_bytes()[0];
        }
        check(&input);
        input[..BLOCK_SIZE].fill(0);
        input[BLOCK_SIZE..2 * BLOCK_SIZE]
            .iter_mut()
            .for_each(|b| *b %= 16);
        input[3 * BLOCK_SIZE..4 * BLOCK_SIZE].fill(b' ');
        input[4 * BLOCK_SIZE..].iter_mut().for_each(|b| *b %= 23);
        check(&input);
    }

    #[test]
    fn one_block_reused_and_rle_needs_no_table() {
        let mut m = BlockMatcher {
            size: BLOCK_SIZE,
            block: Vec::new(),
            positions: Vec::new(),
            base: 0,
        };
        let mut block = m.get_next_space();
        let first = block.as_ptr();
        m.commit_space(block);
        m.skip_matching();
        assert_eq!(m.positions.capacity(), 0);
        block = m.get_next_space();
        assert_eq!(first, block.as_ptr());
        block[0] = 1;
        m.commit_space(block);
        m.start_matching(|_| {});
        assert_eq!(m.positions.len() * size_of::<u32>(), 64 * 1024);
        let prev = m.positions.as_ptr();
        let mut next = m.get_next_space();
        next.fill(b'x');
        next[0] = b'b';
        m.commit_space(next);
        let mut output = Vec::new();
        m.start_matching(|s| match s {
            Sequence::Literals { literals } => output.extend_from_slice(literals),
            Sequence::Triple {
                literals,
                offset,
                match_len,
            } => {
                output.extend_from_slice(literals);
                for _ in 0..match_len {
                    output.push(output[output.len() - offset]);
                }
            }
        });
        assert_eq!(output, m.get_last_space());
        assert_eq!(prev, m.positions.as_ptr());
        assert_eq!(m.base, BLOCK_STRIDE);
        m.base = u32::MAX - BLOCK_STRIDE + 1;
        m.positions.fill(u32::MAX);
        m.start_matching(|_| {});
        assert_eq!(m.base, 0);
        assert!(m.positions.iter().all(|&p| p <= BLOCK_STRIDE));
    }

    #[test]
    fn prefix_matches_scalar_at_wide_and_narrow_boundaries() {
        let left = [b'a'; 1025];
        for end in 0..=left.len() {
            let mut right = left;
            if let Some(byte) = right.get_mut(end) {
                *byte = b'b';
            }
            assert_eq!(common_prefix(&left, &right), end);
            assert_eq!(common_prefix(&left[..end], &left), end);
            assert_eq!(common_prefix(&left, &left[..end]), end);
        }
    }
}
