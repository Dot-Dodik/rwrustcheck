//! Bounded pure-Rust GZIP (RFC 1952) + DEFLATE (RFC 1951) decompressor.

use crate::IngestError;
use crc::{CRC_32_ISO_HDLC, Crc};

const CRC32: Crc<u32> = Crc::<u32>::new(&CRC_32_ISO_HDLC);

const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
    13, 13,
];

const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn ensure_bits(&mut self, n: u8) -> Result<(), IngestError> {
        while self.bit_count < n {
            if self.byte_pos >= self.data.len() {
                return Err(IngestError::BadRequest(
                    "unexpected EOF in gzip deflate stream".to_string(),
                ));
            }
            self.bit_buf |= u64::from(self.data[self.byte_pos]) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, IngestError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let discard = self.bit_count % 8;
        if discard > 0 {
            self.bit_buf >>= discard;
            self.bit_count -= discard;
        }
    }

    fn read_aligned_u16(&mut self) -> Result<u16, IngestError> {
        self.align_to_byte();
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_aligned_bytes(&mut self, len: usize, out: &mut Vec<u8>, max_out: usize) -> Result<(), IngestError> {
        self.align_to_byte();
        if out.len().saturating_add(len) > max_out {
            return Err(IngestError::PayloadTooLarge);
        }
        // Drain any whole bytes already sitting in bit_buf first.
        let mut remaining = len;
        while remaining > 0 && self.bit_count >= 8 {
            let b = (self.bit_buf & 0xff) as u8;
            out.push(b);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
            remaining -= 1;
        }
        if self.byte_pos.saturating_add(remaining) > self.data.len() {
            return Err(IngestError::BadRequest(
                "unexpected EOF in uncompressed deflate block".to_string(),
            ));
        }
        out.extend_from_slice(&self.data[self.byte_pos..self.byte_pos + remaining]);
        self.byte_pos += remaining;
        Ok(())
    }

    fn remaining_bytes(&mut self) -> &'a [u8] {
        self.align_to_byte();
        let buffered_bytes = usize::from(self.bit_count / 8);
        let start = self.byte_pos.saturating_sub(buffered_bytes);
        &self.data[start..]
    }
}

struct HuffmanTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, IngestError> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(IngestError::BadRequest("invalid huffman code length".to_string()));
            }
            if len > 0 {
                counts[usize::from(len)] += 1;
            }
        }

        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..=15 {
            offsets[bits] = total;
            total = total.saturating_add(counts[bits]);
        }

        let mut symbols = vec![0u16; usize::from(total)];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = usize::from(offsets[usize::from(len)]);
                if idx >= symbols.len() {
                    return Err(IngestError::BadRequest("corrupt huffman table".to_string()));
                }
                symbols[idx] = sym as u16;
                offsets[usize::from(len)] += 1;
            }
        }

        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, IngestError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;

        for len in 1..=15 {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                let sym_idx = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .ok_or_else(|| IngestError::BadRequest("invalid huffman symbol".to_string()));
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }

        Err(IngestError::BadRequest(
            "failed to decode huffman symbol".to_string(),
        ))
    }
}

fn fixed_trees() -> Result<(HuffmanTree, HuffmanTree), IngestError> {
    let mut lit_lengths = [0u8; 288];
    lit_lengths[..144].fill(8);
    lit_lengths[144..256].fill(9);
    lit_lengths[256..280].fill(7);
    lit_lengths[280..288].fill(8);

    let dist_lengths = [5u8; 32];
    Ok((
        HuffmanTree::from_lengths(&lit_lengths)?,
        HuffmanTree::from_lengths(&dist_lengths)?,
    ))
}

fn dynamic_trees(reader: &mut BitReader<'_>) -> Result<(HuffmanTree, HuffmanTree), IngestError> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;

    if hlit > 286 || hdist > 30 {
        return Err(IngestError::BadRequest("invalid dynamic huffman header".to_string()));
    }

    let mut cl_lengths = [0u8; 19];
    for &idx in CL_ORDER.iter().take(hclen) {
        cl_lengths[idx] = reader.read_bits(3)? as u8;
    }
    let cl_tree = HuffmanTree::from_lengths(&cl_lengths)?;

    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_tree.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths.last().ok_or_else(|| {
                    IngestError::BadRequest("invalid huffman repeat code 16".to_string())
                })?;
                let repeat = reader.read_bits(2)? as usize + 3;
                for _ in 0..repeat {
                    if lengths.len() < total {
                        lengths.push(prev);
                    }
                }
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                for _ in 0..repeat {
                    if lengths.len() < total {
                        lengths.push(0);
                    }
                }
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                for _ in 0..repeat {
                    if lengths.len() < total {
                        lengths.push(0);
                    }
                }
            }
            _ => {
                return Err(IngestError::BadRequest(
                    "invalid code-length symbol".to_string(),
                ));
            }
        }
    }

    if lengths.len() != total {
        return Err(IngestError::BadRequest(
            "mismatched dynamic huffman code-length count".to_string(),
        ));
    }

    let lit_tree = HuffmanTree::from_lengths(&lengths[..hlit])?;
    let dist_tree = HuffmanTree::from_lengths(&lengths[hlit..])?;
    Ok((lit_tree, dist_tree))
}

fn decode_huffman_block(
    reader: &mut BitReader<'_>,
    lit_tree: &HuffmanTree,
    dist_tree: &HuffmanTree,
    out: &mut Vec<u8>,
    max_out: usize,
) -> Result<(), IngestError> {
    loop {
        let sym = lit_tree.decode(reader)?;
        match sym {
            0..=255 => {
                if out.len() >= max_out {
                    return Err(IngestError::PayloadTooLarge);
                }
                out.push(sym as u8);
            }
            256 => break,
            257..=285 => {
                let len_idx = usize::from(sym - 257);
                let base_len = *LENGTH_BASE.get(len_idx).ok_or_else(|| {
                    IngestError::BadRequest("invalid deflate length code".to_string())
                })?;
                let extra_len_bits = *LENGTH_EXTRA.get(len_idx).ok_or_else(|| {
                    IngestError::BadRequest("invalid deflate length extra".to_string())
                })?;
                let match_len = base_len + reader.read_bits(extra_len_bits)? as usize;

                let dist_sym = dist_tree.decode(reader)? as usize;
                let base_dist = *DIST_BASE.get(dist_sym).ok_or_else(|| {
                    IngestError::BadRequest("invalid deflate distance code".to_string())
                })?;
                let extra_dist_bits = *DIST_EXTRA.get(dist_sym).ok_or_else(|| {
                    IngestError::BadRequest("invalid deflate distance extra".to_string())
                })?;
                let distance = base_dist + reader.read_bits(extra_dist_bits)? as usize;

                if distance == 0 || distance > out.len() {
                    return Err(IngestError::BadRequest(
                        "invalid deflate back-reference distance".to_string(),
                    ));
                }
                if out.len().saturating_add(match_len) > max_out {
                    return Err(IngestError::PayloadTooLarge);
                }

                for _ in 0..match_len {
                    let src_idx = out.len() - distance;
                    let b = out[src_idx];
                    out.push(b);
                }
            }
            _ => {
                return Err(IngestError::BadRequest(
                    "invalid literal/length symbol".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// Decompresses a GZIP (RFC 1952) byte slice enforcing a strict `max_output_bytes` ceiling.
pub fn decompress_gzip(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, IngestError> {
    if input.len() < 18 {
        return Err(IngestError::BadRequest("gzip payload too short".to_string()));
    }
    if input[0] != 0x1f || input[1] != 0x8b || input[2] != 0x08 {
        return Err(IngestError::BadRequest(
            "invalid gzip header magic or compression method".to_string(),
        ));
    }

    let flg = input[3];
    let mut pos = 10usize;

    // FEXTRA
    if (flg & 0x04) != 0 {
        if pos + 2 > input.len() {
            return Err(IngestError::BadRequest("truncated gzip FEXTRA".to_string()));
        }
        let xlen = usize::from(u16::from_le_bytes([input[pos], input[pos + 1]]));
        pos += 2 + xlen;
    }
    // FNAME
    if (flg & 0x08) != 0 {
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    // FCOMMENT
    if (flg & 0x10) != 0 {
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    // FHCRC
    if (flg & 0x02) != 0 {
        pos += 2;
    }

    if pos + 8 > input.len() {
        return Err(IngestError::BadRequest("truncated gzip body".to_string()));
    }

    let mut reader = BitReader::new(&input[pos..]);
    let mut out = Vec::new();

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                let len = reader.read_aligned_u16()?;
                let nlen = reader.read_aligned_u16()?;
                if len != !nlen {
                    return Err(IngestError::BadRequest(
                        "corrupt uncompressed deflate block length".to_string(),
                    ));
                }
                reader.read_aligned_bytes(usize::from(len), &mut out, max_output_bytes)?;
            }
            1 => {
                let (lit_tree, dist_tree) = fixed_trees()?;
                decode_huffman_block(&mut reader, &lit_tree, &dist_tree, &mut out, max_output_bytes)?;
            }
            2 => {
                let (lit_tree, dist_tree) = dynamic_trees(&mut reader)?;
                decode_huffman_block(&mut reader, &lit_tree, &dist_tree, &mut out, max_output_bytes)?;
            }
            _ => {
                return Err(IngestError::BadRequest(
                    "reserved deflate block type".to_string(),
                ));
            }
        }
        if bfinal == 1 {
            break;
        }
    }

    let trailer = reader.remaining_bytes();
    if trailer.len() < 8 {
        return Err(IngestError::BadRequest("missing gzip trailer".to_string()));
    }
    let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let expected_isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);

    let actual_crc = CRC32.checksum(&out);
    if actual_crc != expected_crc {
        return Err(IngestError::BadRequest("gzip CRC-32 mismatch".to_string()));
    }
    if (out.len() as u32) != expected_isize {
        return Err(IngestError::BadRequest("gzip ISIZE mismatch".to_string()));
    }

    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const SAMPLE_GZIP: &[u8] = &[
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0xab, 0x56, 0xca, 0x48,
        0xcd, 0xc9, 0xc9, 0x57, 0xb2, 0x52, 0x2a, 0x2a, 0x2d, 0x2e, 0xc9, 0xcd, 0xcf, 0xd3,
        0x2d, 0x4e, 0x2c, 0x01, 0x8a, 0x64, 0x96, 0xa4, 0xea, 0x16, 0x14, 0xe5, 0x57, 0x54,
        0x2a, 0xe9, 0x28, 0x25, 0xe7, 0x97, 0xe6, 0x95, 0x28, 0x59, 0x99, 0x18, 0xe9, 0x28,
        0x01, 0x85, 0x73, 0x8b, 0x95, 0xac, 0xa2, 0x61, 0xaa, 0x81, 0xb2, 0x98, 0xac, 0xd8,
        0x5a, 0x00, 0x19, 0xa1, 0x49, 0x8e, 0x56, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn decompresses_real_deflate_gzip_stream() {
        let out = decompress_gzip(SAMPLE_GZIP, 1024).expect("decompress");
        let text = String::from_utf8(out).expect("utf8");
        assert_eq!(
            text,
            r#"{"hello":"rustmon-satellite-proxy","count":42,"items":["rustmon","rustmon","rustmon"]}"#
        );
    }

    #[test]
    fn enforces_max_output_bytes_and_crc() {
        let err = decompress_gzip(SAMPLE_GZIP, 10).unwrap_err();
        assert!(matches!(err, IngestError::PayloadTooLarge));

        let mut bad_crc = SAMPLE_GZIP.to_vec();
        let last = bad_crc.len() - 5;
        bad_crc[last] ^= 0x01;
        let err_crc = decompress_gzip(&bad_crc, 1024).unwrap_err();
        assert!(matches!(err_crc, IngestError::BadRequest(_)));
    }
}
