//! Bounded pure-Rust RFC 1951 DEFLATE, RFC 1950 ZLIB, and Checkmk 2.x TLS frame decoder.

use crate::ProtoError;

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

    fn ensure_bits(&mut self, n: u8) -> Result<(), ProtoError> {
        while self.bit_count < n {
            if self.byte_pos >= self.data.len() {
                return Err(ProtoError::Decompress(
                    "unexpected EOF in deflate stream".to_string(),
                ));
            }
            self.bit_buf |= u64::from(self.data[self.byte_pos]) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, ProtoError> {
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

    fn read_aligned_u16(&mut self) -> Result<u16, ProtoError> {
        self.align_to_byte();
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_aligned_bytes(
        &mut self,
        len: usize,
        out: &mut Vec<u8>,
        max_out: usize,
    ) -> Result<(), ProtoError> {
        self.align_to_byte();
        if out.len().saturating_add(len) > max_out {
            return Err(ProtoError::PayloadTooLarge);
        }
        let mut remaining = len;
        while remaining > 0 && self.bit_count >= 8 {
            let b = (self.bit_buf & 0xff) as u8;
            out.push(b);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
            remaining -= 1;
        }
        if self.byte_pos.saturating_add(remaining) > self.data.len() {
            return Err(ProtoError::Decompress(
                "unexpected EOF in uncompressed deflate block".to_string(),
            ));
        }
        out.extend_from_slice(&self.data[self.byte_pos..self.byte_pos + remaining]);
        self.byte_pos += remaining;
        Ok(())
    }

    fn remaining_offset(&mut self) -> usize {
        self.align_to_byte();
        let buffered_bytes = usize::from(self.bit_count / 8);
        self.byte_pos.saturating_sub(buffered_bytes)
    }
}

struct HuffmanTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, ProtoError> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(ProtoError::Decompress(
                    "invalid huffman code length".to_string(),
                ));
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
                    return Err(ProtoError::Decompress("corrupt huffman table".to_string()));
                }
                symbols[idx] = sym as u16;
                offsets[usize::from(len)] += 1;
            }
        }

        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, ProtoError> {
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
                    .ok_or_else(|| ProtoError::Decompress("invalid huffman symbol".to_string()));
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }

        Err(ProtoError::Decompress(
            "failed to decode huffman symbol".to_string(),
        ))
    }
}

fn fixed_trees() -> Result<(HuffmanTree, HuffmanTree), ProtoError> {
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

fn dynamic_trees(reader: &mut BitReader<'_>) -> Result<(HuffmanTree, HuffmanTree), ProtoError> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;

    if hlit > 286 || hdist > 30 {
        return Err(ProtoError::Decompress(
            "invalid dynamic huffman header".to_string(),
        ));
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
                    ProtoError::Decompress("invalid huffman repeat code 16".to_string())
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
                return Err(ProtoError::Decompress(
                    "invalid code-length symbol".to_string(),
                ));
            }
        }
    }

    if lengths.len() != total {
        return Err(ProtoError::Decompress(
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
) -> Result<(), ProtoError> {
    loop {
        let sym = lit_tree.decode(reader)?;
        match sym {
            0..=255 => {
                if out.len() >= max_out {
                    return Err(ProtoError::PayloadTooLarge);
                }
                out.push(sym as u8);
            }
            256 => break,
            257..=285 => {
                let len_idx = usize::from(sym - 257);
                let base_len = *LENGTH_BASE.get(len_idx).ok_or_else(|| {
                    ProtoError::Decompress("invalid deflate length code".to_string())
                })?;
                let extra_len_bits = *LENGTH_EXTRA.get(len_idx).ok_or_else(|| {
                    ProtoError::Decompress("invalid deflate length extra".to_string())
                })?;
                let match_len = base_len + reader.read_bits(extra_len_bits)? as usize;

                let dist_sym = dist_tree.decode(reader)? as usize;
                let base_dist = *DIST_BASE.get(dist_sym).ok_or_else(|| {
                    ProtoError::Decompress("invalid deflate distance code".to_string())
                })?;
                let extra_dist_bits = *DIST_EXTRA.get(dist_sym).ok_or_else(|| {
                    ProtoError::Decompress("invalid deflate distance extra".to_string())
                })?;
                let distance = base_dist + reader.read_bits(extra_dist_bits)? as usize;

                if distance == 0 || distance > out.len() {
                    return Err(ProtoError::Decompress(
                        "invalid deflate back-reference distance".to_string(),
                    ));
                }
                if out.len().saturating_add(match_len) > max_out {
                    return Err(ProtoError::PayloadTooLarge);
                }

                for _ in 0..match_len {
                    let src_idx = out.len() - distance;
                    let b = out[src_idx];
                    out.push(b);
                }
            }
            _ => {
                return Err(ProtoError::Decompress(
                    "invalid literal/length symbol".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// Inflates a raw RFC 1951 DEFLATE stream up to `max_out` bytes, returning `(output, consumed_bytes)`.
pub fn inflate_raw_deflate(data: &[u8], max_out: usize) -> Result<(Vec<u8>, usize), ProtoError> {
    let mut reader = BitReader::new(data);
    let mut out = Vec::new();

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                let len = reader.read_aligned_u16()?;
                let nlen = reader.read_aligned_u16()?;
                if len != !nlen {
                    return Err(ProtoError::Decompress(
                        "corrupt uncompressed deflate block length".to_string(),
                    ));
                }
                reader.read_aligned_bytes(usize::from(len), &mut out, max_out)?;
            }
            1 => {
                let (lit_tree, dist_tree) = fixed_trees()?;
                decode_huffman_block(&mut reader, &lit_tree, &dist_tree, &mut out, max_out)?;
            }
            2 => {
                let (lit_tree, dist_tree) = dynamic_trees(&mut reader)?;
                decode_huffman_block(&mut reader, &lit_tree, &dist_tree, &mut out, max_out)?;
            }
            _ => {
                return Err(ProtoError::Decompress(
                    "reserved deflate block type".to_string(),
                ));
            }
        }
        if bfinal == 1 {
            break;
        }
    }

    let consumed = reader.remaining_offset();
    Ok((out, consumed))
}

/// Computes the RFC 1950 Adler-32 checksum.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

/// Decompresses an RFC 1950 ZLIB stream enforcing `max_out` and verifying the Adler-32 trailer.
pub fn decompress_zlib(input: &[u8], max_out: usize) -> Result<Vec<u8>, ProtoError> {
    if input.len() < 7 {
        return Err(ProtoError::Decompress("zlib payload too short".to_string()));
    }
    let cmf = input[0];
    let flg = input[1];
    if (cmf & 0x0f) != 8 {
        return Err(ProtoError::Decompress(
            "invalid zlib compression method".to_string(),
        ));
    }
    if ((u16::from(cmf) * 256 + u16::from(flg)) % 31) != 0 {
        return Err(ProtoError::Decompress(
            "invalid zlib header checksum".to_string(),
        ));
    }
    if (flg & 0x20) != 0 {
        return Err(ProtoError::Decompress(
            "unsupported zlib preset dictionary".to_string(),
        ));
    }

    let (out, consumed) = inflate_raw_deflate(&input[2..], max_out)?;
    let trailer = input
        .get(2 + consumed..)
        .unwrap_or_default();
    if trailer.len() < 4 {
        return Err(ProtoError::Decompress(
            "missing zlib Adler-32 trailer".to_string(),
        ));
    }
    let expected = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    if adler32(&out) != expected {
        return Err(ProtoError::Decompress("zlib Adler-32 mismatch".to_string()));
    }
    Ok(out)
}

/// Decodes a Checkmk 2.x mTLS transport frame (`\x00\x00\x01` + zlib or `\x00\x00\x00` + plain).
pub fn decode_checkmk_tls_framed(framed: &[u8], max_out: usize) -> Result<Vec<u8>, ProtoError> {
    if framed.len() < 3 {
        return Err(ProtoError::InvalidCheckmkPayload(
            "truncated Checkmk TLS frame".to_string(),
        ));
    }
    if framed[0] != 0x00 || framed[1] != 0x00 {
        return Err(ProtoError::InvalidCheckmkPayload(format!(
            "unsupported Checkmk TLS frame header {:02x}{:02x}",
            framed[0], framed[1]
        )));
    }
    match framed[2] {
        0x01 => decompress_zlib(&framed[3..], max_out),
        0x00 => {
            if framed.len() - 3 > max_out {
                return Err(ProtoError::PayloadTooLarge);
            }
            Ok(framed[3..].to_vec())
        }
        other => Err(ProtoError::InvalidCheckmkPayload(format!(
            "unsupported Checkmk TLS compression flag 0x{other:02x}"
        ))),
    }
}

/// Wraps raw bytes as an uncompressed RFC 1950 ZLIB stream (stored DEFLATE blocks) for tests/framing.
pub fn encode_zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    out.push(0x78);
    out.push(0x01);
    if raw.is_empty() {
        out.push(0x01);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(!0u16).to_le_bytes());
    } else {
        let mut pos = 0usize;
        while pos < raw.len() {
            let end = (pos + 65_535).min(raw.len());
            let is_last = end == raw.len();
            let block = &raw[pos..end];
            let len = block.len() as u16;
            out.push(u8::from(is_last));
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(block);
            pos = end;
        }
    }
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // Real zlib-compressed bytes for "<<<check_mk>>>\nHostname: TEST\n"
    const SAMPLE_ZLIB_COMPRESSED: &[u8] = &[
        0x78, 0x9c, 0xb3, 0xb1, 0xb1, 0x49, 0xce, 0x48, 0x4d, 0xce, 0x8e, 0xcf, 0xcd, 0xb6,
        0xb3, 0xb3, 0xe3, 0xf2, 0xc8, 0x2f, 0x2e, 0xc9, 0x4b, 0xcc, 0x4d, 0xb5, 0x52, 0x08,
        0x71, 0x0d, 0x0e, 0xe1, 0x02, 0x00, 0x99, 0x3b, 0x09, 0x91,
    ];

    #[test]
    fn decodes_checkmk_zlib_and_stored_tls_frames() {
        let mut framed = vec![0x00, 0x00, 0x01];
        framed.extend_from_slice(SAMPLE_ZLIB_COMPRESSED);
        let plain = decode_checkmk_tls_framed(&framed, 4096).expect("decode real zlib");
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            "<<<check_mk>>>\nHostname: TEST\n"
        );

        let raw_sample = b"<<<check_mk>>>\nHostname: STORED\n";
        let mut stored_frame = vec![0x00, 0x00, 0x01];
        stored_frame.extend_from_slice(&encode_zlib_stored(raw_sample));
        let out = decode_checkmk_tls_framed(&stored_frame, 4096).expect("decode stored zlib");
        assert_eq!(out, raw_sample);
    }

    #[test]
    fn enforces_adler32_and_max_output_on_zlib() {
        assert!(matches!(
            decompress_zlib(SAMPLE_ZLIB_COMPRESSED, 5).unwrap_err(),
            ProtoError::PayloadTooLarge
        ));
        let mut corrupted = SAMPLE_ZLIB_COMPRESSED.to_vec();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x01;
        assert!(matches!(
            decompress_zlib(&corrupted, 4096).unwrap_err(),
            ProtoError::Decompress(_)
        ));
    }
}
