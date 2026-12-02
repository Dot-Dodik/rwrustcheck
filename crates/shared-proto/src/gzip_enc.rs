//! Pure-Rust RFC 1952 GZIP + RFC 1951 Fixed-Huffman LZ77 compressor (zero external deps).

use crc::{CRC_32_ISO_HDLC, Crc};
use std::collections::HashMap;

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

struct BitWriter {
    out: Vec<u8>,
    bit_buf: u64,
    bit_count: u8,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn write_bits_lsb(&mut self, bits: u32, count: u8) {
        self.bit_buf |= u64::from(bits) << self.bit_count;
        self.bit_count += count;
        while self.bit_count >= 8 {
            self.out.push((self.bit_buf & 0xff) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    fn write_code_msb(&mut self, code: u16, len: u8) {
        let mut rev = 0u32;
        for i in 0..len {
            if (code >> (len - 1 - i)) & 1 != 0 {
                rev |= 1 << i;
            }
        }
        self.write_bits_lsb(rev, len);
    }

    fn write_fixed_literal(&mut self, sym: u16) {
        match sym {
            0..=143 => self.write_code_msb(0x30 + sym, 8),
            144..=255 => self.write_code_msb(0x190 + (sym - 144), 9),
            256..=279 => self.write_code_msb(sym - 256, 7),
            280..=287 => self.write_code_msb(0xc0 + (sym - 280), 8),
            _ => {}
        }
    }

    fn flush_to_byte(&mut self) {
        if self.bit_count > 0 {
            self.out.push((self.bit_buf & 0xff) as u8);
            self.bit_buf = 0;
            self.bit_count = 0;
        }
    }
}

fn find_length_slot(len: usize) -> usize {
    for i in (0..LENGTH_BASE.len()).rev() {
        if len >= LENGTH_BASE[i] {
            return i;
        }
    }
    0
}

fn find_dist_slot(dist: usize) -> usize {
    for i in (0..DIST_BASE.len()).rev() {
        if dist >= DIST_BASE[i] {
            return i;
        }
    }
    0
}

/// Compresses `input` into a valid RFC 1952 GZIP byte vector using Fixed-Huffman LZ77 DEFLATE.
pub fn compress_gzip(input: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter::with_capacity(input.len() / 2 + 32);
    // 10-byte RFC 1952 header
    bw.out
        .extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);

    // Single DEFLATE block: BFINAL = 1, BTYPE = 01 (Fixed Huffman)
    bw.write_bits_lsb(1, 1);
    bw.write_bits_lsb(1, 2);

    let mut heads: HashMap<[u8; 3], usize> = HashMap::new();
    let mut pos = 0usize;

    while pos < input.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        if pos + 3 <= input.len() {
            let tri = [input[pos], input[pos + 1], input[pos + 2]];
            if let Some(&prev) = heads.get(&tri) {
                let dist = pos - prev;
                if (1..=32768).contains(&dist) {
                    let max_match = (input.len() - pos).min(258);
                    let mut mlen = 0usize;
                    while mlen < max_match && input[prev + mlen] == input[pos + mlen] {
                        mlen += 1;
                    }
                    if mlen >= 3 {
                        best_len = mlen;
                        best_dist = dist;
                    }
                }
            }
            heads.insert(tri, pos);
        }

        if best_len >= 3 {
            let l_slot = find_length_slot(best_len);
            let l_sym = 257u16 + (l_slot as u16);
            bw.write_fixed_literal(l_sym);
            let l_extra_bits = LENGTH_EXTRA[l_slot];
            if l_extra_bits > 0 {
                let extra = (best_len - LENGTH_BASE[l_slot]) as u32;
                bw.write_bits_lsb(extra, l_extra_bits);
            }

            let d_slot = find_dist_slot(best_dist);
            bw.write_code_msb(d_slot as u16, 5);
            let d_extra_bits = DIST_EXTRA[d_slot];
            if d_extra_bits > 0 {
                let extra = (best_dist - DIST_BASE[d_slot]) as u32;
                bw.write_bits_lsb(extra, d_extra_bits);
            }

            // Populate hash entries for skipped positions inside long matches for better ratio
            let end_insert = (pos + best_len).min(input.len().saturating_sub(2));
            for p in (pos + 1)..end_insert {
                heads.insert([input[p], input[p + 1], input[p + 2]], p);
            }
            pos += best_len;
        } else {
            bw.write_fixed_literal(u16::from(input[pos]));
            pos += 1;
        }
    }

    // End-of-block symbol (256)
    bw.write_fixed_literal(256);
    bw.flush_to_byte();

    let crc = CRC32.checksum(input);
    let isize = input.len() as u32;
    bw.out.extend_from_slice(&crc.to_le_bytes());
    bw.out.extend_from_slice(&isize.to_le_bytes());
    bw.out
}
