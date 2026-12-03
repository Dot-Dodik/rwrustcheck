//! Bounded pure-Rust GZIP (RFC 1952) decompressor delegating DEFLATE inflation to `shared_proto`.

use crate::IngestError;
use crc::{CRC_32_ISO_HDLC, Crc};
use shared_proto::ProtoError;
use shared_proto::zlib_inflate::inflate_raw_deflate;

const CRC32: Crc<u32> = Crc::<u32>::new(&CRC_32_ISO_HDLC);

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

    let (out, consumed) = inflate_raw_deflate(&input[pos..], max_output_bytes).map_err(|e| match e {
        ProtoError::PayloadTooLarge => IngestError::PayloadTooLarge,
        other => IngestError::BadRequest(other.to_string()),
    })?;

    let trailer = input.get(pos + consumed..).unwrap_or_default();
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
