//! The immutable 50 by 50 Selenium reference image used by browser.document.
//! This pure decoder supplies comparison pixels, never live UI authority.
//! Original: SeleniumHQ/selenium common/src/web/button.png (Apache-2.0).
use flate2::bufread::ZlibDecoder;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read};

const RAW: &[u8] = include_bytes!("native_browser_reference.png");
const SHA256: &str = "0827a055c423abfa698dd7e0c5ecca742b831a3c95d01a089a4504886d7dd6b2";

fn need(ok: bool, reason: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(reason.into()) }
}
fn be(v: &[u8]) -> u32 {
    u32::from_be_bytes([v[0], v[1], v[2], v[3]])
}
fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = i32::from(a) + i32::from(b) - i32::from(c);
    let da = (p - i32::from(a)).abs();
    let db = (p - i32::from(b)).abs();
    let dc = (p - i32::from(c)).abs();
    if da <= db && da <= dc {
        a
    } else if db <= dc {
        b
    } else {
        c
    }
}
fn decode(raw: &[u8]) -> Result<Vec<u8>, String> {
    need(
        raw.len() == 647 && format!("{:x}", Sha256::digest(raw)) == SHA256,
        "browser reference is not the complete original reviewed PNG",
    )?;
    need(
        raw.starts_with(b"\x89PNG\r\n\x1a\n"),
        "browser reference PNG signature",
    )?;
    let mut at = 8usize;
    let mut header = false;
    let mut data_seen = false;
    let mut data_closed = false;
    let mut ended = false;
    let mut compressed = Vec::new();
    while at < raw.len() {
        need(
            raw.len() - at >= 12,
            "browser reference truncated PNG chunk",
        )?;
        let size = be(&raw[at..at + 4]) as usize;
        let stop = at
            .checked_add(12)
            .and_then(|n| n.checked_add(size))
            .filter(|n| *n <= raw.len())
            .ok_or("browser reference chunk bound")?;
        let kind = &raw[at + 4..at + 8];
        let payload = &raw[at + 8..at + 8 + size];
        need(
            crc32fast::hash(&raw[at + 4..at + 8 + size]) == be(&raw[at + 8 + size..stop]),
            "browser reference PNG CRC",
        )?;
        match kind {
            b"IHDR" => {
                need(
                    at == 8
                        && !header
                        && size == 13
                        && be(&payload[..4]) == 50
                        && be(&payload[4..8]) == 50
                        && payload[8..13] == [8, 6, 0, 0, 0],
                    "browser reference is not the original 50 by 50 RGBA image",
                )?;
                header = true;
            }
            b"IDAT" => {
                need(
                    header && !data_closed && !ended && compressed.len() + size <= 647,
                    "browser reference image data placement or bound",
                )?;
                compressed.extend_from_slice(payload);
                data_seen = true;
            }
            b"IEND" => {
                need(
                    header && data_seen && !ended && size == 0 && stop == raw.len(),
                    "browser reference incomplete PNG end",
                )?;
                ended = true;
            }
            _ => {
                need(
                    header
                        && !ended
                        && kind[0].is_ascii_lowercase()
                        && !matches!(kind, b"acTL" | b"fcTL" | b"fdAT" | b"tRNS"),
                    "browser reference unsupported PNG chunk",
                )?;
                if data_seen {
                    data_closed = true;
                }
            }
        }
        at = stop;
    }
    need(
        ended && !compressed.is_empty(),
        "browser reference image data absent",
    )?;
    let mut decoder = ZlibDecoder::new(Cursor::new(compressed.as_slice()));
    let mut previous = [0u8; 200];
    let mut row = [0u8; 200];
    let mut filter = [0u8; 1];
    let mut rgba = Vec::with_capacity(10_000);
    for _ in 0..50 {
        decoder
            .read_exact(&mut filter)
            .and_then(|_| decoder.read_exact(&mut row))
            .map_err(|_| "browser reference complete zlib row decode")?;
        need(filter[0] <= 4, "browser reference unknown PNG filter")?;
        for x in 0..200 {
            let left = if x >= 4 { row[x - 4] } else { 0 };
            let up = previous[x];
            let upper_left = if x >= 4 { previous[x - 4] } else { 0 };
            let predicted = match filter[0] {
                0 => 0,
                1 => left,
                2 => up,
                3 => ((u16::from(left) + u16::from(up)) / 2) as u8,
                4 => paeth(left, up, upper_left),
                _ => unreachable!(),
            };
            row[x] = row[x].wrapping_add(predicted);
        }
        rgba.extend_from_slice(&row);
        std::mem::swap(&mut previous, &mut row);
    }
    let mut extra = [0u8; 1];
    need(
        decoder
            .read(&mut extra)
            .map_err(|_| "browser reference zlib checksum")?
            == 0
            && decoder.total_in() == compressed.len() as u64
            && rgba.len() == 10_000,
        "browser reference trailing pixels or compressed stream",
    )?;
    need(
        rgba.chunks_exact(4).all(|v| v[..3] == [0, 0, 0])
            && rgba.chunks_exact(4).filter(|v| v[3] == 255).count() == 169
            && rgba.chunks_exact(4).filter(|v| v[3] == 0).count() == 1928,
        "browser reference decoded shape differs",
    )?;
    Ok(rgba)
}

/// Decode only the original compiled 50 by 50 reference. The returned RGBA is
/// comparison material and cannot construct a retained browser observation.
pub fn native_browser_reference_rgba() -> Result<Vec<u8>, String> {
    decode(RAW)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn browser_reference_decodes_original_dimensions_and_alpha_shape() {
        let pixels = native_browser_reference_rgba().unwrap();
        assert_eq!(pixels.len(), 50 * 50 * 4);
        assert!(pixels.chunks_exact(4).any(|p| (1..255).contains(&p[3])));
    }
    #[test]
    fn browser_reference_rejects_other_truncated_or_extended_images() {
        let mut changed = RAW.to_vec();
        changed[200] ^= 1;
        assert!(decode(&changed).is_err());
        assert!(decode(&RAW[..RAW.len() - 1]).is_err());
        let mut extended = RAW.to_vec();
        extended.push(0);
        assert!(decode(&extended).is_err());
    }
}
