//! Bounded comparisons of real browser window regions. These pure functions
//! cannot create a UI reply, an owned session, or any accepted business fact.
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub(super) fn need(ok: bool, why: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(why.into()) }
}
pub(super) fn digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub(super) struct Rect(pub [i64; 4]);
impl Rect {
    pub fn parse(v: &Value) -> Result<Self, String> {
        let a = v
            .as_array()
            .filter(|a| a.len() == 4)
            .ok_or("browser rectangle absent")?;
        let n = a
            .iter()
            .map(Value::as_i64)
            .collect::<Option<Vec<_>>>()
            .ok_or("browser rectangle noninteger")?;
        need(
            n.iter().all(|n| (0..=8192).contains(n)) && n[2] > n[0] && n[3] > n[1],
            "browser rectangle outside its positive native bound",
        )?;
        Ok(Self([n[0], n[1], n[2], n[3]]))
    }
    pub fn width(self) -> usize {
        (self.0[2] - self.0[0]) as usize
    }
    pub fn height(self) -> usize {
        (self.0[3] - self.0[1]) as usize
    }
    pub fn area(self) -> usize {
        self.width() * self.height()
    }
    pub fn contains(self, r: Self) -> bool {
        self.0[0] <= r.0[0] && self.0[1] <= r.0[1] && self.0[2] >= r.0[2] && self.0[3] >= r.0[3]
    }
}
pub(super) struct Region {
    pub bounds: Rect,
    rgb: Vec<u8>,
    sha256: String,
}
impl Region {
    pub fn capture(
        rgb: &[u8],
        width: usize,
        height: usize,
        window: Rect,
        area: Rect,
    ) -> Result<Self, String> {
        need(
            width == window.width()
                && height == window.height()
                && width.checked_mul(height).and_then(|v| v.checked_mul(3)) == Some(rgb.len())
                && window.contains(area)
                && area.width() >= 12
                && area.height() >= 10
                && area.area() <= 1_048_576 / 3,
            "browser crop exceeds its actual window or byte bound",
        )?;
        let mut body = Vec::with_capacity(area.area() * 3);
        let x = (area.0[0] - window.0[0]) as usize;
        let y = (area.0[1] - window.0[1]) as usize;
        for line in y..y + area.height() {
            let start = (line * width + x) * 3;
            body.extend_from_slice(&rgb[start..start + area.width() * 3]);
        }
        Ok(Self {
            bounds: area,
            sha256: digest(&body),
            rgb: body,
        })
    }
    pub fn bytes(&self) -> usize {
        self.rgb.len()
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
    pub fn guard(&self) -> Result<(), String> {
        need(
            self.rgb.len() == self.bounds.area() * 3
                && self.rgb.len() <= 1_048_576
                && digest(&self.rgb) == self.sha256,
            "browser retained actual pixel crop changed",
        )
    }
    pub fn visible_contrast(&self) -> bool {
        self.rgb
            .iter()
            .max()
            .zip(self.rgb.iter().min())
            .is_some_and(|(hi, lo)| hi.abs_diff(*lo) >= 48)
            && self
                .rgb
                .chunks_exact(3)
                .filter(|p| p.iter().any(|v| *v < 180))
                .count()
                >= 8
    }
    pub fn changed_from(&self, previous: &Self) -> Result<bool, String> {
        self.guard()?;
        previous.guard()?;
        if self.bounds != previous.bounds {
            return Ok(false);
        }
        let mut changed = 0;
        let mut rows = BTreeSet::new();
        let mut columns = BTreeSet::new();
        for (index, (a, b)) in self
            .rgb
            .chunks_exact(3)
            .zip(previous.rgb.chunks_exact(3))
            .enumerate()
        {
            if a.iter()
                .zip(b)
                .map(|(a, b)| u32::from(a.abs_diff(*b)))
                .sum::<u32>()
                >= 48
            {
                changed += 1;
                rows.insert(index / self.bounds.width());
                columns.insert(index % self.bounds.width());
            }
        }
        Ok(changed >= 24 && columns.len() >= 6 && rows.len() >= 3)
    }
}

/// All numbers are comparisons of a genuine retained crop against the one
/// compiled 50x50 RGBA reference, with explicit native display dimensions.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub(super) struct ReferenceMatch {
    pub reference_width: usize,
    pub reference_height: usize,
    pub displayed_width: usize,
    pub displayed_height: usize,
    pub mean_channel_error_milli: u64,
    pub large_error_pixels: usize,
    pub foreground_samples: usize,
    pub background_samples: usize,
    pub crop_sha256: String,
}
fn reference_gray(rgba: &[u8], x: f64, y: f64) -> u8 {
    let x = x.clamp(0.0, 49.0);
    let y = y.clamp(0.0, 49.0);
    let x0 = x.floor() as usize;
    let y0 = y.floor() as usize;
    let x1 = (x0 + 1).min(49);
    let y1 = (y0 + 1).min(49);
    let dx = x - x0 as f64;
    let dy = y - y0 as f64;
    let alpha = |x: usize, y: usize| f64::from(rgba[(y * 50 + x) * 4 + 3]);
    let upper = alpha(x0, y0) * (1.0 - dx) + alpha(x1, y0) * dx;
    let lower = alpha(x0, y1) * (1.0 - dx) + alpha(x1, y1) * dx;
    (255.0 - upper * (1.0 - dy) - lower * dy).round() as u8
}
pub(super) fn reference_match(region: &Region, reference: &[u8]) -> Result<ReferenceMatch, String> {
    region.guard()?;
    need(
        reference.len() == 50 * 50 * 4
            && reference.chunks_exact(4).all(|p| p[..3] == [0, 0, 0])
            && reference.chunks_exact(4).filter(|p| p[3] == 255).count() == 169
            && reference.chunks_exact(4).filter(|p| p[3] == 0).count() == 1928,
        "browser comparison requires the complete original decoded RGBA reference",
    )?;
    let w = region.bounds.width();
    let h = region.bounds.height();
    need(
        (25..=400).contains(&w) && w == h,
        "browser reference display dimensions are not a bounded square",
    )?;
    let mut total = 0_u64;
    let mut large = 0;
    let mut foreground = 0;
    let mut foreground_ok = 0;
    let mut background = 0;
    let mut background_ok = 0;
    for y in 0..h {
        for x in 0..w {
            let expected = reference_gray(
                reference,
                (x as f64 + 0.5) * 50.0 / w as f64 - 0.5,
                (y as f64 + 0.5) * 50.0 / h as f64 - 0.5,
            );
            let actual = &region.rgb[3 * (y * w + x)..3 * (y * w + x) + 3];
            let errors: Vec<_> = actual.iter().map(|v| v.abs_diff(expected)).collect();
            total += errors.iter().map(|e| u64::from(*e)).sum::<u64>();
            if errors.iter().any(|e| *e > 36) {
                large += 1;
            }
            if expected < 96 {
                foreground += 1;
                if actual.iter().all(|v| *v < 132) {
                    foreground_ok += 1;
                }
            }
            if expected > 246 {
                background += 1;
                if actual.iter().all(|v| *v > 224) {
                    background_ok += 1;
                }
            }
        }
    }
    let mean = total * 1000 / (3 * w * h) as u64;
    need(
        mean <= 14_000
            && large * 100 <= w * h * 4
            && foreground >= w * h / 40
            && foreground_ok * 100 >= foreground * 85
            && background >= w * h / 2
            && background_ok * 100 >= background * 95,
        "browser reference pixels do not match the original decoded shape and background",
    )?;
    Ok(ReferenceMatch {
        reference_width: 50,
        reference_height: 50,
        displayed_width: w,
        displayed_height: h,
        mean_channel_error_milli: mean,
        large_error_pixels: large,
        foreground_samples: foreground,
        background_samples: background,
        crop_sha256: region.sha256.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use droidloom_supervisor::control::native_browser_reference_rgba;
    fn region(body: Vec<u8>, size: usize) -> Region {
        Region {
            bounds: Rect([0, 0, size as i64, size as i64]),
            sha256: digest(&body),
            rgb: body,
        }
    }
    fn scaled(reference: &[u8], size: usize) -> Vec<u8> {
        let mut rgb = Vec::new();
        for y in 0..size {
            for x in 0..size {
                let gray = reference_gray(
                    reference,
                    (x as f64 + 0.5) * 50.0 / size as f64 - 0.5,
                    (y as f64 + 0.5) * 50.0 / size as f64 - 0.5,
                );
                rgb.extend_from_slice(&[gray; 3]);
            }
        }
        rgb
    }
    #[test]
    fn browser_reference_requires_full_shape_not_blank_contrast_or_another_image() {
        let reference = native_browser_reference_rgba().unwrap();
        for size in [25, 50, 100, 200] {
            let rgb = scaled(&reference, size);
            reference_match(&region(rgb.clone(), size), &reference).unwrap();
            for color in [0, 180, 255] {
                assert!(
                    reference_match(&region(vec![color; size * size * 3], size), &reference)
                        .is_err()
                );
            }
            let inverted: Vec<_> = rgb.iter().map(|v| 255 - v).collect();
            assert!(reference_match(&region(inverted, size), &reference).is_err());
            let mut shifted = rgb;
            shifted.rotate_left(3 * size * 7);
            assert!(reference_match(&region(shifted, size), &reference).is_err());
        }
        assert!(reference_match(&region(vec![255; 24 * 24 * 3], 24), &reference).is_err());
        let mut altered = reference.clone();
        altered[0] = 1;
        assert!(reference_match(&region(scaled(&reference, 50), 50), &altered).is_err());
    }
    #[test]
    fn browser_input_pixels_require_real_multiline_multicolumn_change_not_a_caret() {
        let base = region(vec![255; 50 * 50 * 3], 50);
        let mut caret = base.rgb.clone();
        for y in 0..50 {
            caret[3 * (y * 50 + 2)] = 0;
        }
        assert!(!region(caret, 50).changed_from(&base).unwrap());
        let mut edited = base.rgb.clone();
        for y in 4..8 {
            for x in 4..12 {
                edited[3 * (y * 50 + x)] = 0;
            }
        }
        assert!(region(edited, 50).changed_from(&base).unwrap());
        assert!(!base.changed_from(&base).unwrap());
        let mut wrong = region(vec![255; 50 * 50 * 3], 50);
        wrong.rgb.pop();
        assert!(wrong.changed_from(&base).is_err());
        assert!(
            Region::capture(
                &vec![0; 50 * 50 * 3],
                50,
                50,
                Rect([10, 10, 60, 60]),
                Rect([0, 0, 20, 20])
            )
            .is_err()
        );
    }
}
