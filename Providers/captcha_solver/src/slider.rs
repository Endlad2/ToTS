//! Slider puzzle ranking.
//!
//! The slider widget shows a shuffled picture grid and asks how many swap steps
//! the user dragged through. The picture is only correct for one prefix of the
//! advertised swaps, so every prefix is scored by how well the tiles join at
//! their borders: neighbouring pixels that came from one photo differ far less
//! than pixels from two unrelated crops. Lowest seam energy wins.

use crate::error::Error;
use base64::{engine::general_purpose::STANDARD, Engine};
use image::{DynamicImage, GenericImageView, Pixel};
use serde_json::Value;

const MAX_GRID: usize = 16;
const DEFAULT_ATTEMPTS: usize = 4;

pub(crate) struct Puzzle {
    image: DynamicImage,
    size: usize,
    swaps: Vec<usize>,
    pub attempts: usize,
}

impl Puzzle {
    /// Swap prefixes ordered from the most plausible picture to the least.
    pub fn ranked(&self) -> Vec<Vec<usize>> {
        let candidates = self.swaps.len() / 2;
        let mut scored: Vec<(f64, Vec<usize>)> = (1..=candidates)
            .filter_map(|count| {
                let swaps = self.swaps[..count * 2].to_vec();
                let order = mapping(self.size, &swaps).ok()?;
                Some((seam_energy(&self.image, self.size, &order), swaps))
            })
            .collect();
        scored.sort_by(|left, right| left.0.total_cmp(&right.0));
        scored.into_iter().map(|(_, swaps)| swaps).collect()
    }
}

pub(crate) fn parse(reply: &Value) -> Result<Puzzle, Error> {
    let response = reply.get("response").ok_or(Error::Puzzle)?;
    let status = response
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !status.eq_ignore_ascii_case("ok") {
        return Err(Error::Puzzle);
    }
    let raw_image = response
        .get("image")
        .and_then(Value::as_str)
        .ok_or(Error::Puzzle)?;
    let steps: Vec<usize> = response
        .get("steps")
        .and_then(Value::as_array)
        .ok_or(Error::Puzzle)?
        .iter()
        .map(number)
        .collect::<Result<_, _>>()?;
    let (size, swaps, attempts) = split_steps(&steps)?;
    let bytes = STANDARD.decode(raw_image).map_err(|_| Error::Puzzle)?;
    let image = image::load_from_memory(&bytes).map_err(|_| Error::Puzzle)?;
    let (width, height) = image.dimensions();
    if width < size as u32 || height < size as u32 {
        return Err(Error::Puzzle);
    }
    Ok(Puzzle {
        image,
        size,
        swaps,
        attempts,
    })
}

fn number(value: &Value) -> Result<usize, Error> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
            .ok_or(Error::Puzzle),
        Value::String(text) => text.trim().parse().map_err(|_| Error::Puzzle),
        _ => Err(Error::Puzzle),
    }
}

/// `[grid, a, b, c, d, ..., attempts?]`
fn split_steps(steps: &[usize]) -> Result<(usize, Vec<usize>, usize), Error> {
    if steps.len() < 3 {
        return Err(Error::Puzzle);
    }
    let size = steps[0];
    if size == 0 || size > MAX_GRID {
        return Err(Error::Puzzle);
    }
    let mut tail = steps[1..].to_vec();
    let mut attempts = DEFAULT_ATTEMPTS;
    if tail.len() % 2 == 1 {
        attempts = tail.pop().filter(|value| *value > 0).unwrap_or(attempts);
    }
    if tail.is_empty() || !tail.len().is_multiple_of(2) {
        return Err(Error::Puzzle);
    }
    Ok((size, tail, attempts.min(size * size)))
}

fn mapping(size: usize, swaps: &[usize]) -> Result<Vec<usize>, Error> {
    let tiles = size.checked_mul(size).ok_or(Error::Puzzle)?;
    if !swaps.len().is_multiple_of(2) {
        return Err(Error::Puzzle);
    }
    let mut order: Vec<usize> = (0..tiles).collect();
    for pair in swaps.as_chunks::<2>().0 {
        if pair[0] >= tiles || pair[1] >= tiles {
            return Err(Error::Puzzle);
        }
        order.swap(pair[0], pair[1]);
    }
    Ok(order)
}

#[derive(Clone, Copy)]
struct Rect {
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
}

impl Rect {
    fn width(self) -> u32 {
        self.x1.saturating_sub(self.x0)
    }
    fn height(self) -> u32 {
        self.y1.saturating_sub(self.y0)
    }
}

fn tile(size: usize, index: usize, width: u32, height: u32) -> Rect {
    let grid = size as u32;
    let column = (index % size) as u32;
    let row = (index / size) as u32;
    Rect {
        x0: column * width / grid,
        y0: row * height / grid,
        x1: (column + 1) * width / grid,
        y1: (row + 1) * height / grid,
    }
}

/// Pixel at destination position `(x, y)` of `dest`, taken from the matching
/// position of the source tile.
fn sample(image: &DynamicImage, dest: Rect, source: Rect, x: u32, y: u32) -> u8 {
    let (width, height) = image.dimensions();
    let dest_width = dest.width().max(1);
    let dest_height = dest.height().max(1);
    let source_x = source.x0 + (x.saturating_sub(dest.x0)) * source.width() / dest_width;
    let source_y = source.y0 + (y.saturating_sub(dest.y0)) * source.height() / dest_height;
    let pixel = image
        .get_pixel(
            source_x.min(width.saturating_sub(1)),
            source_y.min(height.saturating_sub(1)),
        )
        .to_rgba();
    ((299 * u32::from(pixel[0]) + 587 * u32::from(pixel[1]) + 114 * u32::from(pixel[2])) / 100)
        as u8
}

fn seam_energy(image: &DynamicImage, size: usize, order: &[usize]) -> f64 {
    let (width, height) = image.dimensions();
    let mut energy = 0u64;
    let mut samples = 0u64;
    for row in 0..size {
        for column in 0..size.saturating_sub(1) {
            let left = row * size + column;
            let right = left + 1;
            let left_dest = tile(size, left, width, height);
            let right_dest = tile(size, right, width, height);
            let left_source = tile(size, order[left], width, height);
            let right_source = tile(size, order[right], width, height);
            for offset in 0..left_dest.height().min(right_dest.height()) {
                let y = left_dest.y0 + offset;
                let a = sample(
                    image,
                    left_dest,
                    left_source,
                    left_dest.x1.saturating_sub(1),
                    y,
                );
                let b = sample(image, right_dest, right_source, right_dest.x0, y);
                energy += u64::from(a.abs_diff(b));
                samples += 1;
            }
        }
    }
    for row in 0..size.saturating_sub(1) {
        for column in 0..size {
            let top = row * size + column;
            let bottom = top + size;
            let top_dest = tile(size, top, width, height);
            let bottom_dest = tile(size, bottom, width, height);
            let top_source = tile(size, order[top], width, height);
            let bottom_source = tile(size, order[bottom], width, height);
            for offset in 0..top_dest.width().min(bottom_dest.width()) {
                let x = top_dest.x0 + offset;
                let a = sample(
                    image,
                    top_dest,
                    top_source,
                    x,
                    top_dest.y1.saturating_sub(1),
                );
                let b = sample(image, bottom_dest, bottom_source, x, bottom_dest.y0);
                energy += u64::from(a.abs_diff(b));
                samples += 1;
            }
        }
    }
    if samples == 0 {
        return f64::INFINITY;
    }
    energy as f64 / samples as f64
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn applies_swap_pairs_in_order() {
        assert_eq!(mapping(2, &[0, 3, 1, 2]).unwrap(), vec![3, 2, 1, 0]);
        assert!(mapping(2, &[0]).is_err());
        assert!(mapping(2, &[0, 9]).is_err());
    }

    #[test]
    fn splits_optional_attempt_count() {
        assert_eq!(split_steps(&[3, 0, 1, 2, 3, 5]).unwrap().2, 5);
        assert_eq!(split_steps(&[3, 0, 1, 2, 3]).unwrap().2, DEFAULT_ATTEMPTS);
        assert!(split_steps(&[0, 1, 2]).is_err());
        assert!(split_steps(&[99, 1, 2]).is_err());
    }

    #[test]
    fn rejects_replies_without_an_ok_status() {
        assert!(parse(&json!({"response": {"status": "error"}})).is_err());
        assert!(parse(&json!({})).is_err());
    }

    #[test]
    fn solid_image_has_no_energy() {
        let image = DynamicImage::new_rgb8(40, 40);
        let order: Vec<usize> = (0..4).collect();
        assert_eq!(seam_energy(&image, 2, &order), 0.0);
    }
}
