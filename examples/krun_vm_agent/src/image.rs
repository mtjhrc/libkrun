//! Pixel format conversion, cropping, hashing and PNG encoding for captures.

use anyhow::{Context, bail};
use krun::ResourceFormat;
use sha2::{Digest, Sha256};

/// Converts a scanout in any [`ResourceFormat`] to opaque RGBA.
///
/// Captures are always opaque, matching what a window shows: the display path
/// ignores alpha too, so a screenshot and the window agree.
pub fn to_rgba(format: ResourceFormat, pixels: &[u8]) -> Vec<u8> {
    let (r, g, b) = channel_order(format);
    let mut rgba = Vec::with_capacity(pixels.len());
    for pixel in pixels.as_chunks::<4>().0 {
        rgba.extend_from_slice(&[pixel[r], pixel[g], pixel[b], 255]);
    }
    rgba
}

fn channel_order(format: ResourceFormat) -> (usize, usize, usize) {
    use ResourceFormat::*;
    match format {
        BlueGreenRedAlpha | BlueGreenRedPad => (2, 1, 0),
        AlphaRedGreenBlue | PadRedGreenBlue => (1, 2, 3),
        RedGreenBlueAlpha | RedGreenBluePad => (0, 1, 2),
        AlphaBlueGreenRed | PadBlueGreenRed => (3, 2, 1),
    }
}

/// Crops an RGBA image to `(x, y, width, height)`.
pub fn crop(image: &Image, x: u32, y: u32, width: u32, height: u32) -> anyhow::Result<Image> {
    if width == 0 || height == 0 {
        bail!("crop must not be empty");
    }
    let right = x.checked_add(width).context("crop overflows")?;
    let bottom = y.checked_add(height).context("crop overflows")?;
    if right > image.width || bottom > image.height {
        bail!(
            "crop {width}x{height}+{x}+{y} is outside the {}x{} frame",
            image.width,
            image.height
        );
    }

    let stride = image.width as usize * 4;
    let mut pixels = Vec::with_capacity(width as usize * height as usize * 4);
    for row in y..bottom {
        let start = row as usize * stride + x as usize * 4;
        pixels.extend_from_slice(&image.pixels[start..start + width as usize * 4]);
    }
    Ok(Image {
        width,
        height,
        pixels,
    })
}

/// An opaque RGBA image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

impl Image {
    pub fn new(width: u32, height: u32, pixels: Vec<u8>) -> anyhow::Result<Self> {
        let expected = width as usize * height as usize * 4;
        if pixels.len() != expected {
            bail!(
                "image buffer is {} bytes, expected {expected} for {width}x{height}",
                pixels.len()
            );
        }
        Ok(Self {
            width,
            height,
            pixels,
        })
    }

    pub fn sha256(&self) -> String {
        sha256_hex(&self.pixels)
    }

    pub fn png(&self) -> anyhow::Result<Vec<u8>> {
        let mut png = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut png, self.width, self.height);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().context("PNG header")?;
            writer.write_image_data(&self.pixels).context("PNG data")?;
        }
        Ok(png)
    }

    /// Whether the image is a single flat colour, which helps a caller tell a
    /// blank screen apart from real content without a golden image.
    pub fn is_uniform(&self) -> bool {
        let Some(first) = self.pixels.first() else {
            return true;
        };
        self.pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| pixel.iter().all(|channel| *channel == *first))
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_every_format_to_rgba() {
        use ResourceFormat::*;
        let cases = [
            (BlueGreenRedAlpha, [3, 2, 1, 255]),
            (BlueGreenRedPad, [3, 2, 1, 255]),
            (AlphaRedGreenBlue, [2, 3, 4, 255]),
            (PadRedGreenBlue, [2, 3, 4, 255]),
            (RedGreenBlueAlpha, [1, 2, 3, 255]),
            (RedGreenBluePad, [1, 2, 3, 255]),
            (AlphaBlueGreenRed, [4, 3, 2, 255]),
            (PadBlueGreenRed, [4, 3, 2, 255]),
        ];
        for (format, expected) in cases {
            assert_eq!(to_rgba(format, &[1, 2, 3, 4]), expected, "{format:?}");
        }
    }

    #[test]
    fn crops_rows_from_the_source_stride() {
        let image = Image::new(3, 3, (0..36).collect()).unwrap();
        let cropped = crop(&image, 1, 1, 2, 2).unwrap();
        assert_eq!(
            cropped,
            Image {
                width: 2,
                height: 2,
                pixels: vec![
                    16, 17, 18, 19, 20, 21, 22, 23, 28, 29, 30, 31, 32, 33, 34, 35
                ],
            }
        );
    }

    #[test]
    fn rejects_crops_outside_the_frame() {
        let image = Image::new(2, 2, vec![0; 16]).unwrap();
        assert!(crop(&image, 2, 0, 1, 1).is_err());
        assert!(crop(&image, 0, 0, 0, 1).is_err());
    }

    #[test]
    fn detects_a_blank_frame() {
        let blank = Image::new(2, 2, vec![0; 16]).unwrap();
        assert!(blank.is_uniform());
        let mut pixels = vec![0; 16];
        pixels[0] = 1;
        assert!(!Image::new(2, 2, pixels).unwrap().is_uniform());
    }
}
