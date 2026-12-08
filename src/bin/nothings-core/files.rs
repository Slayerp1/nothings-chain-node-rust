//! Files sent with a payment: read from disk, made small enough for a memo, and turned back
//! into pictures for the window.
//!
//! A picture (JPEG, PNG, BMP) is scaled down and saved again as JPEG at the best size and
//! quality that fit, unless it already fits as it is. Any other file is deflated by the memo
//! format itself and must fit after that. Received files are never opened by the app: the
//! owner can look at a picture in the window or save any file to disk.

use nothings_chain::attachment::{self, AttachError, Attachment, MAX_MEMO_BYTES};
use std::io::Cursor;
use std::path::Path;

/// Files larger than this are not even read.
const MAX_SOURCE_BYTES: u64 = 40 * 1024 * 1024;
/// Largest picture the window decodes, either side.
const MAX_SIDE: u32 = 12_000;
/// Room in the memo for the header, the name and the note.
const OVERHEAD: usize = 512;

/// A file ready to go, and what was done to it.
pub struct Packed {
    pub attachment: Attachment,
    /// The memo bytes.
    pub memo: Vec<u8>,
    pub original_bytes: usize,
    /// Set when the picture was scaled and saved again: (width, height, quality).
    pub reencoded: Option<(u32, u32, u8)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PackError {
    Read(String),
    /// Too big even after compressing: (bytes after, the limit).
    TooLarge(usize, usize),
    Empty,
    BadPicture,
}

impl PackError {
    pub fn text(&self, ru: bool) -> String {
        let kb = |b: usize| format!("{:.1}", b as f64 / 1024.0);
        match self {
            PackError::Read(e) => {
                if ru {
                    format!("Не удалось прочитать файл: {e}")
                } else {
                    format!("Cannot read the file: {e}")
                }
            }
            PackError::TooLarge(got, max) => {
                if ru {
                    format!(
                        "Файл не помещается в платёж: после сжатия {} КБ, а можно не больше {} КБ. Картинки уменьшаются сами; другие файлы сожмите или отправьте ссылку в заметке.",
                        kb(*got),
                        kb(*max)
                    )
                } else {
                    format!(
                        "The file does not fit in a payment: {} KB after compression, at most {} KB. Pictures are shrunk for you; shrink other files first or send a link in the note.",
                        kb(*got),
                        kb(*max)
                    )
                }
            }
            PackError::Empty => (if ru { "Файл пустой." } else { "The file is empty." }).into(),
            PackError::BadPicture => (if ru {
                "Картинку не удалось прочитать: файл повреждён или это не JPEG, PNG или BMP."
            } else {
                "Cannot read the picture: the file is damaged, or not a JPEG, PNG or BMP."
            })
            .into(),
        }
    }
}

fn is_picture(kind: &str) -> bool {
    matches!(kind, "image/jpeg" | "image/png" | "image/bmp")
}

/// Read `path` and pack it with `note` for a memo.
pub fn pack(path: &Path, note: &str) -> Result<Packed, PackError> {
    let size = std::fs::metadata(path).map_err(|e| PackError::Read(e.to_string()))?.len();
    if size > MAX_SOURCE_BYTES {
        return Err(PackError::TooLarge(size as usize, MAX_MEMO_BYTES));
    }
    let data = std::fs::read(path).map_err(|e| PackError::Read(e.to_string()))?;
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "file".into());
    pack_bytes(&name, data, note)
}

pub fn pack_bytes(name: &str, data: Vec<u8>, note: &str) -> Result<Packed, PackError> {
    if data.is_empty() {
        return Err(PackError::Empty);
    }
    let kind = attachment::kind_for(name);
    let original_bytes = data.len();
    let budget = MAX_MEMO_BYTES.saturating_sub(OVERHEAD + note.len() + name.len());
    let plain = Attachment { name: name.to_string(), kind: kind.into(), note: note.to_string(), data };
    // Small enough as it is (a JPEG or PNG under the budget is sent untouched).
    if kind != "image/bmp"
        && plain.data.len() <= budget
        && let Ok(memo) = plain.encode()
    {
        return Ok(Packed { attachment: plain, memo, original_bytes, reencoded: None });
    }
    if !is_picture(kind) {
        return match plain.encode() {
            Ok(memo) => Ok(Packed { attachment: plain, memo, original_bytes, reencoded: None }),
            Err(AttachError::TooLarge(n)) => Err(PackError::TooLarge(n, MAX_MEMO_BYTES)),
            Err(AttachError::Empty) => Err(PackError::Empty),
        };
    }
    let img = decode(&plain.data).ok_or(PackError::BadPicture)?;
    let (jpeg, w, h, q) = shrink(&img, budget).ok_or(PackError::TooLarge(plain.data.len(), MAX_MEMO_BYTES))?;
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    let a = Attachment { name: format!("{stem}.jpg"), kind: "image/jpeg".into(), note: note.to_string(), data: jpeg };
    let memo = a.encode().map_err(|e| match e {
        AttachError::TooLarge(n) => PackError::TooLarge(n, MAX_MEMO_BYTES),
        AttachError::Empty => PackError::Empty,
    })?;
    Ok(Packed { attachment: a, memo, original_bytes, reencoded: Some((w, h, q)) })
}

/// A picture from bytes, refusing huge dimensions before any pixel is decoded.
pub fn decode(bytes: &[u8]) -> Option<image::DynamicImage> {
    let mut r = image::ImageReader::new(Cursor::new(bytes)).with_guessed_format().ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(256 * 1024 * 1024);
    r.limits(limits);
    r.decode().ok()
}

/// The largest, best-looking JPEG of `img` under `budget` bytes: (bytes, width, height, quality).
fn shrink(img: &image::DynamicImage, budget: usize) -> Option<(Vec<u8>, u32, u32, u8)> {
    // Transparent parts become white rather than black.
    let rgb = {
        let rgba = img.to_rgba8();
        let mut out = image::RgbImage::new(rgba.width(), rgba.height());
        for (o, p) in out.pixels_mut().zip(rgba.pixels()) {
            let a = u16::from(p[3]);
            let mix = |c: u8| ((u16::from(c) * a + 255 * (255 - a)) / 255) as u8;
            *o = image::Rgb([mix(p[0]), mix(p[1]), mix(p[2])]);
        }
        image::DynamicImage::ImageRgb8(out)
    };
    for side in [1600u32, 1280, 1024, 800, 640, 480, 360, 240, 160] {
        let scaled = if rgb.width().max(rgb.height()) > side { rgb.thumbnail(side, side) } else { rgb.clone() };
        for q in [82u8, 72, 62, 52, 42, 32] {
            let mut buf = Vec::new();
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, q).encode_image(&scaled).ok()?;
            if buf.len() <= budget {
                return Some((buf, scaled.width(), scaled.height(), q));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noisy_png(w: u32, h: u32) -> Vec<u8> {
        let mut seed = 7u32;
        let img = image::RgbaImage::from_fn(w, h, |x, y| {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            image::Rgba([(x * 7) as u8, (y * 3) as u8, (seed >> 16) as u8, 255])
        });
        let mut out = Vec::new();
        image::DynamicImage::ImageRgba8(img).write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png).unwrap();
        out
    }

    #[test]
    fn a_big_picture_is_shrunk_to_fit_a_payment() {
        let png = noisy_png(1800, 1200);
        assert!(png.len() > MAX_MEMO_BYTES);
        let p = pack_bytes("holiday.png", png.clone(), "for you").unwrap();
        assert!(p.memo.len() <= MAX_MEMO_BYTES, "{}", p.memo.len());
        let (w, h, _) = p.reencoded.unwrap();
        assert!(w <= 1600 && h <= 1600 && w > h, "the shape is kept: {w}x{h}");
        assert_eq!(p.attachment.name, "holiday.jpg");
        let back = Attachment::decode(&p.memo).unwrap();
        assert_eq!(back.note, "for you");
        let img = decode(&back.data).unwrap();
        assert_eq!((img.width(), img.height()), (w, h));
    }

    #[test]
    fn small_files_go_as_they_are_and_large_ones_are_refused() {
        let text = b"line\n".repeat(20_000); // 100 KB that deflates to almost nothing
        let p = pack_bytes("log.txt", text.clone(), "").unwrap();
        assert!(p.reencoded.is_none() && p.memo.len() < 2_000);
        assert_eq!(Attachment::decode(&p.memo).unwrap().data, text);
        let mut noise = vec![0u8; 100_000];
        getrandom::fill(&mut noise).unwrap();
        assert!(matches!(pack_bytes("data.bin", noise, ""), Err(PackError::TooLarge(..))));
        assert_eq!(pack_bytes("x.txt", Vec::new(), "").err(), Some(PackError::Empty));
        assert_eq!(pack_bytes("broken.jpg", vec![0xff; 50_000], "").err(), Some(PackError::BadPicture));
    }
}
