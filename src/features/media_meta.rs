use image::imageops::FilterType;
use image::ImageFormat;
use std::io::Cursor;

pub struct ImageMeta {
    pub width: u32,
    pub height: u32,
    pub jpeg_thumbnail: Vec<u8>,
}

pub struct AudioMeta {
    pub seconds: u32,
    pub waveform: Vec<u8>,
}

pub fn extract_image_meta(raw: &[u8]) -> ImageMeta {
    if let Ok(img) = image::load_from_memory(raw) {
        let width = img.width();
        let height = img.height();
        let thumb = img.resize(160, 160, FilterType::Triangle);
        let mut out = Cursor::new(Vec::with_capacity(4096));
        if thumb.write_to(&mut out, ImageFormat::Jpeg).is_ok() {
            return ImageMeta {
                width,
                height,
                jpeg_thumbnail: out.into_inner(),
            };
        }
        return ImageMeta {
            width,
            height,
            jpeg_thumbnail: Vec::new(),
        };
    }

    ImageMeta {
        width: 0,
        height: 0,
        jpeg_thumbnail: Vec::new(),
    }
}

pub fn extract_audio_meta(raw: &[u8]) -> AudioMeta {
    let seconds = estimate_ogg_or_audio_seconds(raw);
    let mut waveform = vec![0u8; 64];

    if !raw.is_empty() {
        let chunk_size = (raw.len() / 64).max(1);
        for (i, bar) in waveform.iter_mut().enumerate() {
            let start = i * chunk_size;
            if start >= raw.len() {
                break;
            }
            let end = (start + chunk_size).min(raw.len());
            let slice = &raw[start..end];
            let mut sum_sq: u64 = 0;
            for &b in slice {
                let centered = (b as i64) - 128;
                sum_sq += (centered * centered) as u64;
            }
            let rms = ((sum_sq / slice.len() as u64) as f64).sqrt();
            let normalized = ((rms / 128.0) * 100.0).min(100.0) as u8;
            *bar = normalized.max(5);
        }
    }

    AudioMeta { seconds, waveform }
}

fn estimate_ogg_or_audio_seconds(raw: &[u8]) -> u32 {
    if raw.len() >= 27 && &raw[0..4] == b"OggS" {
        let mut last_granule: u64 = 0;
        let mut pos = 0;
        while pos + 27 <= raw.len() {
            if &raw[pos..pos + 4] == b"OggS" {
                let mut g_bytes = [0u8; 8];
                g_bytes.copy_from_slice(&raw[pos + 6..pos + 14]);
                let granule = u64::from_le_bytes(g_bytes);
                if granule > last_granule && granule != u64::MAX {
                    last_granule = granule;
                }
                let segments = raw[pos + 26] as usize;
                if pos + 27 + segments > raw.len() {
                    break;
                }
                let body_len: usize = raw[pos + 27..pos + 27 + segments]
                    .iter()
                    .map(|&s| s as usize)
                    .sum();
                pos += 27 + segments + body_len;
            } else {
                pos += 1;
            }
        }
        if last_granule > 0 {
            return ((last_granule / 48_000) as u32).max(1);
        }
    }

    ((raw.len() as u64 / 4000) as u32).max(1)
}
