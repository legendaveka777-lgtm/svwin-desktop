//! Country flags: embedded PNG assets, decoded once into egui textures.
//!
//! The SVGs in `assets/flags/` are the MIT-licensed sources from
//! <https://github.com/lipis/flag-icons>; the PNGs next to them are rendered
//! from those SVGs at 80x60 and embedded with `include_bytes!` (no network at
//! runtime). Unknown countries fall back to the ISO badge in the caller.

use std::collections::HashMap;

use eframe::egui::{self, ColorImage, TextureHandle, TextureOptions, Vec2, vec2};

/// PNG bytes of a 4x3 flag for an ISO 3166-1 alpha-2 code.
pub fn png(iso: &str) -> Option<&'static [u8]> {
    Some(match iso.to_ascii_uppercase().as_str() {
        "AE" => include_bytes!("../../assets/flags/ae.png"),
        "AR" => include_bytes!("../../assets/flags/ar.png"),
        "AT" => include_bytes!("../../assets/flags/at.png"),
        "BG" => include_bytes!("../../assets/flags/bg.png"),
        "BR" => include_bytes!("../../assets/flags/br.png"),
        "BY" => include_bytes!("../../assets/flags/by.png"),
        "CA" => include_bytes!("../../assets/flags/ca.png"),
        "CH" => include_bytes!("../../assets/flags/ch.png"),
        "CY" => include_bytes!("../../assets/flags/cy.png"),
        "CZ" => include_bytes!("../../assets/flags/cz.png"),
        "DE" => include_bytes!("../../assets/flags/de.png"),
        "DK" => include_bytes!("../../assets/flags/dk.png"),
        "EE" => include_bytes!("../../assets/flags/ee.png"),
        "ES" => include_bytes!("../../assets/flags/es.png"),
        "FI" => include_bytes!("../../assets/flags/fi.png"),
        "FR" => include_bytes!("../../assets/flags/fr.png"),
        "GB" => include_bytes!("../../assets/flags/gb.png"),
        "GR" => include_bytes!("../../assets/flags/gr.png"),
        "HK" => include_bytes!("../../assets/flags/hk.png"),
        "HR" => include_bytes!("../../assets/flags/hr.png"),
        "HU" => include_bytes!("../../assets/flags/hu.png"),
        "IE" => include_bytes!("../../assets/flags/ie.png"),
        "IN" => include_bytes!("../../assets/flags/in.png"),
        "IS" => include_bytes!("../../assets/flags/is.png"),
        "IT" => include_bytes!("../../assets/flags/it.png"),
        "JP" => include_bytes!("../../assets/flags/jp.png"),
        "KR" => include_bytes!("../../assets/flags/kr.png"),
        "KZ" => include_bytes!("../../assets/flags/kz.png"),
        "LT" => include_bytes!("../../assets/flags/lt.png"),
        "LV" => include_bytes!("../../assets/flags/lv.png"),
        "MD" => include_bytes!("../../assets/flags/md.png"),
        "MK" => include_bytes!("../../assets/flags/mk.png"),
        "NL" => include_bytes!("../../assets/flags/nl.png"),
        "NO" => include_bytes!("../../assets/flags/no.png"),
        "PL" => include_bytes!("../../assets/flags/pl.png"),
        "PT" => include_bytes!("../../assets/flags/pt.png"),
        "RO" => include_bytes!("../../assets/flags/ro.png"),
        "RS" => include_bytes!("../../assets/flags/rs.png"),
        "RU" => include_bytes!("../../assets/flags/ru.png"),
        "SE" => include_bytes!("../../assets/flags/se.png"),
        "SG" => include_bytes!("../../assets/flags/sg.png"),
        "SI" => include_bytes!("../../assets/flags/si.png"),
        "SK" => include_bytes!("../../assets/flags/sk.png"),
        "TR" => include_bytes!("../../assets/flags/tr.png"),
        "TW" => include_bytes!("../../assets/flags/tw.png"),
        "UA" => include_bytes!("../../assets/flags/ua.png"),
        "US" => include_bytes!("../../assets/flags/us.png"),
        _ => return None,
    })
}

/// Size of a flag in the server list and the selected-server header.
pub const SIZE: Vec2 = vec2(20.0, 14.0);
/// Corner radius of a flag image.
const RADIUS: u8 = 2;

/// Decoded flag textures, loaded lazily and kept for the window's lifetime.
#[derive(Default)]
pub struct FlagTextures {
    textures: HashMap<String, TextureHandle>,
}

impl FlagTextures {
    fn texture(&mut self, ctx: &egui::Context, iso: &str) -> Option<&TextureHandle> {
        let key = iso.to_ascii_uppercase();
        if !self.textures.contains_key(&key) {
            let image = decode(png(&key)?)?;
            let handle = ctx.load_texture(format!("flag-{key}"), image, TextureOptions::LINEAR);
            self.textures.insert(key.clone(), handle);
        }
        self.textures.get(&key)
    }

    /// Paints the flag of `iso` into an already allocated `rect`.
    ///
    /// Returns `false` when the code is unknown and the caller should draw
    /// its ISO badge fallback instead.
    pub fn paint(&mut self, ui: &mut egui::Ui, iso: &str, rect: egui::Rect) -> bool {
        let ctx = ui.ctx().clone();
        let Some(texture) = self.texture(&ctx, iso) else {
            return false;
        };
        let image = egui::Image::new(texture)
            .fit_to_exact_size(rect.size())
            .corner_radius(RADIUS);
        ui.put(rect, image);
        true
    }

    /// Adds the flag of `iso` inline; `false` when there is no asset.
    pub fn inline(&mut self, ui: &mut egui::Ui, iso: &str) -> bool {
        let ctx = ui.ctx().clone();
        let Some(texture) = self.texture(&ctx, iso) else {
            return false;
        };
        ui.add(
            egui::Image::new(texture)
                .fit_to_exact_size(SIZE)
                .corner_radius(RADIUS),
        );
        true
    }
}

/// Decodes an embedded RGB(A) 8-bit PNG into an egui image.
fn decode(bytes: &[u8]) -> Option<ColorImage> {
    let decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    let mut reader = decoder.read_info().ok()?;
    let mut buffer = vec![0; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buffer).ok()?;
    if info.bit_depth != png::BitDepth::Eight {
        return None;
    }
    let size = [info.width as usize, info.height as usize];
    match info.color_type {
        png::ColorType::Rgba => {
            buffer.truncate(info.buffer_size());
            Some(ColorImage::from_rgba_unmultiplied(size, &buffer))
        }
        png::ColorType::Rgb => {
            let rgba: Vec<u8> = buffer[..info.buffer_size()]
                .as_chunks::<3>()
                .0
                .iter()
                .flat_map(|pixel| [pixel[0], pixel[1], pixel[2], 255])
                .collect();
            Some(ColorImage::from_rgba_unmultiplied(size, &rgba))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_flags_decode_and_unknown_ones_do_not() {
        for iso in ["SE", "DE", "US", "HK", "ru"] {
            let bytes = png(iso).expect("flag asset");
            let image = decode(bytes).expect("decodable png");
            assert_eq!(image.resolution(), [80, 60]);
        }
        assert!(png("XX").is_none());
    }
}
