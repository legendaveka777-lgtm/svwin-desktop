//! Идентичность устройства: HWID (auto/custom/preset), метаданные OS/модели.

#![forbid(unsafe_code)]

use std::fmt;

/// Hardware identifier, sent to the server as-is (X-HWID header, JWT `hwid` claim).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Hwid(String);

impl Hwid {
    /// Returns the HWID as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Hwid {
    /// The HWID identifies (and links) the device, so `Debug` never prints it;
    /// read it explicitly with [`Hwid::as_str`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hwid([redacted])")
    }
}

impl fmt::Display for Hwid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// How the HWID is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwidMode {
    /// Derive from the platform device id (`android_id` on Android), verbatim.
    Auto,
    /// Use the user-provided value (trimmed; default `"1"`).
    Custom,
    /// Use a bundled preset value, verbatim.
    Preset,
}

/// User-facing identity settings.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityConfig {
    pub mode: HwidMode,
    pub custom_value: Option<String>,
    pub preset_value: Option<String>,
}

impl fmt::Debug for IdentityConfig {
    /// `custom_value`/`preset_value` are HWIDs (or WHID-like values): only
    /// their presence is printed, never the value.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Redacted;
        impl fmt::Debug for Redacted {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("[redacted]")
            }
        }
        f.debug_struct("IdentityConfig")
            .field("mode", &self.mode)
            .field(
                "custom_value",
                &self.custom_value.as_ref().map(|_| Redacted),
            )
            .field(
                "preset_value",
                &self.preset_value.as_ref().map(|_| Redacted),
            )
            .finish()
    }
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            mode: HwidMode::Custom,
            custom_value: Some("1".to_string()),
            preset_value: None,
        }
    }
}

/// Reasons why HWID resolution can fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    /// `Auto` mode was selected but no `android_id` was supplied.
    MissingAndroidId,
    /// `Custom` mode was selected but the value is empty.
    MissingCustomValue,
    /// `Preset` mode was selected but the value is empty.
    MissingPresetValue,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::MissingAndroidId => "android_id is missing or empty in Auto mode",
            Self::MissingCustomValue => "custom HWID value is missing or empty",
            Self::MissingPresetValue => "preset HWID value is missing or empty",
        };
        f.write_str(message)
    }
}

impl std::error::Error for IdentityError {}

/// Resolves the HWID for the given configuration.
///
/// No hashing or normalization is applied: the selected value is passed through
/// verbatim, except that `Custom` values are trimmed (and whitespace-only values
/// are rejected). `Auto` and `Preset` values are checked for blankness but kept
/// exactly as supplied.
pub fn resolve(config: &IdentityConfig, android_id: Option<&str>) -> Result<Hwid, IdentityError> {
    match config.mode {
        HwidMode::Custom => {
            let value = config
                .custom_value
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(IdentityError::MissingCustomValue)?;
            Ok(Hwid(value.to_owned()))
        }
        HwidMode::Auto => {
            let value = android_id
                .filter(|value| !value.trim().is_empty())
                .ok_or(IdentityError::MissingAndroidId)?;
            Ok(Hwid(value.to_owned()))
        }
        HwidMode::Preset => {
            let value = config
                .preset_value
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .ok_or(IdentityError::MissingPresetValue)?;
            Ok(Hwid(value.to_owned()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(mode: HwidMode, custom: Option<&str>, preset: Option<&str>) -> IdentityConfig {
        IdentityConfig {
            mode,
            custom_value: custom.map(str::to_string),
            preset_value: preset.map(str::to_string),
        }
    }

    #[test]
    fn default_config_resolves_to_one() {
        let hwid = resolve(&IdentityConfig::default(), None).unwrap();
        assert_eq!(hwid.as_str(), "1");
        assert_eq!(hwid.to_string(), "1");
    }

    #[test]
    fn custom_overrides_android_id() {
        let c = cfg(HwidMode::Custom, Some("my-hwid"), None);
        assert_eq!(resolve(&c, Some("android-42")).unwrap().as_str(), "my-hwid");
    }

    #[test]
    fn auto_uses_android_id_verbatim() {
        let c = cfg(HwidMode::Auto, None, None);
        assert_eq!(
            resolve(&c, Some("AbC-123=xyz")).unwrap().as_str(),
            "AbC-123=xyz"
        );
    }

    #[test]
    fn auto_without_android_id_fails() {
        let c = cfg(HwidMode::Auto, None, None);
        assert_eq!(resolve(&c, None), Err(IdentityError::MissingAndroidId));
        assert_eq!(
            resolve(&c, Some("")).unwrap_err(),
            IdentityError::MissingAndroidId
        );
        assert_eq!(
            resolve(&c, Some("   ")).unwrap_err(),
            IdentityError::MissingAndroidId
        );
    }

    #[test]
    fn empty_or_whitespace_custom_fails() {
        assert_eq!(
            resolve(&cfg(HwidMode::Custom, None, None), None).unwrap_err(),
            IdentityError::MissingCustomValue
        );
        assert_eq!(
            resolve(&cfg(HwidMode::Custom, Some(""), None), None).unwrap_err(),
            IdentityError::MissingCustomValue
        );
        assert_eq!(
            resolve(&cfg(HwidMode::Custom, Some("   \t\n"), None), None).unwrap_err(),
            IdentityError::MissingCustomValue
        );
    }

    #[test]
    fn custom_is_trimmed() {
        let c = cfg(HwidMode::Custom, Some("  abc  "), None);
        assert_eq!(resolve(&c, None).unwrap().as_str(), "abc");
    }

    #[test]
    fn custom_preserves_case_and_symbols() {
        let c = cfg(HwidMode::Custom, Some("AbC-123=xyz"), None);
        assert_eq!(resolve(&c, None).unwrap().as_str(), "AbC-123=xyz");
    }

    #[test]
    fn custom_preserves_unicode() {
        let c = cfg(HwidMode::Custom, Some("устройство-₽-日本語"), None);
        assert_eq!(resolve(&c, None).unwrap().as_str(), "устройство-₽-日本語");
    }

    #[test]
    fn preset_requires_value() {
        assert_eq!(
            resolve(&cfg(HwidMode::Preset, None, None), None).unwrap_err(),
            IdentityError::MissingPresetValue
        );
        assert_eq!(
            resolve(&cfg(HwidMode::Preset, None, Some("  ")), None).unwrap_err(),
            IdentityError::MissingPresetValue
        );
    }

    #[test]
    fn preset_used_verbatim() {
        let c = cfg(HwidMode::Preset, None, Some(" Preset-01 "));
        assert_eq!(
            resolve(&c, Some("android")).unwrap().as_str(),
            " Preset-01 "
        );
    }

    #[test]
    fn errors_have_display_messages() {
        for err in [
            IdentityError::MissingAndroidId,
            IdentityError::MissingCustomValue,
            IdentityError::MissingPresetValue,
        ] {
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn debug_never_prints_the_hwid() {
        let hwid = resolve(
            &cfg(HwidMode::Custom, Some("super-secret-hwid"), None),
            None,
        )
        .expect("resolve");
        let debug = format!("{hwid:?}");
        assert!(!debug.contains("super-secret-hwid"), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");

        let config = cfg(
            HwidMode::Custom,
            Some("super-secret-hwid"),
            Some("preset-secret"),
        );
        let debug = format!("{config:?}");
        assert!(!debug.contains("super-secret-hwid"), "{debug}");
        assert!(!debug.contains("preset-secret"), "{debug}");
        assert!(debug.contains("Custom"), "{debug}");
    }

    #[test]
    fn resolved_hwid_is_stable_across_clones_and_threads() {
        let config = cfg(HwidMode::Custom, Some("  stable-hwid  "), None);
        let first = resolve(&config, None).expect("resolve");
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let config = config.clone();
                std::thread::spawn(move || {
                    resolve(&config, None).expect("resolve").as_str().to_owned()
                })
            })
            .collect();
        for handle in handles {
            assert_eq!(handle.join().expect("thread"), "stable-hwid");
        }
        assert_eq!(first.as_str(), "stable-hwid");
        assert_eq!(first, first.clone());
    }

    #[test]
    fn huge_values_are_kept_without_panicking() {
        let giant = "x".repeat(4 * 1024 * 1024);
        let hwid = resolve(&cfg(HwidMode::Custom, Some(&giant), None), None).expect("resolve");
        assert_eq!(hwid.as_str().len(), giant.len());
        // Control characters pass `resolve` (wire validation is a separate
        // layer), but they never panic here.
        let hwid = resolve(&cfg(HwidMode::Custom, Some("a\r\nb\0c"), None), None).expect("resolve");
        assert_eq!(hwid.as_str(), "a\r\nb\0c");
    }
}
