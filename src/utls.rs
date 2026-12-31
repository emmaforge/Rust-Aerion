use anyhow::{Result, bail};
use serde::{Deserialize, Deserializer, de};
use std::fmt;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum UtlsFingerprint {
    Chrome,
    Firefox,
    Safari,
    Ios,
    Android,
    Edge,
    Qihoo360,
    Qq,
    Random,
    Randomized,
    RandomizedAlpn,
    RandomizedNoAlpn,
}

impl UtlsFingerprint {
    pub fn from_mihomo_name(value: &str) -> Result<Option<Self>> {
        let value = value.trim();
        let normalized = value.to_ascii_lowercase().replace(['-', '_'], "");
        if value.is_empty()
            || normalized == "none"
            || normalized == "unsafe"
            || normalized == "golang"
            || normalized == "hellogolang"
        {
            return Ok(None);
        }
        Ok(Some(value.parse()?))
    }

    pub fn as_mihomo_name(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
            Self::Ios => "ios",
            Self::Android => "android",
            Self::Edge => "edge",
            Self::Qihoo360 => "360",
            Self::Qq => "qq",
            Self::Random => "random",
            Self::Randomized => "randomized",
            Self::RandomizedAlpn => "randomizedalpn",
            Self::RandomizedNoAlpn => "randomizednoalpn",
        }
    }

    pub fn as_utls_client_hello_id(self) -> &'static str {
        match self {
            Self::Chrome => "HelloChrome_133",
            Self::Firefox => "HelloFirefox_148",
            Self::Safari => "HelloSafari_26_3",
            Self::Ios => "HelloIOS_14",
            Self::Android => "HelloAndroid_11_OkHttp",
            Self::Edge => "HelloEdge_106",
            Self::Qihoo360 => "Hello360_11_0",
            Self::Qq => "HelloQQ_11_1",
            Self::Random | Self::Randomized => "HelloRandomized",
            Self::RandomizedAlpn => "HelloRandomizedALPN",
            Self::RandomizedNoAlpn => "HelloRandomizedNoALPN",
        }
    }

    pub fn is_randomized(self) -> bool {
        matches!(
            self,
            Self::Random | Self::Randomized | Self::RandomizedAlpn | Self::RandomizedNoAlpn
        )
    }

    pub fn rustls_alpn_protocols(self) -> Vec<Vec<u8>> {
        match self {
            Self::RandomizedNoAlpn => Vec::new(),
            Self::Safari
            | Self::Ios
            | Self::Chrome
            | Self::Firefox
            | Self::Android
            | Self::Edge
            | Self::Qihoo360
            | Self::Qq
            | Self::Random
            | Self::Randomized
            | Self::RandomizedAlpn => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        }
    }

    pub fn rustls_profile_note(self) -> &'static str {
        match self {
            Self::RandomizedNoAlpn => {
                "rustls profile with no ALPN; ClientHello extension order is still rustls"
            }
            _ => {
                "rustls profile with browser-like ALPN; ClientHello extension order is still rustls"
            }
        }
    }
}

impl FromStr for UtlsFingerprint {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let normalized = value.trim().to_ascii_lowercase().replace(['-', '_'], "");
        // A known family name may carry a version / variant
        // suffix (`chrome106`, `HelloChrome_106_Shuffle`,
        // `chrome_psk_shuffle`, `safari26_3`), but an arbitrary
        // prefix match (`chromeXYZ`, `firefox-foo`) is a typo
        // and must error instead of silently picking a profile.
        fn family<'a>(value: &'a str, names: &[&str]) -> Option<&'a str> {
            names.iter().find_map(|name| value.strip_prefix(name))
        }
        fn valid_suffix(suffix: &str) -> bool {
            let digits = suffix
                .strip_suffix("pskshuffle")
                .or_else(|| suffix.strip_suffix("shuffle"))
                .or_else(|| suffix.strip_suffix("psk"))
                .unwrap_or(suffix);
            suffix.is_empty()
                || suffix == "auto"
                || suffix == "shuffle"
                || suffix == "psk"
                || suffix == "pskshuffle"
                || suffix == "okhttp"
                || (!digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
                || (digits.strip_suffix("okhttp").is_some_and(|head| {
                    !head.is_empty() && head.bytes().all(|byte| byte.is_ascii_digit())
                }))
        }
        let matched = |names: &[&str]| family(&normalized, names).is_some_and(valid_suffix);
        match normalized.as_str() {
            _ if matched(&["hellochrome", "chrome"]) => Ok(Self::Chrome),
            _ if matched(&["hellofirefox", "firefox"]) => Ok(Self::Firefox),
            _ if matched(&["hellosafari", "safari"]) => Ok(Self::Safari),
            _ if matched(&["helloios", "ios"]) => Ok(Self::Ios),
            "okhttp" => Ok(Self::Android),
            _ if matched(&["helloandroid", "android"]) => Ok(Self::Android),
            _ if matched(&["helloedge", "edge"]) => Ok(Self::Edge),
            _ if matched(&["hello360", "qihoo360", "360"]) => Ok(Self::Qihoo360),
            _ if matched(&["helloqq", "qq"]) => Ok(Self::Qq),
            "random" => Ok(Self::Random),
            "randomized" | "hellorandomized" => Ok(Self::Randomized),
            "randomizedalpn" | "hellorandomizedalpn" => Ok(Self::RandomizedAlpn),
            "randomizednoalpn" | "hellorandomizednoalpn" => Ok(Self::RandomizedNoAlpn),
            other => bail!("unsupported uTLS client fingerprint: {other}"),
        }
    }
}

impl fmt::Display for UtlsFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_mihomo_name())
    }
}

impl<'de> Deserialize<'de> for UtlsFingerprint {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

pub fn deserialize_optional_fingerprint<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<UtlsFingerprint>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    match value {
        Some(value) => UtlsFingerprint::from_mihomo_name(&value).map_err(de::Error::custom),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests;
