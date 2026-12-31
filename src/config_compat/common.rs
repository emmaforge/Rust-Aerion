//! Helpers shared by the JSON-based compatibility parsers (sing-box and Xray).
//!
//! Both formats deserialize into `serde_json` values, so these utilities can be
//! reused verbatim instead of being duplicated in each module.

use crate::config_compat::mihomo::OneOrManyStrings;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use std::net::{IpAddr, Ipv4Addr};

/// R10 compat warn: a missing credential field silently becomes
/// an empty string (behavior unchanged); name the field so the
/// operator can find the typo instead of debugging auth failures.
pub(crate) fn warn_if_empty_credential(field: &str, value: String) -> String {
    if value.is_empty() {
        tracing::warn!(
            "compat config credential field {field} is missing/empty; using empty value"
        );
    }
    value
}

/// R10 compat warn: duplicate proxy/outbound names resolve
/// first-wins (behavior unchanged); name the duplicate.
/// audit18 L24: compile-time sweep so duplicates warn even
/// when nothing ever looks the name up (lookup-time warn
/// alone missed unreferenced duplicates and cross-class
/// proxy/group collisions). First-wins semantics unchanged.
pub(crate) fn bounded_identity(name: &str) -> String {
    // audit20 L08: bounded identity for the warn-once set/log.
    if name.len() > 128 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        name.hash(&mut hasher);
        format!(
            "{}…(len {}, hash {:016x})",
            name.chars().take(64).collect::<String>(),
            name.len(),
            hasher.finish()
        )
    } else {
        name.to_string()
    }
}

fn dup_warn_once(kind: &str, name: &str, _count: usize) -> bool {
    // audit20 L08 + audit21 L07: capped warn-once set shared by
    // sweep and lookup; key excludes count (2->3 must not
    // re-warn) and kind separates exact/trim/case namespaces
    // (a real name "trim:x" cannot suppress a trim warning).
    static WARNED: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<(String, String)>>,
    > = std::sync::OnceLock::new();
    static CAP_WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let warned = WARNED.get_or_init(|| std::sync::Mutex::new(Default::default()));
    let mut set = warned.lock().unwrap_or_else(|e| e.into_inner());
    let key = (kind.to_string(), bounded_identity(name));
    if set.contains(&key) {
        return false;
    }
    if set.len() >= 512 {
        drop(set);
        if !CAP_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::warn!(
                "compat config duplicate-name warnings capped at 512; further duplicates suppressed"
            );
        }
        return false;
    }
    set.insert(key)
}

/// audit21 L07: bounded field-name list for errors/logs
/// (first 5 bounded identities + total count).
pub(crate) fn bounded_field_list<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let names: Vec<&str> = names.collect();
    let shown: Vec<String> = names.iter().take(5).map(|n| bounded_identity(n)).collect();
    if names.len() > 5 {
        format!(
            "{shown:?} (+{} more, {} total)",
            names.len() - 5,
            names.len()
        )
    } else {
        format!("{shown:?}")
    }
}

pub(crate) fn warn_all_duplicate_names<'a>(kind: &str, names: impl Iterator<Item = &'a str>) {
    let mut exact: std::collections::BTreeMap<String, usize> = Default::default();
    let mut trimmed_variants: std::collections::BTreeMap<
        String,
        std::collections::BTreeSet<String>,
    > = Default::default();
    let mut lowered: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        Default::default();
    for name in names {
        // audit21 L07: tables keyed by bounded identity, not
        // full name strings (config-size-bounded but pinned).
        *exact.entry(bounded_identity(name)).or_default() += 1;
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            trimmed_variants
                .entry(bounded_identity(trimmed))
                .or_default()
                .insert(bounded_identity(name));
            // audit20 L08: Unicode lowercase, not ASCII-only.
            lowered
                .entry(bounded_identity(&trimmed.to_lowercase()))
                .or_default()
                .insert(bounded_identity(trimmed));
        }
    }
    for (name, count) in &exact {
        if *count > 1 && dup_warn_once(kind, name, *count) {
            if name.is_empty() {
                tracing::warn!(
                    "compat config has {count} {kind} entries with an empty name; the first one wins"
                );
            } else {
                tracing::warn!(
                    "compat config has {count} {kind} entries named {:?}; the first one wins",
                    bounded_identity(name)
                );
            }
        }
    }
    // audit20 L08: padded variants are NOT lookup duplicates
    // (routing matches exactly) -- say so instead of claiming
    // first-wins for a name lookup will not hit.
    for (trimmed, variants) in &trimmed_variants {
        if variants.len() > 1 && dup_warn_once(&format!("{kind}-trim"), trimmed, variants.len()) {
            let shown = bounded_field_list(variants.iter().map(String::as_str));
            tracing::warn!(
                "compat config {kind} names {shown} differ only by surrounding whitespace; routing matches exactly, so each spelling is a distinct name"
            );
        }
    }
    for (lower, variants) in &lowered {
        if variants.len() > 1 && dup_warn_once(&format!("{kind}-case"), lower, variants.len()) {
            let shown = bounded_field_list(variants.iter().map(String::as_str));
            tracing::warn!(
                "compat config {kind} names {shown} differ only by case; routing matches exactly"
            );
        }
    }
}

pub(crate) fn warn_if_duplicate_name(kind: &str, name: &str, count: usize) {
    if count > 1 && dup_warn_once(kind, name, count) {
        tracing::warn!(
            "compat config has {count} {kind} entries named {:?}; the first one wins",
            bounded_identity(name)
        );
    }
}

/// Normalizes an optional ALPN list into trimmed, non-empty protocol strings.
/// audit23 M5: alpn written but every entry placeholder
/// (`alpn: []`, `alpn: [""]`) is explicit, not absent; callers
/// must reject it instead of silently using the default ALPN.
pub(crate) fn alpn_explicit_empty(alpn: Option<&OneOrManyStrings>) -> bool {
    // audit26 L09: mixed empty element beside real entries is
    // also an explicit placeholder (checked callers fail loud).
    let Some(alpn) = alpn else { return false };
    let raw = alpn.to_vec();
    raw.iter().any(|v| v.trim().is_empty())
}

pub(crate) fn alpn_values(alpn: Option<&OneOrManyStrings>) -> Vec<String> {
    let raw = alpn.map(OneOrManyStrings::to_vec).unwrap_or_default();
    if raw.iter().any(|v| v.trim().is_empty()) && raw.iter().any(|v| !v.trim().is_empty()) {
        // audit26 L09: unchecked callers at least warn once.
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            tracing::warn!(
                "alpn list has an empty placeholder element beside real entries; dropping it"
            )
        });
    }
    raw.into_iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect()
}

/// Returns whether a JSON value carries any meaningful data.
/// Explicit `false`/`0` count: they are settings, and treating
/// them as absent silently ignored unsupported fields set to
/// false/0. Only null / empty-or-whitespace string / recursively
/// empty containers are placeholders.
pub(crate) fn value_has_data(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(_) => true,
        Value::Number(_) => true,
        Value::String(value) => !value.trim().is_empty(),
        // Recursive for containers of placeholders: [null] /
        // {"a": null} carry no more meaning than null itself.
        // [0] / {"a": 0} DO count as data here (Number above);
        // known-default 0/false placeholders are handled by the
        // format-specific layer (see xray's
        // value_is_default_placeholder), not by weakening this.
        Value::Array(value) => value.iter().any(value_has_data),
        Value::Object(value) => value.values().any(value_has_data),
    }
}

/// Rejects a configuration object that still carries
/// unrecognized fields with data. Empty placeholders (null /
/// empty string / empty containers) are treated as absent,
/// matching the docs and the Xray surface (audit13 L-10);
/// explicit false/0 still count as data.
pub(crate) fn ensure_no_extra_fields(owner: &str, extra: &Map<String, Value>) -> Result<()> {
    let unsupported: Vec<&String> = extra
        .iter()
        .filter(|(_, value)| value_has_data(value))
        .map(|(key, _)| key)
        .collect();
    ensure!(
        unsupported.is_empty(),
        "{owner} has unsupported fields {}",
        bounded_field_list(unsupported.iter().map(|s| s.as_str()))
    );
    Ok(())
}

/// Parses a listen address, accepting the usual wildcard/loopback shorthands.
pub(crate) fn parse_listen_ip(format: &str, value: &str) -> Result<IpAddr> {
    let value = value.trim();
    match value {
        "0.0.0.0" => Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        "" => anyhow::bail!("{format} listen address must not be empty"),
        // Deliberately IPv4 loopback (sing-box/mihomo listen
        // shorthand); "::1" parses as an explicit v6 listen.
        "localhost" => Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        value => value
            .parse()
            .with_context(|| format!("parse {format} listen address {value}")),
    }
}

/// audit18 L23: bool field where null is a placeholder for
/// the default (docs promise), not a serde error.
fn parse_bool_value<'de, D>(deserializer: D, default: bool) -> std::result::Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    // audit20 L07: YAML 1.1 bool spellings (yes/on) arrive as
    // strings under serde_yaml's 1.2 schema; upstream Go yaml
    // reads them as bools. Empty string is a placeholder.
    match Option::<Value>::deserialize(deserializer)? {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(v)) => Ok(v),
        Some(Value::String(text)) => match text.trim().to_ascii_lowercase().as_str() {
            "" => Ok(default),
            // audit32 L5: same spelling table as the Flux
            // wire/panel bool_spelling (enabled/disabled
            // read the same at the typed layer).
            "true" | "yes" | "on" | "1" | "enabled" => Ok(true),
            "false" | "no" | "off" | "0" | "none" | "disabled" => Ok(false),
            // audit21 L07: never echo the full value (a
            // credential pasted into a bool field).
            _ => Err(serde::de::Error::custom(format!(
                "invalid boolean value {:?}",
                bounded_identity(text.trim())
            ))),
        },
        // audit32 L5: any finite nonzero number is true,
        // matching bool_spelling (tls_binding: 2 no longer
        // louds while enabled: 2 reads true).
        Some(Value::Number(n)) => match n.as_f64().filter(|f| f.is_finite()) {
            Some(f) => Ok(f != 0.0),
            None => Err(serde::de::Error::custom("invalid boolean number")),
        },
        Some(_) => Err(serde::de::Error::custom("expected a boolean")),
    }
}

/// audit24 M1: bool *condition* field (ip_is_private etc.).
/// Written placeholder (""/[]/{}) must fail loud instead of
/// reading as false and vanishing from the catch-all guard;
/// null/absent stays None (placeholder-as-absent promise).
pub(crate) fn deserialize_bool_condition<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<Value>::deserialize(deserializer)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(v)) => Ok(Some(v)),
        Some(Value::String(text)) => match text.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "1" | "enabled" => Ok(Some(true)),
            "false" | "no" | "off" | "0" | "none" | "disabled" => Ok(Some(false)),
            _ => Err(serde::de::Error::custom(
                "boolean condition written as placeholder/invalid value",
            )),
        },
        Some(Value::Number(n)) => match n.as_f64().filter(|f| f.is_finite()) {
            Some(f) => Ok(Some(f != 0.0)),
            None => Err(serde::de::Error::custom("invalid boolean number")),
        },
        Some(_) => Err(serde::de::Error::custom(
            "boolean condition written as placeholder container",
        )),
    }
}

/// audit24 M4: explicit empty users container (`users: []`,
/// `[null]`, `[{}]`) is not absent users, even beside top-level
/// credentials. null stays absent (placeholder promise).
pub(crate) fn deserialize_explicit_users<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    match Option::<Value>::deserialize(deserializer)? {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            // audit25 M5/L13: empty container AND any mixed
            // placeholder element fail loud (not warn-ignore).
            if items.is_empty() || items.iter().any(|item| !value_has_data(item)) {
                return Err(serde::de::Error::custom(
                    "explicit empty users placeholder container is not absent; remove users or list a user",
                ));
            }
            serde_json::from_value(Value::Array(items)).map_err(serde::de::Error::custom)
        }
        Some(_) => Err(serde::de::Error::custom("users must be a list")),
    }
}

/// audit25 M6: bool modifier (invert) where a written
/// placeholder (""/[]/{}) fails loud instead of reading false;
/// null/absent stays false.
pub(crate) fn deserialize_bool_strict_default<'de, D>(
    deserializer: D,
) -> std::result::Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(deserialize_bool_condition(deserializer)?.unwrap_or(false))
}

pub(crate) fn deserialize_bool_default<'de, D>(
    deserializer: D,
) -> std::result::Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    parse_bool_value(deserializer, false)
}

/// audit20 L07: null-as-default for container/string/section
/// fields (docs placeholder promise), same shape as the bool
/// helpers. Required fields keep failing as missing.
pub(crate) fn deserialize_null_default<'de, D, T>(
    deserializer: D,
) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + serde::de::DeserializeOwned,
{
    // audit21 L06: empty string is a placeholder like null.
    match Option::<Value>::deserialize(deserializer)? {
        None | Some(Value::Null) => Ok(T::default()),
        Some(Value::String(text)) if text.trim().is_empty() => Ok(T::default()),
        Some(value) => serde_json::from_value(value).map_err(serde::de::Error::custom),
    }
}

/// YAML twin of `deserialize_null_default` for the mihomo
/// entry: capturing through serde_json::Value rejected a
/// tagged YAML value (`<<: !tag {...}` merge source,
/// audit33 L4) with "invalid type: enum, expected any
/// valid JSON value" before the merge-expansion layer
/// could unwrap it. Capture as serde_yaml::Value instead;
/// JSON input still works (JSON is a YAML subset and the
/// yaml Value visitor accepts JSON's scalar/map shapes).
pub(crate) fn deserialize_null_default_yaml<'de, D, T>(
    deserializer: D,
) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + serde::de::DeserializeOwned,
{
    match Option::<serde_yaml::Value>::deserialize(deserializer)? {
        None | Some(serde_yaml::Value::Null) => Ok(T::default()),
        Some(serde_yaml::Value::String(text)) if text.trim().is_empty() => Ok(T::default()),
        Some(value) => serde_yaml::from_value(value).map_err(serde::de::Error::custom),
    }
}

/// audit19 L10: same placeholder rule for `default_true`
/// fields -- null means the default (true), not false.
pub(crate) fn deserialize_bool_true<'de, D>(deserializer: D) -> std::result::Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    parse_bool_value(deserializer, true)
}

/// audit19 L10: numeric field where null is a placeholder for
/// the default (alterId/mtu shapes).
pub(crate) fn deserialize_usize_default<'de, D>(
    deserializer: D,
) -> std::result::Result<usize, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<Value>::deserialize(deserializer)? {
        None | Some(Value::Null) => Ok(0),
        Some(Value::String(t)) if t.trim().is_empty() => Ok(0),
        Some(v) => serde_json::from_value(v).map_err(serde::de::Error::custom),
    }
}

pub(crate) fn deserialize_u16_default<'de, D>(deserializer: D) -> std::result::Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    // audit21 L06: "" = placeholder, same as usize version.
    match Option::<Value>::deserialize(deserializer)? {
        None | Some(Value::Null) => Ok(0),
        Some(Value::String(t)) if t.trim().is_empty() => Ok(0),
        Some(v) => serde_json::from_value(v).map_err(serde::de::Error::custom),
    }
}

/// serde helper: parses an optional `u16` that may arrive as a number or string.
pub(crate) fn deserialize_optional_u16<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<u16>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    let Some(value) = value else {
        return Ok(None);
    };
    // An invalid port is an explicit deserialize error, not a
    // silent None that later surfaces as a misleading "missing
    // listen_port". Port 0 (random) is likewise rejected for a
    // server inbound.
    let port = match &value {
        Value::Number(number) => number
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| serde::de::Error::custom(format!("invalid listen port {number}")))?,
        Value::String(text) if text.trim().is_empty() => return Ok(None),
        Value::String(text) => text.trim().parse::<u16>().map_err(|_| {
            serde::de::Error::custom(format!(
                "invalid listen port {:?}",
                bounded_identity(text.trim())
            ))
        })?,
        other => {
            // audit22 L07: never echo a huge array/object whole.
            let kind = match other {
                Value::Array(_) => "array",
                Value::Object(_) => "object",
                Value::Bool(_) => "bool",
                _ => "value",
            };
            return Err(serde::de::Error::custom(format!(
                "invalid listen port ({kind})"
            )));
        }
    };
    if port == 0 {
        return Err(serde::de::Error::custom("listen port must not be 0"));
    }
    Ok(Some(port))
}
