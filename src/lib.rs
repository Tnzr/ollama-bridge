use anyhow::{anyhow, Context};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use bytes::BytesMut;
use futures_util::StreamExt;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    fs,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use thiserror::Error;
use time::macros::format_description;
use tokio::net::lookup_host;
use url::Url;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_ERROR_BYTES: usize = 4 * 1024;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("{0}")]
    Message(String),
}

fn config_err(message: impl Into<String>) -> ConfigError {
    ConfigError::Message(message.into())
}

#[derive(Clone, Debug)]
pub struct ProviderSpec {
    pub name: &'static str,
    pub base: &'static str,
    pub key_env: &'static str,
    pub auth_keys: &'static [&'static str],
    pub models: &'static [&'static str],
    pub default_model: &'static str,
}

pub const PROVIDERS: &[ProviderSpec] = &[
    ProviderSpec {
        name: "opencode",
        base: "https://opencode.ai/zen/v1",
        key_env: "OPENCODE_API_KEY",
        auth_keys: &["opencode", "opencode-zen", "zen"],
        models: &[
            "deepseek-v4.1-flash-free",
            "mimo-v2.6-flash-free",
            "big-pickle",
            "iceman-free",
            "jev-1.13-free",
            "nemotron-3.5-super-vl-free",
            "nemotron-3.5-lightning-free",
            "muse-ember-1.1-free",
            "flint-v1.1-free",
            "hy4-flash-free",
            "minimax-m2.5-free",
        ],
        default_model: "deepseek-v4.1-flash-free",
    },
    ProviderSpec {
        name: "deepseek",
        base: "https://api.deepseek.com/v1",
        key_env: "DEEPSEEK_API_KEY",
        auth_keys: &["deepseek"],
        models: &["deepseek-chat", "deepseek-reasoner"],
        default_model: "deepseek-chat",
    },
    ProviderSpec {
        name: "nvidia",
        base: "https://integrate.api.nvidia.com/v1",
        key_env: "NVIDIA_API_KEY",
        auth_keys: &["nvidia"],
        models: &[],
        default_model: "nvidia/llama-3.1-nemotron-70b-instruct",
    },
    ProviderSpec {
        name: "openrouter",
        base: "https://openrouter.ai/api/v1",
        key_env: "OPENROUTER_API_KEY",
        auth_keys: &["openrouter"],
        models: &[],
        default_model: "openrouter/auto",
    },
    ProviderSpec {
        name: "kilocode",
        base: "https://ai-gateway.kilo.ai/api/v1",
        key_env: "KILO_API_KEY",
        auth_keys: &["kilocode", "kilo"],
        models: &[],
        default_model: "anthropic/claude-sonnet-4.5",
    },
    ProviderSpec {
        name: "openai",
        base: "https://api.openai.com/v1",
        key_env: "OPENAI_API_KEY",
        auth_keys: &["openai"],
        models: &["gpt-4o-mini", "gpt-4o"],
        default_model: "gpt-4o-mini",
    },
];

pub fn provider_spec(name: &str) -> Option<&'static ProviderSpec> {
    PROVIDERS.iter().find(|provider| provider.name == name)
}

#[derive(Clone, Debug)]
pub struct Config {
    pub upstream: String,
    pub base: String,
    pub key_env: Option<String>,
    pub api_key: Option<String>,
    pub models: Vec<String>,
    pub default_model: String,
    pub timeout_secs: u64,
    pub allow_insecure_http: bool,
    pub allow_remote: bool,
    pub dns_pins: Option<(String, Vec<SocketAddr>)>,
}

impl Default for Config {
    fn default() -> Self {
        let spec = provider_spec("opencode").expect("opencode provider exists");
        Self {
            upstream: spec.name.to_string(),
            base: spec.base.to_string(),
            key_env: Some(spec.key_env.to_string()),
            api_key: None,
            models: spec
                .models
                .iter()
                .map(|model| (*model).to_string())
                .collect(),
            default_model: spec.default_model.to_string(),
            timeout_secs: 300,
            allow_insecure_http: false,
            allow_remote: false,
            dns_pins: None,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub client: reqwest::Client,
}

pub fn redact_bytes(body: &[u8]) -> Vec<u8> {
    let token_re = Regex::new(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}").expect("valid regex");
    token_re.replace_all(body, &b"$1[redacted]"[..]).to_vec()
}

fn replace_bytes(body: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return body.to_vec();
    }
    let mut out = Vec::with_capacity(body.len());
    let mut position = 0;
    while position < body.len() {
        if body[position..].starts_with(needle) {
            out.extend_from_slice(replacement);
            position += needle.len();
        } else {
            out.push(body[position]);
            position += 1;
        }
    }
    out
}

fn redact_bytes_with_secret(body: &[u8], secret: Option<&str>) -> Vec<u8> {
    let redacted = redact_bytes(body);
    match secret {
        Some(secret) if !secret.is_empty() => {
            replace_bytes(&redacted, secret.as_bytes(), b"[redacted]")
        }
        _ => redacted,
    }
}

pub fn secure_mkdir(path: &std::path::Path, mode: u32) -> anyhow::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    let _ = mode;
    Ok(())
}

pub fn secure_write(path: &std::path::Path, content: &str, mode: u32) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        secure_mkdir(parent, 0o700)?;
    }
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    let _ = mode;
    Ok(())
}

pub fn state_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("opencode-proxy");
        }
    }
    home_dir().join(".local/state/opencode-proxy")
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn auth_path() -> PathBuf {
    home_dir().join(".local/share/opencode/auth.json")
}

#[cfg(unix)]
fn opened_file_is_private(file: &fs::File) -> bool {
    use std::os::unix::fs::PermissionsExt;
    file.metadata()
        .map(|metadata| metadata.permissions().mode() & 0o077 == 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn opened_file_is_private(_file: &fs::File) -> bool {
    false
}

pub fn load_api_key(env_var: &str, auth_keys: &[&str]) -> Option<String> {
    if let Ok(key) = std::env::var(env_var) {
        let key = key.trim();
        if !key.is_empty() {
            return Some(key.to_string());
        }
    }
    let path = auth_path();
    let mut file = fs::File::open(&path).ok()?;
    if !opened_file_is_private(&file) {
        eprintln!(
            "[proxy] warning: {} is not verifiably owner-only; refusing to load credentials until it is chmod 600",
            path.display()
        );
        return None;
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw).ok()?;
    let data: Value = serde_json::from_str(&raw).ok()?;
    for entry_key in auth_keys {
        if let Some(entry) = data.get(*entry_key) {
            for field in ["key", "access"] {
                if let Some(value) = entry.get(field).and_then(Value::as_str) {
                    let value = value.trim();
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
        }
    }
    None
}

fn ipv4_is_non_public(octets: [u8; 4]) -> bool {
    octets[0] == 10
        || octets[0] == 127
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 169 && octets[1] == 254)
        || octets[0] == 0
}

fn ipv4_is_reserved_or_dangerous(octets: [u8; 4]) -> bool {
    octets[0] == 0
        || octets[0] >= 224
        || (octets[0] == 169 && octets[1] == 254)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
}

fn ipv6_is_non_public(segments: [u16; 8]) -> bool {
    segments == [0, 0, 0, 0, 0, 0, 0, 1]
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
}

fn ipv6_is_reserved_or_dangerous(segments: [u16; 8]) -> bool {
    segments == [0; 8]
        || (segments[0] & 0xff00) == 0xff00
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
}

fn ipv6_embedded_ipv4(addr: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    if let Some(mapped) = addr.to_ipv4_mapped() {
        return Some(mapped);
    }
    let segments = addr.segments();
    if segments[..6] == [0, 0, 0, 0, 0, 0] && segments[6] != 0 {
        return Some(std::net::Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            segments[6] as u8,
            (segments[7] >> 8) as u8,
            segments[7] as u8,
        ));
    }
    None
}

fn ip_is_non_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => ipv4_is_non_public(addr.octets()),
        IpAddr::V6(addr) => ipv6_embedded_ipv4(addr)
            .map(|embedded| ipv4_is_non_public(embedded.octets()))
            .unwrap_or_else(|| ipv6_is_non_public(addr.segments())),
    }
}

fn ip_is_dangerous(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    match ip {
        IpAddr::V4(addr) => ipv4_is_reserved_or_dangerous(addr.octets()),
        IpAddr::V6(addr) => ipv6_embedded_ipv4(addr)
            .map(|embedded| ipv4_is_reserved_or_dangerous(embedded.octets()))
            .unwrap_or_else(|| ipv6_is_reserved_or_dangerous(addr.segments())),
    }
}

#[derive(Clone, Debug)]
pub struct ValidatedUpstream {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub addrs: Vec<IpAddr>,
}

pub async fn validate_upstream_url_detailed(
    input: &str,
    allow_insecure_http: bool,
) -> Result<ValidatedUpstream, ConfigError> {
    let parsed =
        Url::parse(input).map_err(|err| config_err(format!("invalid upstream URL: {err}")))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(config_err("upstream URL must use http or https"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(config_err("upstream URL must not contain credentials"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() || parsed.path().contains(';') {
        return Err(config_err(
            "upstream URL must not contain parameters, query, or fragment",
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| config_err("upstream URL must include a hostname"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if parsed.port().is_some() && parsed.port_or_known_default().is_none() {
        return Err(config_err("upstream URL has an invalid port"));
    }

    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => {
            let resolved = lookup_host((host.as_str(), port)).await.map_err(|err| {
                config_err(format!("upstream host {host:?} does not resolve: {err}"))
            })?;
            let addrs: Vec<IpAddr> = resolved.map(|addr| addr.ip()).collect();
            if addrs.is_empty() {
                return Err(config_err(format!(
                    "upstream host {host:?} has no usable IP addresses"
                )));
            }
            addrs
        }
    };

    let mut dangerous = Vec::new();
    let mut non_public = Vec::new();
    for addr in &addrs {
        if ip_is_dangerous(*addr) {
            dangerous.push(addr.to_string());
        } else if ip_is_non_public(*addr) {
            non_public.push(addr.to_string());
        }
    }
    if !dangerous.is_empty() {
        dangerous.sort();
        dangerous.dedup();
        return Err(config_err(format!(
            "upstream URL resolves to a link-local, multicast, reserved, or unspecified address: {}",
            dangerous.join(", ")
        )));
    }
    let only_non_public = !non_public.is_empty() && non_public.len() == addrs.len();
    if parsed.scheme() == "http" && !allow_insecure_http && !only_non_public {
        return Err(config_err(
            "plain HTTP is only allowed for loopback/private upstreams or with --allow-insecure-http",
        ));
    }

    let mut normalized = parsed.clone();
    let path = normalized.path().trim_end_matches('/').to_string();
    normalized.set_path(&path);
    normalized.set_query(None);
    normalized.set_fragment(None);
    Ok(ValidatedUpstream {
        url: normalized.to_string().trim_end_matches('/').to_string(),
        host,
        port,
        addrs,
    })
}

pub async fn validate_upstream_url(
    input: &str,
    allow_insecure_http: bool,
) -> Result<String, ConfigError> {
    Ok(validate_upstream_url_detailed(input, allow_insecure_http)
        .await?
        .url)
}

pub fn is_loopback_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    if let Ok(url) = Url::parse(&format!("http://{clean}")) {
        if let Some(normalized_host) = url.host_str() {
            if let Ok(ip) = normalized_host.parse::<IpAddr>() {
                return ip.is_loopback();
            }
        }
    }
    let clean = clean.to_ascii_lowercase();
    clean == "localhost" || clean == "localhost.localdomain" || clean.ends_with(".localhost")
}

pub fn validate_listen_host(host: &str, allow_remote: bool) -> Result<(), ConfigError> {
    if allow_remote || is_loopback_host(host) {
        Ok(())
    } else {
        Err(config_err(format!(
            "refusing to listen on non-loopback host {host:?}; pass --allow-remote only on a trusted network"
        )))
    }
}

fn host_without_port(value: &str) -> &str {
    let value = value.trim();
    if value.starts_with('[') {
        return value
            .split(']')
            .next()
            .unwrap_or(value)
            .trim_start_matches('[');
    }
    value
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(value)
}

pub fn trusted_local_request(headers: &HeaderMap) -> bool {
    trusted_local_request_mode(headers, false)
}

fn trusted_local_request_mode(headers: &HeaderMap, allow_remote: bool) -> bool {
    if let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    {
        if !allow_remote && !is_loopback_host(host_without_port(host)) {
            return false;
        }
    }
    if let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    {
        let trusted = Url::parse(origin)
            .ok()
            .and_then(|url| url.host_str().map(is_loopback_host))
            .unwrap_or(false);
        if !trusted {
            return false;
        }
    }
    !headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.eq_ignore_ascii_case("cross-site"))
        .unwrap_or(false)
}

pub fn utc_now() -> String {
    time::OffsetDateTime::now_utc()
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
        ))
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn json_response(value: Value, status: StatusCode) -> Response {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    let mut response = (status, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn error_response(message: impl Into<String>, status: StatusCode) -> Response {
    json_response(json!({"error": message.into()}), status)
}

fn unauthorized_if_needed(headers: &HeaderMap, allow_remote: bool) -> Option<Response> {
    if trusted_local_request_mode(headers, allow_remote) {
        None
    } else {
        Some(error_response(
            "untrusted local request rejected",
            StatusCode::FORBIDDEN,
        ))
    }
}

async fn read_limited_response(
    response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let mut stream = response.bytes_stream();
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| format!("upstream response failed: {err}"))?;
        if out.len() + chunk.len() > limit {
            return Err(format!("response exceeds {limit} bytes"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn upstream_error(response: reqwest::Response, secret: Option<&str>) -> Response {
    let status =
        StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let body = match read_limited_response(response, MAX_ERROR_BYTES).await {
        Ok(body) => body,
        Err(_) => br#"{"error":"upstream returned an unreadable error"}"#.to_vec(),
    };
    let body = redact_bytes_with_secret(&body[..body.len().min(MAX_ERROR_BYTES)], secret);
    let mut response = (status, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn upstream_request_builder(state: &AppState, path: &str) -> reqwest::RequestBuilder {
    let url = format!("{}{}", state.config.base, path);
    let mut request = state
        .client
        .post(url)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::USER_AGENT, format!("opencode-proxy/{VERSION}"));
    if let Some(key) = &state.config.api_key {
        request = request.bearer_auth(key);
    }
    request
}

async fn list_models(state: &AppState) -> Vec<String> {
    if state.config.models.is_empty() {
        let url = format!("{}/models", state.config.base);
        let mut request = state
            .client
            .get(url)
            .header(header::USER_AGENT, format!("opencode-proxy/{VERSION}"));
        if let Some(key) = &state.config.api_key {
            request = request.bearer_auth(key);
        }
        if let Ok(response) = request.send().await {
            if response.status().is_success() {
                if let Ok(body) = read_limited_response(response, MAX_RESPONSE_BYTES).await {
                    if let Ok(data) = serde_json::from_slice::<Value>(&body) {
                        let mut ids: Vec<String> = data
                            .get("data")
                            .and_then(Value::as_array)
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(|item| item.get("id").and_then(Value::as_str))
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        ids.sort();
                        if !ids.is_empty() {
                            return ids;
                        }
                    }
                }
            }
        }
    }
    if state.config.models.is_empty() {
        vec![state.config.default_model.clone()]
    } else {
        state.config.models.clone()
    }
}

pub fn ollama_tags(models: &[String], upstream: &str) -> Value {
    json!({
        "models": models.iter().map(|model| json!({
            "name": model,
            "model": model,
            "modified_at": "2026-01-01T00:00:00Z",
            "size": 0,
            "digest": upstream,
            "details": {"family": upstream, "parameter_size": "", "quantization_level": ""}
        })).collect::<Vec<_>>()
    })
}

pub fn openai_models(models: &[String], upstream: &str) -> Value {
    json!({
        "object": "list",
        "data": models.iter().map(|model| json!({
            "id": model,
            "object": "model",
            "created": 0,
            "owned_by": upstream
        })).collect::<Vec<_>>()
    })
}

pub fn ollama_messages_to_openai(messages: &Value) -> Value {
    let mut converted = Vec::new();
    let mut tool_ids: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut synthetic_id = 0usize;
    let Some(messages) = messages.as_array() else {
        return json!([]);
    };
    for raw_message in messages {
        let mut message = raw_message.clone();
        if let Some(object) = message.as_object_mut() {
            if let Some(calls) = object.get_mut("tool_calls").and_then(Value::as_array_mut) {
                for call in calls.iter_mut() {
                    let Some(call_object) = call.as_object_mut() else {
                        continue;
                    };
                    let function_is_object = call_object
                        .get("function")
                        .map(Value::is_object)
                        .unwrap_or(false);
                    if !function_is_object {
                        continue;
                    }
                    let has_type = call_object
                        .get("type")
                        .and_then(Value::as_str)
                        .map(|value| !value.is_empty())
                        .unwrap_or(false);
                    if !has_type {
                        call_object.insert("type".to_string(), json!("function"));
                    }
                    let has_id = call_object
                        .get("id")
                        .and_then(Value::as_str)
                        .map(|value| !value.is_empty())
                        .unwrap_or(false);
                    if !has_id {
                        call_object.insert(
                            "id".to_string(),
                            json!(format!("call_ollama_{synthetic_id}")),
                        );
                        synthetic_id += 1;
                    }
                    let call_id = call_object
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let mut tool_name = None;
                    if let Some(function) = call_object
                        .get_mut("function")
                        .and_then(Value::as_object_mut)
                    {
                        tool_name = function
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        if let Some(arguments) = function.get_mut("arguments") {
                            if !arguments.is_string() {
                                *arguments = Value::String(
                                    serde_json::to_string(arguments)
                                        .unwrap_or_else(|_| "{}".to_string()),
                                );
                            }
                        } else {
                            function
                                .insert("arguments".to_string(), Value::String("{}".to_string()));
                        }
                    }
                    if let Some(name) = tool_name {
                        if !call_id.is_empty() {
                            tool_ids.entry(name).or_default().push(call_id);
                        }
                    }
                }
            }
            if object.get("role").and_then(Value::as_str) == Some("tool")
                && !object.contains_key("tool_call_id")
            {
                let tool_name = object
                    .get("tool_name")
                    .and_then(Value::as_str)
                    .or_else(|| object.get("name").and_then(Value::as_str))
                    .map(str::to_string);
                let tool_call_id = if let Some(name) = tool_name {
                    tool_ids.get_mut(&name).and_then(|ids| {
                        if ids.is_empty() {
                            None
                        } else {
                            Some(ids.remove(0))
                        }
                    })
                } else if tool_ids.values().map(Vec::len).sum::<usize>() == 1 {
                    tool_ids
                        .values_mut()
                        .find(|ids| !ids.is_empty())
                        .map(|ids| ids.remove(0))
                } else {
                    None
                }
                .unwrap_or_else(|| "call_ollama_tool_result".to_string());
                object.insert("tool_call_id".to_string(), json!(tool_call_id));
            }
            object.remove("tool_name");
        }
        converted.push(message);
    }
    Value::Array(converted)
}

pub fn openai_tool_calls_to_ollama(tool_calls: &Value) -> Result<Value, String> {
    let Some(calls) = tool_calls.as_array() else {
        return Err("upstream returned malformed tool calls".to_string());
    };
    let mut converted = calls.clone();
    for call in &mut converted {
        let Some(function) = call.get_mut("function").and_then(Value::as_object_mut) else {
            continue;
        };
        if let Some(arguments) = function.get_mut("arguments") {
            if let Some(raw) = arguments.as_str() {
                let parsed: Value = serde_json::from_str(raw)
                    .map_err(|_| "upstream returned malformed tool arguments".to_string())?;
                if !parsed.is_object() {
                    return Err("upstream returned non-object tool arguments".to_string());
                }
                *arguments = parsed;
            }
        }
    }
    Ok(Value::Array(converted))
}

pub fn ollama_chat_to_openai(payload: &Value, default_model: &str) -> Value {
    let mut out = Map::new();
    out.insert(
        "model".to_string(),
        payload
            .get("model")
            .and_then(Value::as_str)
            .filter(|model| !model.is_empty())
            .map(Value::from)
            .unwrap_or_else(|| Value::from(default_model)),
    );
    out.insert(
        "messages".to_string(),
        ollama_messages_to_openai(payload.get("messages").unwrap_or(&Value::Null)),
    );
    out.insert(
        "stream".to_string(),
        Value::from(
            payload
                .get("stream")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        ),
    );
    for key in ["tools", "tool_choice"] {
        if let Some(value) = payload.get(key) {
            out.insert(key.to_string(), value.clone());
        }
    }
    if let Some(options) = payload.get("options") {
        if let Some(temperature) = options.get("temperature") {
            out.insert("temperature".to_string(), temperature.clone());
        }
        if let Some(num_predict) = options.get("num_predict") {
            out.insert("max_tokens".to_string(), num_predict.clone());
        }
    }
    Value::Object(out)
}

pub fn openai_resp_to_ollama(data: &Value, model: &str) -> Result<Value, String> {
    let upstream_message = data
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
        .and_then(|choice| choice.get("message"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let content = upstream_message
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("");
    let tool_calls = upstream_message
        .get("tool_calls")
        .filter(|calls| {
            !calls.is_null()
                && calls
                    .as_array()
                    .map(|calls| !calls.is_empty())
                    .unwrap_or(true)
        })
        .map(openai_tool_calls_to_ollama)
        .transpose()?;
    let mut message = json!({"role": "assistant", "content": content});
    if let Some(tool_calls) = tool_calls {
        message["tool_calls"] = tool_calls;
    }
    let usage = data.get("usage").cloned().unwrap_or_else(|| json!({}));
    Ok(json!({
        "model": model,
        "created_at": utc_now(),
        "message": message,
        "done": true,
        "done_reason": "stop",
        "total_duration": 0,
        "eval_count": usage.get("completion_tokens").and_then(Value::as_u64).unwrap_or(0),
        "prompt_eval_count": usage.get("prompt_tokens").and_then(Value::as_u64).unwrap_or(0),
    }))
}

async fn handle_get(state: &AppState, path: &str) -> Response {
    if path == "/api/tags" || path == "/api/models" {
        let models = list_models(state).await;
        return json_response(ollama_tags(&models, &state.config.upstream), StatusCode::OK);
    }
    if path == "/api/version" {
        return json_response(json!({"version": VERSION}), StatusCode::OK);
    }
    if path == "/v1/models" {
        let models = list_models(state).await;
        return json_response(
            openai_models(&models, &state.config.upstream),
            StatusCode::OK,
        );
    }
    if path == "/" || path == "/api" || path == "/api/" {
        return json_response(
            json!({
                "status": "ok",
                "upstream": state.config.upstream,
                "base": state.config.base,
                "authenticated": state.config.api_key.is_some(),
            }),
            StatusCode::OK,
        );
    }
    error_response("not found", StatusCode::NOT_FOUND)
}

async fn get_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> Response {
    if let Some(response) = unauthorized_if_needed(&headers, state.config.allow_remote) {
        return response;
    }
    handle_get(&state, uri.path()).await
}

fn parse_json_body(bytes: Bytes) -> Result<Value, Response> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(error_response(
            "request too large",
            StatusCode::PAYLOAD_TOO_LARGE,
        ));
    }
    let payload: Value = serde_json::from_slice(if bytes.is_empty() { b"{}" } else { &bytes })
        .map_err(|err| error_response(format!("invalid JSON: {err}"), StatusCode::BAD_REQUEST))?;
    if !payload.is_object() {
        return Err(error_response(
            "JSON body must be an object",
            StatusCode::BAD_REQUEST,
        ));
    }
    Ok(payload)
}

fn strip_client_only_fields(payload: &mut Value) {
    let stream_enabled = payload
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(object) = payload.as_object_mut() {
        for key in ["keep_alive", "options"] {
            object.remove(key);
        }
        if !stream_enabled {
            object.remove("stream_options");
        }
    }
}

async fn upstream_send(state: &AppState, payload: &Value) -> Result<reqwest::Response, Response> {
    upstream_request_builder(state, "/chat/completions")
        .json(payload)
        .send()
        .await
        .map_err(|err| {
            error_response(
                format!(
                    "upstream request failed: {}",
                    err.without_url()
                        .to_string()
                        .split(':')
                        .next()
                        .unwrap_or("request error")
                ),
                StatusCode::BAD_GATEWAY,
            )
        })
}

async fn openai_non_streaming(state: AppState, mut payload: Value) -> Response {
    if payload
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return openai_streaming_passthrough(state, payload).await;
    }
    payload
        .as_object_mut()
        .expect("payload object")
        .insert("stream".to_string(), Value::Bool(false));
    strip_client_only_fields(&mut payload);
    let response = match upstream_send(&state, &payload).await {
        Ok(response) => response,
        Err(error) => return error,
    };
    if !response.status().is_success() {
        return upstream_error(response, state.config.api_key.as_deref()).await;
    }
    match read_limited_response(response, MAX_RESPONSE_BYTES).await {
        Ok(body) => {
            if serde_json::from_slice::<Value>(&body).is_err() {
                return error_response("upstream returned invalid JSON", StatusCode::BAD_GATEWAY);
            }
            let mut response = (StatusCode::OK, body).into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            response.headers_mut().insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            response
        }
        Err(message) => error_response(message, StatusCode::BAD_GATEWAY),
    }
}

fn response_is_json(response: &reqwest::Response) -> bool {
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            let value = value.to_ascii_lowercase();
            value.starts_with("application/json") || value.contains("+json")
        })
        .unwrap_or(false)
}

fn openai_response_to_stream_chunks(data: &Value, default_model: &str) -> Vec<Value> {
    data.get("choices")
        .and_then(Value::as_array)
        .map(|choices| {
            choices
                .iter()
                .enumerate()
                .flat_map(|(position, choice)| {
                    let mut delta = choice
                        .get("message")
                        .cloned()
                        .unwrap_or_else(|| json!({"role": "assistant", "content": ""}));
                    if let Some(tool_calls) = delta
                        .get_mut("tool_calls")
                        .and_then(Value::as_array_mut)
                    {
                        for (tool_index, tool_call) in tool_calls.iter_mut().enumerate() {
                            if let Some(object) = tool_call.as_object_mut() {
                                object
                                    .entry("index".to_string())
                                    .or_insert_with(|| json!(tool_index));
                            }
                        }
                    }
                    let index = choice
                        .get("index")
                        .and_then(Value::as_u64)
                        .unwrap_or(position as u64);
                    let base = json!({
                        "id": data.get("id").cloned().unwrap_or_else(|| json!("chatcmpl-proxy")),
                        "object": "chat.completion.chunk",
                        "created": data.get("created").cloned().unwrap_or_else(|| json!(0)),
                        "model": data.get("model").cloned().unwrap_or_else(|| json!(default_model)),
                    });
                    let mut content_chunk = base.clone();
                    content_chunk["choices"] = json!([{
                        "index": index,
                        "delta": delta,
                        "finish_reason": Value::Null,
                    }]);
                    let mut finish_chunk = base;
                    finish_chunk["choices"] = json!([{
                        "index": index,
                        "delta": {},
                        "finish_reason": choice.get("finish_reason").cloned().unwrap_or_else(|| json!("stop")),
                    }]);
                    vec![content_chunk, finish_chunk]
                })
                .collect()
        })
        .unwrap_or_default()
}

fn openai_usage_stream_chunk(data: &Value, default_model: &str) -> Value {
    json!({
        "id": data.get("id").cloned().unwrap_or_else(|| json!("chatcmpl-proxy")),
        "object": "chat.completion.chunk",
        "created": data.get("created").cloned().unwrap_or_else(|| json!(0)),
        "model": data.get("model").cloned().unwrap_or_else(|| json!(default_model)),
        "choices": [],
        "usage": data.get("usage").cloned().unwrap_or(Value::Null),
    })
}

fn openai_json_fallback_body(
    data: &Value,
    default_model: &str,
    include_usage: bool,
    secret: Option<&str>,
) -> String {
    let mut chunks = Vec::new();
    if data.get("error").is_some() {
        chunks.push(redacted_json_value(data, secret));
    } else {
        chunks.extend(openai_response_to_stream_chunks(data, default_model));
        if include_usage && data.get("usage").is_some() {
            chunks.push(openai_usage_stream_chunk(data, default_model));
        }
    }
    let mut body = String::new();
    for chunk in chunks {
        body.push_str("data: ");
        body.push_str(&serde_json::to_string(&chunk).unwrap_or_else(|_| "{}".to_string()));
        body.push_str("\n\n");
    }
    body.push_str("data: [DONE]\n\n");
    body
}

#[derive(Debug, Default)]
struct SsePassThroughFilter {
    buffer: BytesMut,
    saw_error: bool,
    secret: Option<String>,
}

impl SsePassThroughFilter {
    fn with_secret(secret: Option<String>) -> Self {
        Self {
            buffer: BytesMut::new(),
            saw_error: false,
            secret,
        }
    }

    fn push(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.buffer.extend_from_slice(bytes);
        let mut events = Vec::new();
        while let Some(position) = find_sse_boundary(&self.buffer) {
            let event = self.buffer.split_to(position.0 + position.1).to_vec();
            events.push(self.filter_event(&event));
        }
        events
    }

    fn finish(mut self) -> Vec<Vec<u8>> {
        if self.buffer.is_empty() {
            Vec::new()
        } else {
            let event = self.buffer.split().to_vec();
            vec![self.filter_event(&event)]
        }
    }

    fn filter_event(&mut self, raw: &[u8]) -> Vec<u8> {
        let text = String::from_utf8_lossy(raw);
        let data_parts: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(|data| data.strip_prefix(' ').unwrap_or(data).trim_end())
            .collect();
        let data = data_parts.join("\n");
        let error_event = text.lines().any(|line| {
            line.strip_prefix("event:")
                .map(|event| event.trim().eq_ignore_ascii_case("error"))
                .unwrap_or(false)
        });
        let json_error = serde_json::from_str::<Value>(&data)
            .ok()
            .and_then(|value| value.get("error").cloned())
            .is_some();
        if error_event || json_error {
            self.saw_error = true;
            redact_bytes_with_secret(raw, self.secret.as_deref())
        } else {
            raw.to_vec()
        }
    }
}

async fn openai_streaming_passthrough(state: AppState, mut payload: Value) -> Response {
    payload
        .as_object_mut()
        .expect("payload object")
        .insert("stream".to_string(), Value::Bool(true));
    strip_client_only_fields(&mut payload);
    let response = match upstream_send(&state, &payload).await {
        Ok(response) => response,
        Err(error) => return error,
    };
    if !response.status().is_success() {
        return upstream_error(response, state.config.api_key.as_deref()).await;
    }
    if response_is_json(&response) {
        let body = match read_limited_response(response, MAX_RESPONSE_BYTES).await {
            Ok(body) => body,
            Err(message) => return error_response(message, StatusCode::BAD_GATEWAY),
        };
        let data = match serde_json::from_slice::<Value>(&body) {
            Ok(data) => data,
            Err(_) => {
                return error_response("upstream returned invalid JSON", StatusCode::BAD_GATEWAY)
            }
        };
        let include_usage = payload
            .get("stream_options")
            .and_then(|options| options.get("include_usage"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let body = openai_json_fallback_body(
            &data,
            &state.config.default_model,
            include_usage,
            state.config.api_key.as_deref(),
        );
        let mut response = (StatusCode::OK, body).into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        response.headers_mut().insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        return response;
    }
    let stream = async_stream::stream! {
        let mut total = 0usize;
        let mut interrupted = false;
        let mut filter = SsePassThroughFilter::with_secret(state.config.api_key.clone());
        let mut upstream = response.bytes_stream();
        while let Some(chunk) = upstream.next().await {
            match chunk {
                Ok(bytes) => {
                    total += bytes.len();
                    if total > MAX_RESPONSE_BYTES {
                        interrupted = true;
                        break;
                    }
                    for event in filter.push(&bytes) {
                        yield Ok::<Bytes, std::io::Error>(Bytes::from(event));
                    }
                }
                Err(_) => {
                    interrupted = true;
                    break;
                }
            }
        }
        if interrupted {
            let error = json!({"error": {"message": "upstream stream interrupted", "type": "upstream_error"}});
            yield Ok::<Bytes, std::io::Error>(Bytes::from(format!(
                "data: {}\n\n",
                serde_json::to_string(&error).unwrap_or_else(|_| "{}".to_string())
            )));
        } else {
            for event in filter.finish() {
                yield Ok::<Bytes, std::io::Error>(Bytes::from(event));
            }
        }
    };
    let mut response = Response::new(axum::body::Body::from_stream(stream));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn redacted_json_value(value: &Value, secret: Option<&str>) -> Value {
    let raw = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let redacted = redact_bytes_with_secret(&raw, secret);
    serde_json::from_slice(&redacted)
        .unwrap_or_else(|_| json!({"error": "upstream error redacted"}))
}

fn ollama_error_value(chunk: &Value, secret: Option<&str>) -> Value {
    let error = chunk.get("error").cloned().unwrap_or(Value::Null);
    let message = if let Some(message) = error.as_str() {
        message.to_string()
    } else if let Some(message) = error.get("message").and_then(Value::as_str) {
        message.to_string()
    } else {
        serde_json::to_string(&error).unwrap_or_else(|_| "upstream error".to_string())
    };
    let redacted = redact_bytes_with_secret(message.as_bytes(), secret);
    json!({"error": String::from_utf8_lossy(&redacted).into_owned()})
}

#[derive(Debug, Default)]
struct StreamedToolCall {
    id: String,
    call_type: String,
    name: String,
    arguments: String,
}

#[derive(Debug)]
pub struct SseOllamaTransformer {
    buffer: BytesMut,
    model: String,
    generate: bool,
    sent_final: bool,
    saw_error: bool,
    usage: Value,
    tool_calls: std::collections::BTreeMap<(u64, u64), StreamedToolCall>,
    tool_calls_emitted: bool,
    secret: Option<String>,
}

impl SseOllamaTransformer {
    pub fn new(model: impl Into<String>, generate: bool) -> Self {
        Self {
            buffer: BytesMut::new(),
            model: model.into(),
            generate,
            sent_final: false,
            saw_error: false,
            usage: json!({}),
            tool_calls: std::collections::BTreeMap::new(),
            tool_calls_emitted: false,
            secret: None,
        }
    }

    pub fn with_secret(model: impl Into<String>, generate: bool, secret: Option<String>) -> Self {
        let mut transformer = Self::new(model, generate);
        transformer.secret = secret;
        transformer
    }

    pub fn push(&mut self, bytes: &[u8]) -> Vec<Value> {
        self.buffer.extend_from_slice(bytes);
        let mut events = Vec::new();
        while let Some(position) = find_sse_boundary(&self.buffer) {
            let event = self.buffer.split_to(position.0 + position.1).to_vec();
            events.extend(self.handle_event(&event));
        }
        events
    }

    pub fn finish(mut self) -> Vec<Value> {
        let mut out = Vec::new();
        if !self.buffer.is_empty() {
            let event = self.buffer.split().to_vec();
            out.extend(self.handle_event(&event));
        }
        self.push_tool_call_result(&mut out);
        if !self.sent_final && !self.saw_error {
            out.push(self.final_value());
        }
        out
    }

    pub fn sent_final(&self) -> bool {
        self.sent_final
    }

    fn drain_tool_call_event(&mut self) -> Result<Option<Value>, String> {
        if self.tool_calls_emitted || self.tool_calls.is_empty() || self.generate {
            return Ok(None);
        }
        self.tool_calls_emitted = true;
        let tool_calls = std::mem::take(&mut self.tool_calls);
        let mut converted = Vec::new();
        for ((_, _), call) in tool_calls {
            let raw_arguments = if call.arguments.trim().is_empty() {
                "{}".to_string()
            } else {
                call.arguments
            };
            let arguments: Value = serde_json::from_str(&raw_arguments)
                .map_err(|_| "upstream returned malformed tool arguments".to_string())?;
            if !arguments.is_object() {
                return Err("upstream returned non-object tool arguments".to_string());
            }
            let mut converted_call = json!({
                "function": {
                    "name": call.name,
                    "arguments": arguments,
                }
            });
            if !call.id.is_empty() {
                converted_call["id"] = Value::String(call.id);
            }
            converted_call["type"] = Value::String(if call.call_type.is_empty() {
                "function".to_string()
            } else {
                call.call_type
            });
            converted.push(converted_call);
        }
        Ok(Some(json!({
            "model": self.model,
            "created_at": utc_now(),
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": converted,
            },
            "done": false,
        })))
    }

    fn push_tool_call_result(&mut self, out: &mut Vec<Value>) {
        match self.drain_tool_call_event() {
            Ok(Some(value)) => out.push(value),
            Ok(None) => {}
            Err(message) => {
                self.saw_error = true;
                out.push(json!({"error": message}));
            }
        }
    }

    fn record_streamed_tool_call(&mut self, choice_index: u64, tool_calls: &Value) {
        let Some(calls) = tool_calls.as_array() else {
            return;
        };
        for (fallback_index, call) in calls.iter().enumerate() {
            let tool_index = call
                .get("index")
                .and_then(Value::as_u64)
                .unwrap_or(fallback_index as u64);
            let entry = self
                .tool_calls
                .entry((choice_index, tool_index))
                .or_default();
            if let Some(id) = call.get("id").and_then(Value::as_str) {
                entry.id.push_str(id);
            }
            if let Some(call_type) = call.get("type").and_then(Value::as_str) {
                entry.call_type.push_str(call_type);
            }
            if let Some(function) = call.get("function") {
                if let Some(name) = function.get("name").and_then(Value::as_str) {
                    entry.name.push_str(name);
                }
                if let Some(arguments) = function.get("arguments") {
                    if let Some(arguments) = arguments.as_str() {
                        entry.arguments.push_str(arguments);
                    } else if !arguments.is_null() {
                        entry.arguments.push_str(
                            &serde_json::to_string(arguments).unwrap_or_else(|_| "{}".to_string()),
                        );
                    }
                }
            }
        }
    }

    fn handle_event(&mut self, raw: &[u8]) -> Vec<Value> {
        let mut out = Vec::new();
        let text = String::from_utf8_lossy(raw);
        let data_parts: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(|data| data.strip_prefix(' ').unwrap_or(data).trim_end())
            .collect();
        if data_parts.is_empty() {
            return out;
        }
        let data = data_parts.join("\n");
        if data == "[DONE]" {
            self.push_tool_call_result(&mut out);
            if !self.sent_final && !self.saw_error {
                out.push(self.final_value());
            }
            return out;
        }
        let Ok(chunk) = serde_json::from_str::<Value>(&data) else {
            self.saw_error = true;
            out.push(json!({"error": "upstream returned malformed SSE JSON"}));
            return out;
        };
        if chunk.get("error").is_some() {
            self.saw_error = true;
            out.push(ollama_error_value(&chunk, self.secret.as_deref()));
            return out;
        }
        if let Some(usage) = chunk.get("usage").filter(|usage| usage.is_object()) {
            self.usage = usage.clone();
        }
        let choice = match chunk
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
        {
            Some(choice) => choice,
            None => return out,
        };
        let choice_index = choice.get("index").and_then(Value::as_u64).unwrap_or(0);
        let delta = choice.get("delta").cloned().unwrap_or_else(|| json!({}));
        if let Some(tool_calls) = delta.get("tool_calls") {
            self.record_streamed_tool_call(choice_index, tool_calls);
        }
        let content = delta.get("content").and_then(Value::as_str).unwrap_or("");
        if !content.is_empty() {
            if self.generate {
                out.push(json!({
                    "model": self.model,
                    "created_at": utc_now(),
                    "response": content,
                    "done": false,
                }));
            } else {
                out.push(json!({
                    "model": self.model,
                    "created_at": utc_now(),
                    "message": {"role": "assistant", "content": content},
                    "done": false,
                }));
            }
        }
        if choice
            .get("finish_reason")
            .and_then(Value::as_str)
            .is_some()
        {
            self.push_tool_call_result(&mut out);
        }
        out
    }

    fn final_value(&mut self) -> Value {
        self.sent_final = true;
        let eval_count = self
            .usage
            .get("completion_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let prompt_eval_count = self
            .usage
            .get("prompt_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mut value = json!({
            "model": self.model,
            "created_at": utc_now(),
            "done": true,
            "done_reason": "stop",
            "total_duration": 0,
            "eval_count": eval_count,
            "prompt_eval_count": prompt_eval_count,
        });
        if self.generate {
            value["response"] = Value::String(String::new());
        } else {
            value["message"] = json!({"role": "assistant", "content": ""});
        }
        value
    }
}

fn find_sse_boundary(buffer: &BytesMut) -> Option<(usize, usize)> {
    fn line_ending_len(bytes: &[u8], position: usize) -> usize {
        match bytes.get(position) {
            Some(b'\r') if bytes.get(position + 1) == Some(&b'\n') => 2,
            Some(b'\r') | Some(b'\n') => 1,
            _ => 0,
        }
    }

    let bytes = buffer.as_ref();
    let mut position = 0;
    while position < bytes.len() {
        let first = line_ending_len(bytes, position);
        if first == 0 {
            position += 1;
            continue;
        }
        let second_position = position + first;
        let second = line_ending_len(bytes, second_position);
        if second != 0 {
            return Some((position, first + second));
        }
        position = second_position;
    }
    None
}

fn ollama_final_from_openai(data: &Value, model: &str, generate: bool) -> Result<Value, String> {
    let mut final_value = openai_resp_to_ollama(data, model)?;
    if generate {
        let content = final_value
            .get("message")
            .and_then(|message| message.get("content"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if let Some(object) = final_value.as_object_mut() {
            object.remove("message");
            object.insert("response".to_string(), Value::String(content));
        }
    }
    Ok(final_value)
}

fn ndjson_response(values: Vec<Value>) -> Response {
    let stream = futures_util::stream::iter(values.into_iter().map(|value| {
        let mut line = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
        line.push(b'\n');
        Ok::<Bytes, std::io::Error>(Bytes::from(line))
    }));
    let mut response = Response::new(axum::body::Body::from_stream(stream));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

async fn ollama_non_streaming(
    state: AppState,
    path: String,
    payload: Value,
    oai: Value,
    model: String,
) -> Response {
    let mut upstream_payload = oai;
    upstream_payload
        .as_object_mut()
        .expect("payload object")
        .insert("stream".to_string(), Value::Bool(false));
    let response = match upstream_send(&state, &upstream_payload).await {
        Ok(response) => response,
        Err(error) => return error,
    };
    if !response.status().is_success() {
        return upstream_error(response, state.config.api_key.as_deref()).await;
    }
    let body = match read_limited_response(response, MAX_RESPONSE_BYTES).await {
        Ok(body) => body,
        Err(message) => return error_response(message, StatusCode::BAD_GATEWAY),
    };
    let data = match serde_json::from_slice::<Value>(&body) {
        Ok(data) => data,
        Err(_) => return error_response("upstream returned invalid JSON", StatusCode::BAD_GATEWAY),
    };
    let final_value = match ollama_final_from_openai(&data, &model, path == "/api/generate") {
        Ok(value) => value,
        Err(message) => return error_response(message, StatusCode::BAD_GATEWAY),
    };
    let _ = payload;
    json_response(final_value, StatusCode::OK)
}

async fn ollama_streaming(
    state: AppState,
    model: String,
    generate: bool,
    mut upstream_payload: Value,
) -> Response {
    upstream_payload
        .as_object_mut()
        .expect("payload object")
        .insert("stream".to_string(), Value::Bool(true));
    let response = match upstream_send(&state, &upstream_payload).await {
        Ok(response) => response,
        Err(error) => return error,
    };
    if !response.status().is_success() {
        return upstream_error(response, state.config.api_key.as_deref()).await;
    }
    if response_is_json(&response) {
        let body = match read_limited_response(response, MAX_RESPONSE_BYTES).await {
            Ok(body) => body,
            Err(message) => return error_response(message, StatusCode::BAD_GATEWAY),
        };
        let data = match serde_json::from_slice::<Value>(&body) {
            Ok(data) => data,
            Err(_) => {
                return error_response("upstream returned invalid JSON", StatusCode::BAD_GATEWAY)
            }
        };
        let mut final_value = match ollama_final_from_openai(&data, &model, generate) {
            Ok(value) => value,
            Err(message) => return error_response(message, StatusCode::BAD_GATEWAY),
        };
        let content = if generate {
            final_value
                .get("response")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        } else {
            final_value
                .get("message")
                .and_then(|message| message.get("content"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let full_message = final_value.get("message").cloned();
        if generate {
            final_value["response"] = Value::String(String::new());
        } else if let Some(message) = final_value
            .get_mut("message")
            .and_then(Value::as_object_mut)
        {
            message.insert("content".to_string(), Value::String(String::new()));
            message.remove("tool_calls");
        }
        let first = if generate {
            json!({
                "model": model,
                "created_at": utc_now(),
                "response": content,
                "done": false,
            })
        } else {
            json!({
                "model": model,
                "created_at": utc_now(),
                "message": full_message.unwrap_or_else(|| json!({"role": "assistant", "content": content})),
                "done": false,
            })
        };
        return ndjson_response(vec![first, final_value]);
    }
    let stream = async_stream::stream! {
        let mut transformer =
            SseOllamaTransformer::with_secret(model, generate, state.config.api_key.clone());
        let mut upstream = response.bytes_stream();
        let mut total = 0usize;
        let mut interrupted = false;
        while let Some(chunk) = upstream.next().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(_) => {
                    interrupted = true;
                    break;
                }
            };
            total += chunk.len();
            if total > MAX_RESPONSE_BYTES {
                interrupted = true;
                break;
            }
            for value in transformer.push(&chunk) {
                let line = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
                let mut bytes = BytesMut::from(&line[..]);
                bytes.extend_from_slice(b"\n");
                yield Ok::<Bytes, std::io::Error>(bytes.freeze());
            }
        }
        if interrupted {
            if !transformer.sent_final() {
                let value = json!({"error": "upstream stream interrupted"});
                let line = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
                let mut bytes = BytesMut::from(&line[..]);
                bytes.extend_from_slice(b"\n");
                yield Ok::<Bytes, std::io::Error>(bytes.freeze());
            }
        } else {
            for value in transformer.finish() {
                let line = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
                let mut bytes = BytesMut::from(&line[..]);
                bytes.extend_from_slice(b"\n");
                yield Ok::<Bytes, std::io::Error>(bytes.freeze());
            }
        }
    };
    let mut response = Response::new(axum::body::Body::from_stream(stream));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn normalize_ollama_payload(path: &str, payload: &Value, default_model: &str) -> Value {
    let mut payload = payload.clone();
    if path == "/api/generate" {
        let mut messages = Vec::new();
        if let Some(system) = payload.get("system").and_then(Value::as_str) {
            messages.push(json!({"role": "system", "content": system}));
        }
        messages.push(json!({
            "role": "user",
            "content": payload.get("prompt").and_then(Value::as_str).unwrap_or("")
        }));
        payload = json!({
            "model": payload.get("model"),
            "messages": messages,
            "stream": payload.get("stream").and_then(Value::as_bool).unwrap_or(true),
            "options": payload.get("options").cloned().unwrap_or_else(|| json!({})),
        });
    }
    ollama_chat_to_openai(&payload, default_model)
}

async fn post_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    bytes: Bytes,
) -> Response {
    if let Some(response) = unauthorized_if_needed(&headers, state.config.allow_remote) {
        return response;
    }
    let path = uri.path().to_string();
    let payload = match parse_json_body(bytes) {
        Ok(payload) => payload,
        Err(response) => return response,
    };
    if path == "/v1/chat/completions" || path == "/chat/completions" {
        let mut payload = payload;
        if payload
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty()
        {
            payload["model"] = Value::String(state.config.default_model.clone());
        }
        return openai_non_streaming(state, payload).await;
    }
    if path == "/api/chat" || path == "/api/generate" {
        let want_stream = payload
            .get("stream")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let generate = path == "/api/generate";
        let oai = normalize_ollama_payload(&path, &payload, &state.config.default_model);
        let model = oai
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if want_stream {
            return ollama_streaming(state, model, generate, oai).await;
        }
        return ollama_non_streaming(state, path, payload, oai, model).await;
    }
    error_response("not found", StatusCode::NOT_FOUND)
}

pub fn build_router(config: Config) -> anyhow::Result<Router> {
    validate_config(&config)?;
    let mut client_builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(config.timeout_secs));
    if let Some((host, addrs)) = &config.dns_pins {
        client_builder = client_builder.resolve_to_addrs(host, addrs);
    }
    let client = client_builder
        .build()
        .context("failed to build HTTP client")?;
    let state = AppState {
        config: Arc::new(config),
        client,
    };
    Ok(Router::new()
        .route("/", get(get_handler))
        .route("/api", get(get_handler))
        .route("/api/", get(get_handler))
        .route("/api/tags", get(get_handler))
        .route("/api/models", get(get_handler))
        .route("/api/version", get(get_handler))
        .route("/v1/models", get(get_handler))
        .route("/v1/chat/completions", post(post_handler))
        .route("/chat/completions", post(post_handler))
        .route("/api/chat", post(post_handler))
        .route("/api/generate", post(post_handler))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(state))
}

fn validate_config(config: &Config) -> anyhow::Result<()> {
    if config.base.is_empty() {
        return Err(anyhow!("upstream base URL is empty"));
    }
    if config.default_model.is_empty() {
        return Err(anyhow!("default model is empty"));
    }
    Ok(())
}

pub async fn configure(
    upstream: &str,
    upstream_url: Option<&str>,
    api_key_env: Option<&str>,
    model: Option<&str>,
    timeout_secs: u64,
    allow_insecure_http: bool,
) -> Result<Config, ConfigError> {
    if upstream == "custom" {
        let upstream_url =
            upstream_url.ok_or_else(|| config_err("--upstream custom requires --upstream-url"))?;
        let validated =
            validate_upstream_url_detailed(upstream_url.trim_end_matches('/'), allow_insecure_http)
                .await?;
        let key_env = api_key_env.map(str::to_string);
        let api_key = key_env
            .as_deref()
            .and_then(|name| std::env::var(name).ok())
            .map(|key| key.trim().to_string())
            .filter(|key| !key.is_empty());
        return Ok(Config {
            upstream: "custom".to_string(),
            base: validated.url,
            key_env,
            api_key,
            models: model
                .map(|model| vec![model.to_string()])
                .unwrap_or_default(),
            default_model: model.unwrap_or("default").to_string(),
            timeout_secs,
            allow_insecure_http,
            allow_remote: false,
            dns_pins: if validated.host.parse::<IpAddr>().is_ok() {
                None
            } else {
                Some((
                    validated.host.clone(),
                    validated
                        .addrs
                        .iter()
                        .map(|ip| SocketAddr::new(*ip, validated.port))
                        .collect(),
                ))
            },
        });
    }
    let spec = provider_spec(upstream)
        .ok_or_else(|| config_err(format!("unknown upstream {upstream:?}")))?;
    Ok(Config {
        upstream: spec.name.to_string(),
        base: spec.base.to_string(),
        key_env: Some(spec.key_env.to_string()),
        api_key: load_api_key(spec.key_env, spec.auth_keys),
        models: spec
            .models
            .iter()
            .map(|model| (*model).to_string())
            .collect(),
        default_model: model.unwrap_or(spec.default_model).to_string(),
        timeout_secs,
        allow_insecure_http,
        allow_remote: false,
        dns_pins: None,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServicePaths {
    pub state_dir: PathBuf,
    pub pidfile: PathBuf,
    pub logfile: PathBuf,
    pub service_path: PathBuf,
}

impl Default for ServicePaths {
    fn default() -> Self {
        let state = state_dir();
        Self {
            pidfile: state.join("opencode-proxy.pid"),
            logfile: state.join("opencode-proxy.log"),
            state_dir: state,
            service_path: home_dir().join(".config/systemd/user/opencode-proxy.service"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn url_validation_accepts_public_https_ip() {
        assert_eq!(
            validate_upstream_url("https://1.1.1.1/v1", false)
                .await
                .unwrap(),
            "https://1.1.1.1/v1"
        );
    }

    #[tokio::test]
    async fn url_validation_rejects_public_plain_http_and_metadata() {
        assert!(validate_upstream_url("http://1.1.1.1/v1", false)
            .await
            .is_err());
        assert!(
            validate_upstream_url("http://169.254.169.254/latest/meta-data", false)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn url_validation_rejects_ipv4_mapped_metadata_and_path_parameters() {
        assert!(
            validate_upstream_url("http://[::ffff:169.254.169.254]/latest/meta-data", false)
                .await
                .is_err()
        );
        assert!(validate_upstream_url("https://1.1.1.1/v1;param", false)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn url_validation_accepts_loopback_http() {
        assert_eq!(
            validate_upstream_url("http://127.0.0.1:8000/v1", false)
                .await
                .unwrap(),
            "http://127.0.0.1:8000/v1"
        );
    }

    #[tokio::test]
    async fn url_validation_rejects_credentials_and_file_scheme() {
        assert!(validate_upstream_url("https://user:pass@1.1.1.1/v1", false)
            .await
            .is_err());
        assert!(validate_upstream_url("file:///tmp/passwd", false)
            .await
            .is_err());
    }

    #[test]
    fn loopback_binding_rules() {
        assert!(validate_listen_host("127.0.0.1", false).is_ok());
        assert!(validate_listen_host("localhost", false).is_ok());
        assert!(validate_listen_host("localhost.", false).is_ok());
        assert!(is_loopback_host("127.1"));
        assert!(validate_listen_host("0.0.0.0", false).is_err());
        assert!(validate_listen_host("0.0.0.0", true).is_ok());
    }

    #[test]
    fn conversion_preserves_options() {
        let out = ollama_chat_to_openai(
            &json!({
                "messages": [{"role":"user","content":"hi"}],
                "options": {"temperature": 0.2, "num_predict": 32}
            }),
            "fallback",
        );
        assert_eq!(out["model"], "fallback");
        assert_eq!(out["temperature"], 0.2);
        assert_eq!(out["max_tokens"], 32);
    }

    #[test]
    fn ollama_tools_convert_in_both_directions() {
        let tools = json!([{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]);
        let payload = json!({
            "messages": [
                {"role":"assistant","tool_calls":[{"type":"function","function":{"name":"lookup","arguments":{"city":"Paris"}}}]},
                {"role":"tool","tool_name":"lookup","content":"18C"}
            ],
            "tools": tools,
            "tool_choice": "auto"
        });
        let out = ollama_chat_to_openai(&payload, "model-x");
        assert_eq!(out["tools"], tools);
        assert_eq!(out["tool_choice"], "auto");
        let call = &out["messages"][0]["tool_calls"][0];
        assert_eq!(call["type"], "function");
        assert!(call["id"].as_str().unwrap().starts_with("call_ollama_"));
        assert_eq!(call["function"]["arguments"], json!("{\"city\":\"Paris\"}"));
        assert_eq!(out["messages"][1]["tool_call_id"], call["id"]);
        assert!(out["messages"][1].get("tool_name").is_none());

        let upstream = json!({"choices":[{"message":{"tool_calls":[{"id":"call-1","type":"function","function":{"name":"lookup","arguments":"{\"city\":\"Paris\"}"}}]}}]});
        let converted = openai_resp_to_ollama(&upstream, "model-x").unwrap();
        assert_eq!(
            converted["message"]["tool_calls"][0]["function"]["arguments"],
            json!({"city":"Paris"})
        );
    }

    #[test]
    fn unnamed_single_tool_result_uses_pending_call_id() {
        let out = ollama_messages_to_openai(&json!([
            {"role":"assistant","tool_calls":[{"function":{"name":"lookup","arguments":{"city":"Paris"}}}]},
            {"role":"tool","content":"18C"}
        ]));
        let call_id = out[0]["tool_calls"][0]["id"].clone();
        assert_eq!(out[1]["tool_call_id"], call_id);
    }

    #[test]
    fn malformed_tool_arguments_are_rejected() {
        for raw in ["not-json", "[]"] {
            let calls = json!([{"function":{"name":"lookup","arguments":raw}}]);
            assert!(openai_tool_calls_to_ollama(&calls).is_err());
        }
        assert!(openai_tool_calls_to_ollama(&json!({})).is_err());
    }

    #[test]
    fn streamed_tool_calls_are_assembled_once() {
        let mut transformer = SseOllamaTransformer::new("model-x", false);
        let first = json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call-1","type":"function","function":{"name":"lookup","arguments":"{\"city\""}}]}}]});
        let second = json!({"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":":\"Paris\"}"}}]},"finish_reason":"tool_calls"}]});
        let input = format!(
            "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&second).unwrap()
        );
        let events = transformer.push(input.as_bytes());
        let tool_record = events
            .iter()
            .find(|value| value["message"]["tool_calls"].is_array())
            .expect("tool call record");
        assert_eq!(
            tool_record["message"]["tool_calls"][0]["function"]["arguments"],
            json!({"city":"Paris"})
        );
        let final_record = events
            .iter()
            .find(|value| value["done"] == true)
            .expect("final record");
        assert!(final_record["message"].get("tool_calls").is_none());
        assert_eq!(
            events
                .iter()
                .filter(|value| value["message"]["tool_calls"].is_array())
                .count(),
            1
        );
    }

    #[test]
    fn response_conversion_uses_usage() {
        let out = openai_resp_to_ollama(
            &json!({
                "choices": [{"message": {"content":"hello"}}],
                "usage": {"completion_tokens": 2, "prompt_tokens": 3}
            }),
            "model-x",
        )
        .unwrap();
        assert_eq!(out["message"]["content"], "hello");
        assert_eq!(out["eval_count"], 2);
        assert_eq!(out["prompt_eval_count"], 3);
        assert_eq!(out["done"], true);
    }

    #[cfg(unix)]
    #[test]
    fn secure_write_uses_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested").join("secret-file");
        secure_write(&path, "x", 0o600).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn credentials_are_refused_when_group_or_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = LOCK.lock().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let old_home = std::env::var_os("HOME");
        std::env::set_var("HOME", directory.path());
        let auth_dir = directory.path().join(".local/share/opencode");
        fs::create_dir_all(&auth_dir).unwrap();
        let auth_file = auth_dir.join("auth.json");
        fs::write(&auth_file, r#"{"deepseek":{"key":"secret-key"}}"#).unwrap();
        fs::set_permissions(&auth_file, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            load_api_key("DEFINITELY_UNSET_PROXY_KEY", &["deepseek"]),
            None
        );
        fs::set_permissions(&auth_file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load_api_key("DEFINITELY_UNSET_PROXY_KEY", &["deepseek"]),
            Some("secret-key".to_string())
        );
        match old_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
    }

    #[test]
    fn required_provider_presets_exist() {
        for name in [
            "opencode",
            "deepseek",
            "nvidia",
            "openrouter",
            "kilocode",
            "openai",
        ] {
            assert!(provider_spec(name).is_some(), "missing provider {name}");
        }
    }

    #[test]
    fn bearer_tokens_are_redacted() {
        let body = br#"{"error":"Authorization: Bearer abcdef1234567890 failed"}"#;
        let redacted = redact_bytes(body);
        assert!(!redacted
            .windows(16)
            .any(|window| window == b"abcdef1234567890"));
    }

    #[test]
    fn sse_transformer_emits_incremental_ndjson_objects() {
        let mut transformer = SseOllamaTransformer::new("model-x", false);
        let first = transformer.push(
            br#"data: {"choices":[{"delta":{"role":"assistant","content":"hel"}}]}

"#,
        );
        assert_eq!(first.len(), 1);
        assert_eq!(first[0]["message"]["content"], "hel");
        let second = transformer.push(
            br#"data: {"choices":[{"delta":{"content":"lo"},"finish_reason":"stop"}],"usage":{"completion_tokens":2,"prompt_tokens":3}}

data: [DONE]

"#,
        );
        assert!(second
            .iter()
            .any(|value| value["message"]["content"] == "lo"));
        assert!(second.iter().any(|value| value["done"] == true));
        assert_eq!(
            second.iter().find(|value| value["done"] == true).unwrap()["eval_count"],
            2
        );
        assert!(transformer.finish().is_empty());
    }

    #[test]
    fn sse_transformer_waits_for_late_usage_and_joins_data_lines() {
        let mut transformer = SseOllamaTransformer::new("model-x", false);
        let first = transformer.push(
            br#"data: {"choices":[{"delta":{"content":
data: "hello"},"finish_reason":"stop"}]}

"#,
        );
        assert_eq!(first.len(), 1);
        assert_eq!(first[0]["message"]["content"], "hello");
        assert!(!first.iter().any(|value| value["done"] == true));

        let second = transformer.push(
            br#"data: {"choices":[],"usage":{"completion_tokens":7,"prompt_tokens":8}}

data: [DONE]

"#,
        );
        let final_value = second
            .iter()
            .find(|value| value["done"] == true)
            .expect("final record");
        assert_eq!(final_value["eval_count"], 7);
        assert_eq!(final_value["prompt_eval_count"], 8);
    }

    #[test]
    fn openai_json_fallback_preserves_choices_tool_indexes_and_usage() {
        let data = json!({
            "id": "chatcmpl-json",
            "created": 10,
            "model": "model-x",
            "choices": [
                {"index": 0, "message": {"role":"assistant", "content":"first"}, "finish_reason":"stop"},
                {"index": 1, "message": {"role":"assistant", "tool_calls":[{"id":"call-1","type":"function","function":{"name":"tool","arguments":"{}"}}]}, "finish_reason":"tool_calls"}
            ],
            "usage": {"completion_tokens": 4, "prompt_tokens": 5}
        });
        let body = openai_json_fallback_body(&data, "model-x", true, None);
        let chunks: Vec<Value> = body
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter(|line| *line != "[DONE]")
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(chunks.len(), 5);
        assert_eq!(chunks[0]["choices"][0]["delta"]["content"], "first");
        assert_eq!(chunks[2]["choices"][0]["index"], 1);
        assert_eq!(
            chunks[2]["choices"][0]["delta"]["tool_calls"][0]["index"],
            0
        );
        assert_eq!(chunks[4]["choices"], json!([]));
        assert_eq!(chunks[4]["usage"]["completion_tokens"], 4);
        assert!(body.ends_with("data: [DONE]\n\n"));
    }

    #[test]
    fn openai_json_fallback_reports_json_errors() {
        let data = json!({"error": {"message": "Bearer abcdef1234567890 failed"}});
        let body = openai_json_fallback_body(&data, "model-x", true, None);
        assert!(body.contains("\"error\""));
        assert!(!body.contains("abcdef1234567890"));
        assert!(!body.contains("chat.completion.chunk"));
    }

    #[test]
    fn sse_boundaries_support_lf_crlf_cr_and_mixed_endings() {
        let mut transformer = SseOllamaTransformer::new("model-x", false);
        let events = transformer.push(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\r\rdata: {\"choices\":[{\"delta\":{\"content\":\"b\"}}]}\n\r\ndata: [DONE]\r\n\r\n",
        );
        assert!(events
            .iter()
            .any(|value| value["message"]["content"] == "a"));
        assert!(events
            .iter()
            .any(|value| value["message"]["content"] == "b"));
        assert!(events.iter().any(|value| value["done"] == true));
    }

    #[test]
    fn ollama_error_events_are_flat_strings() {
        let mut transformer = SseOllamaTransformer::new("model-x", false);
        let events = transformer.push(
            br#"data: {"error":{"message":"Bearer abcdef1234567890 failed","type":"upstream"}}

"#,
        );
        assert_eq!(events.len(), 1);
        assert!(events[0]["error"].is_string());
        assert!(!events[0]["error"]
            .as_str()
            .unwrap()
            .contains("abcdef1234567890"));
        assert!(events[0]["error"].as_str().unwrap().contains("[redacted]"));
    }

    #[test]
    fn sse_error_events_are_redacted() {
        let mut filter = SsePassThroughFilter::default();
        let events = filter.push(
            br#"data: {"error":{"message":"Bearer abcdef1234567890 failed"}}

"#,
        );
        assert_eq!(events.len(), 1);
        let text = String::from_utf8(events[0].clone()).unwrap();
        assert!(!text.contains("abcdef1234567890"));
        assert!(text.contains("[redacted]"));
        assert!(filter.saw_error);
    }

    #[test]
    fn configured_keys_are_redacted_from_upstream_errors() {
        let body = redact_bytes_with_secret(
            br#"{"error":"upstream rejected sk-testsecret123"}"#,
            Some("sk-testsecret123"),
        );
        assert!(!body.windows(16).any(|window| window == b"sk-testsecret123"));
        assert!(String::from_utf8_lossy(&body).contains("[redacted]"));

        let short =
            redact_bytes_with_secret(br#"{"error":"upstream rejected abc123"}"#, Some("abc123"));
        assert!(!short.windows(6).any(|window| window == b"abc123"));
        assert!(String::from_utf8_lossy(&short).contains("[redacted]"));
    }

    #[test]
    fn openai_response_with_null_tool_calls_returns_text() {
        let data = json!({
            "choices": [{
                "message": {"role": "assistant", "content": "plain answer", "tool_calls": null},
                "finish_reason": "stop"
            }]
        });
        let converted = openai_resp_to_ollama(&data, "model-x").unwrap();
        assert_eq!(converted["message"]["content"], "plain answer");
        assert!(converted["message"].get("tool_calls").is_none());
    }

    #[test]
    fn explicit_remote_mode_allows_remote_host_but_not_cross_site_browser() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "192.0.2.10:11434".parse().unwrap());
        assert!(!trusted_local_request(&headers));
        assert!(trusted_local_request_mode(&headers, true));
        headers.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(!trusted_local_request_mode(&headers, true));
    }

    #[test]
    fn rejects_dns_rebinding_and_cross_site_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("rebind.example"));
        assert!(!trusted_local_request(&headers));

        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:11434"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(!trusted_local_request(&headers));

        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("localhost:11434"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://localhost:3000"),
        );
        assert!(trusted_local_request(&headers));
    }
}
