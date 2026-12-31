use crate::tcp_http_header::TcpHttpHeaderOptions;
use crate::{tcp_http_header, vless_h2, vless_http, vless_websocket, vless_xhttp};
use anyhow::{Result, bail, ensure};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

pub use crate::vless_xhttp::XhttpOptions;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VlessTransportKind {
    Tcp,
    /// TCP with Xray HTTP header camouflage (`tcpSettings.header`
    /// type "http"): fake HTTP request/response heads, then raw.
    TcpHttpHeader,
    WebSocket,
    HttpUpgrade,
    Http2,
    Grpc,
    Xhttp,
}

#[derive(Clone, Eq, PartialEq)]
pub struct VlessTransportConfig {
    pub kind: VlessTransportKind,
    pub path: String,
    pub host: Option<String>,
    pub headers: Vec<(String, String)>,
    pub mode: String,
    /// Parsed XHTTP `extra` options plus the shared server session
    /// table. `None` for non-XHTTP transports. Cloning the config
    /// (one clone per accepted connection) shares the session table,
    /// which is what lets stream-up/packet-up requests arriving on
    /// separate connections join one logical stream.
    pub xhttp: Option<Arc<XhttpOptions>>,
    /// Parsed `tcpSettings.header` options. `Some` exactly when
    /// `kind == TcpHttpHeader`.
    pub http_header: Option<Arc<TcpHttpHeaderOptions>>,
    /// Set when this config describes a server inbound. XHTTP server
    /// ALPN offers http/1.1 first and h2 second (see
    /// `alpn_protocols`); a client config must only offer http/1.1
    /// because the Aerion XHTTP client speaks HTTP/1.1 stream-one.
    pub server_side: bool,
}
impl std::fmt::Debug for VlessTransportConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("VlessTransportConfig")
            .finish_non_exhaustive()
    }
}

impl Default for VlessTransportConfig {
    fn default() -> Self {
        Self::tcp()
    }
}

impl VlessTransportConfig {
    pub fn tcp() -> Self {
        Self {
            kind: VlessTransportKind::Tcp,
            path: "/".to_string(),
            host: None,
            headers: Vec::new(),
            mode: String::new(),
            xhttp: None,
            http_header: None,
            server_side: false,
        }
    }

    pub fn tcp_http_header(options: TcpHttpHeaderOptions) -> Result<Self> {
        options.validate()?;
        let path = options
            .request_paths
            .first()
            .cloned()
            .unwrap_or_else(|| "/".to_string());
        let host = options
            .request_headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("host"))
            .and_then(|(_, values)| values.first().cloned());
        Ok(Self {
            kind: VlessTransportKind::TcpHttpHeader,
            path,
            host,
            headers: Vec::new(),
            mode: String::new(),
            xhttp: None,
            http_header: Some(Arc::new(options)),
            server_side: false,
        })
    }

    pub fn websocket(
        path: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
    ) -> Self {
        Self {
            kind: VlessTransportKind::WebSocket,
            path: normalize_path(path),
            host,
            headers,
            mode: String::new(),
            xhttp: None,
            http_header: None,
            server_side: false,
        }
    }

    pub fn http_upgrade(
        path: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
    ) -> Self {
        Self {
            kind: VlessTransportKind::HttpUpgrade,
            path: normalize_path(path),
            host,
            headers,
            mode: String::new(),
            xhttp: None,
            http_header: None,
            server_side: false,
        }
    }

    pub fn http2(
        path: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
    ) -> Self {
        Self {
            kind: VlessTransportKind::Http2,
            path: normalize_path(path),
            host,
            headers,
            mode: String::new(),
            xhttp: None,
            http_header: None,
            server_side: false,
        }
    }

    pub fn grpc(
        service_name: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
    ) -> Self {
        Self {
            kind: VlessTransportKind::Grpc,
            path: grpc_service_path(service_name),
            host,
            headers,
            mode: String::new(),
            xhttp: None,
            http_header: None,
            server_side: false,
        }
    }

    pub fn xhttp(
        path: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
        mode: Option<String>,
    ) -> Result<Self> {
        Self::xhttp_with_extra(path, host, headers, mode, None)
    }

    /// XHTTP with the panel/Xray `extra` object (already decoded from
    /// a JSON string by the caller when the panel sent one). Unknown
    /// or unsupported fields are rejected here, at config-apply time,
    /// never silently ignored.
    pub fn xhttp_with_extra(
        path: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
        mode: Option<String>,
        extra: Option<&serde_json::Value>,
    ) -> Result<Self> {
        let mode = normalize_xhttp_mode(mode)?;
        let options = XhttpOptions::parse(&mode, extra)?;
        // `extra.headers` are part of the wire shape: merge them into
        // the transport headers (top-level headers win on conflict).
        let mut headers = headers;
        for (key, value) in &options.headers {
            if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(key)) {
                headers.push((key.clone(), value.clone()));
            }
        }
        Ok(Self {
            kind: VlessTransportKind::Xhttp,
            path: normalize_path(path),
            host,
            headers,
            mode,
            xhttp: Some(Arc::new(options)),
            http_header: None,
            server_side: false,
        })
    }

    /// Mark this config as a server inbound (affects XHTTP ALPN).
    pub fn for_server(mut self) -> Self {
        self.server_side = true;
        self
    }

    pub fn from_network(
        network: &str,
        path: Option<String>,
        host: Option<String>,
        headers: Vec<(String, String)>,
    ) -> Result<Self> {
        let network = network.trim().to_ascii_lowercase().replace(['-', '_'], "");
        match network.as_str() {
            "" | "tcp" | "raw" => {
                // Path/host/headers have no meaning on raw TCP;
                // warn instead of silently dropping what may be
                // intended header camouflage (that needs the
                // TcpHttpHeader transport).
                if path
                    .as_deref()
                    .is_some_and(|path| !path.trim().is_empty() && path.trim() != "/")
                    || host.as_deref().is_some_and(|host| !host.trim().is_empty())
                    || !headers.is_empty()
                {
                    tracing::warn!(
                        "VLESS tcp transport ignores path/host/headers; use tcpSettings.header for HTTP camouflage"
                    );
                }
                Ok(Self::tcp())
            }
            "ws" | "websocket" => Ok(Self::websocket(path, host, headers)),
            "httpupgrade" => Ok(Self::http_upgrade(path, host, headers)),
            "h2" | "http" | "http2" => Ok(Self::http2(path, host, headers)),
            "grpc" => Ok(Self::grpc(path, host, headers)),
            "xhttp" | "splithttp" => Self::xhttp(path, host, headers, None),
            other => bail!("unsupported VLESS transport network {other}"),
        }
    }

    pub fn from_headers(
        network: &str,
        path: Option<String>,
        headers: BTreeMap<String, String>,
    ) -> Result<Self> {
        let host = header_value(&headers, "host");
        Self::from_network(network, path, host, headers.into_iter().collect())
    }

    pub fn request_host(&self, default_host: &str) -> String {
        self.host
            .as_deref()
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .unwrap_or(default_host)
            .to_string()
    }

    pub fn alpn_protocols(&self) -> Vec<Vec<u8>> {
        match self.kind {
            VlessTransportKind::Http2 | VlessTransportKind::Grpc => vec![b"h2".to_vec()],
            // These transports write an HTTP/1.1 request, not HTTP/2 frames.
            VlessTransportKind::WebSocket | VlessTransportKind::HttpUpgrade => {
                vec![b"http/1.1".to_vec()]
            }
            // XHTTP server: http/1.1 first (every mode works over it),
            // h2 second so an h2-only client (typical CDN/stream-up
            // subscription ALPN) still negotiates and is served by the
            // h2 session dispatcher. XHTTP client: http/1.1 only, the
            // Aerion client speaks HTTP/1.1 stream-one and must not
            // let a peer select h2.
            VlessTransportKind::Xhttp => {
                if self.server_side {
                    vec![b"http/1.1".to_vec(), b"h2".to_vec()]
                } else {
                    vec![b"http/1.1".to_vec()]
                }
            }
            // Header camouflage writes a fake HTTP/1.1 head inside
            // the (optional) TLS stream; it does not negotiate ALPN.
            VlessTransportKind::Tcp | VlessTransportKind::TcpHttpHeader => Vec::new(),
        }
    }

    /// Apply explicit ALPN only when it is compatible with the
    /// wire protocol. A configured subset (or different order)
    /// of the required set is fine — e.g. an XHTTP server
    /// offering only h2 — but offering a protocol the transport
    /// cannot speak is rejected.
    pub(crate) fn resolve_alpn_protocols(&self, configured: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
        let required = self.alpn_protocols();
        if configured.is_empty() {
            return Ok(required);
        }
        ensure!(
            required.is_empty()
                || configured
                    .iter()
                    .all(|protocol| required.contains(protocol)),
            "ALPN {:?} is incompatible with {:?}; expected subset of {:?}",
            configured,
            self.kind,
            required
        );
        Ok(configured)
    }

    /// Validate path/host/headers for splicing into HTTP heads.
    pub fn validate(&self) -> Result<()> {
        vless_http::validate_head_value("path", &self.path)?;
        if let Some(host) = &self.host
            && !host.trim().is_empty()
        {
            vless_http::validate_head_value("host", host.trim())?;
        }
        for (key, value) in &self.headers {
            vless_http::validate_header("transport", key, value)?;
        }
        Ok(())
    }
}

pub fn normalize_xhttp_mode(mode: Option<String>) -> Result<String> {
    // Xray default is "auto": the client picks packet-up on
    // HTTP/1.1, stream-up on h2, stream-one on h3, and an "auto"
    // server accepts every mode. Preserving "auto" (instead of the
    // old stream-one coercion) is what makes a panel node with no
    // explicit mode work with default clients.
    let mode = mode
        .as_deref()
        .map(str::trim)
        .filter(|mode| !mode.is_empty())
        .unwrap_or("auto")
        .to_ascii_lowercase();
    match mode.as_str() {
        "auto" | "stream-one" | "stream-up" | "packet-up" => Ok(mode),
        other => bail!("unsupported VLESS XHTTP mode {other}"),
    }
}

fn normalize_path(path: Option<String>) -> String {
    let path = path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .unwrap_or("/");
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

fn header_value(headers: &BTreeMap<String, String>, name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
}

fn grpc_service_path(service_name: Option<String>) -> String {
    let service_name = service_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("GunService");
    if !service_name.starts_with('/') {
        return format!("/{}/Tun", percent_encode_path_segment(service_name));
    }
    let raw_last_index = service_name.rfind('/').unwrap_or(0);
    let last_index = raw_last_index.max(1);
    let raw_service = &service_name[1..last_index];
    let mut service = String::new();
    for part in raw_service.split('/') {
        if !service.is_empty() {
            service.push('/');
        }
        service.push_str(&percent_encode_path_segment(part));
    }
    let ending = &service_name[raw_last_index + 1..];
    let stream = ending
        .split('|')
        .next()
        .filter(|stream| !stream.is_empty())
        .unwrap_or("Tun");
    if service.is_empty() {
        format!("/GunService/{}", percent_encode_path_segment(stream))
    } else {
        format!("/{}/{}", service, percent_encode_path_segment(stream))
    }
}

fn percent_encode_path_segment(value: &str) -> String {
    let mut output = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(byte as char);
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

pub trait TransportStream: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any {
    /// Extract the raw TCP stream if this stream is one (possibly
    /// boxed at construction-site depth), else hand the stream
    /// back untouched. Implemented in the blanket impl where the
    /// concrete type is known; `Any` downcasts alone cannot
    /// distinguish the boxing shapes.
    fn try_into_tcp(
        self: Box<Self>,
    ) -> std::result::Result<tokio::net::TcpStream, Box<dyn TransportStream>>;
}
impl<T> TransportStream for T
where
    T: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any,
{
    fn try_into_tcp(
        self: Box<Self>,
    ) -> std::result::Result<tokio::net::TcpStream, Box<dyn TransportStream>> {
        let concrete = std::any::TypeId::of::<T>();
        if concrete == std::any::TypeId::of::<tokio::net::TcpStream>() {
            let any: Box<dyn std::any::Any> = self;
            return Ok(*any
                .downcast::<tokio::net::TcpStream>()
                .expect("concrete type checked"));
        }
        if concrete == std::any::TypeId::of::<Box<tokio::net::TcpStream>>() {
            let any: Box<dyn std::any::Any> = self;
            return Ok(**any
                .downcast::<Box<tokio::net::TcpStream>>()
                .expect("concrete type checked"));
        }
        if concrete == std::any::TypeId::of::<Box<dyn TransportStream>>() {
            let any: Box<dyn std::any::Any> = self;
            let inner = *any
                .downcast::<Box<dyn TransportStream>>()
                .expect("concrete type checked");
            return inner.try_into_tcp();
        }
        Err(self)
    }
}

pub type BoxedTransportStream = Box<dyn TransportStream>;

/// Recover the raw TCP stream when the transport left the payload
/// unframed on the socket (plain TCP, or HTTP-header/upgrade
/// transports after their handshake heads): such streams can take
/// the kernel splice relay. Anything wrapped (TLS, WebSocket,
/// h2, Vision, encryption) comes back unchanged for the generic
/// relay.
pub fn into_tcp_stream(
    stream: BoxedTransportStream,
) -> std::result::Result<tokio::net::TcpStream, BoxedTransportStream> {
    stream.try_into_tcp()
}

pub use crate::vless_xhttp::XhttpDialer;

pub async fn apply_client_transport<S>(
    stream: S,
    transport: &VlessTransportConfig,
    default_host: &str,
) -> Result<BoxedTransportStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    apply_client_transport_with_dialer(stream, transport, default_host, None).await
}

/// Like `apply_client_transport`, but with a dialer for transports
/// that open additional legs (XHTTP stream-up/packet-up). Split
/// XHTTP modes without a dialer fail explicitly.
pub async fn apply_client_transport_with_dialer<S>(
    stream: S,
    transport: &VlessTransportConfig,
    default_host: &str,
    dialer: Option<XhttpDialer>,
) -> Result<BoxedTransportStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    transport.validate()?;
    match transport.kind {
        VlessTransportKind::Tcp => Ok(Box::new(stream)),
        VlessTransportKind::TcpHttpHeader => {
            let mut stream = stream;
            let options = transport
                .http_header
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("TCP HTTP header transport is missing options"))?;
            tokio::time::timeout(
                crate::io_util::HANDSHAKE_TIMEOUT,
                tcp_http_header::client_handshake(
                    &mut stream,
                    options,
                    &transport.request_host(default_host),
                ),
            )
            .await
            .map_err(|_| anyhow::anyhow!("TCP HTTP header client handshake timed out"))??;
            Ok(Box::new(stream))
        }
        VlessTransportKind::HttpUpgrade => {
            let mut stream = stream;
            tokio::time::timeout(
                crate::io_util::HANDSHAKE_TIMEOUT,
                vless_http::client_upgrade(&mut stream, transport, default_host),
            )
            .await
            .map_err(|_| anyhow::anyhow!("HTTPUpgrade client handshake timed out"))??;
            Ok(Box::new(stream))
        }
        VlessTransportKind::WebSocket => Ok(Box::new(
            tokio::time::timeout(
                crate::io_util::HANDSHAKE_TIMEOUT,
                vless_websocket::client(stream, transport, default_host),
            )
            .await
            .map_err(|_| anyhow::anyhow!("WebSocket client handshake timed out"))??,
        )),
        VlessTransportKind::Http2 => Ok(Box::new(
            vless_h2::client(stream, transport, default_host).await?,
        )),
        VlessTransportKind::Grpc => Ok(Box::new(
            vless_h2::grpc_client(stream, transport, default_host).await?,
        )),
        VlessTransportKind::Xhttp => {
            if matches!(transport.mode.as_str(), "stream-up" | "packet-up") {
                let dialer = dialer.ok_or_else(|| {
                    anyhow::anyhow!(
                        "XHTTP mode {} requires a dialer for upload legs",
                        transport.mode
                    )
                })?;
                Ok(Box::new(
                    vless_xhttp::client_split(Box::new(stream), transport, default_host, dialer)
                        .await?,
                ))
            } else {
                Ok(Box::new(
                    vless_xhttp::client(stream, transport, default_host).await?,
                ))
            }
        }
    }
}

pub async fn serve_server_transport<S, F, Fut>(
    stream: S,
    transport: &VlessTransportConfig,
    handler: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnMut(BoxedTransportStream) -> Fut,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    serve_server_transport_from(stream, transport, None, handler).await
}

/// Like `serve_server_transport`, with the client's source
/// address. XHTTP uses it to bind a session to the source IP of
/// its first leg and to bound pre-auth sessions per source;
/// callers that know the peer should prefer this form.
pub async fn serve_server_transport_from<S, F, Fut>(
    stream: S,
    transport: &VlessTransportConfig,
    peer: Option<SocketAddr>,
    mut handler: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnMut(BoxedTransportStream) -> Fut,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    transport.validate()?;
    if matches!(
        transport.kind,
        VlessTransportKind::Http2 | VlessTransportKind::Grpc
    ) {
        return vless_h2::serve(stream, transport, |stream| handler(Box::new(stream))).await;
    }
    if matches!(transport.kind, VlessTransportKind::Xhttp) {
        return vless_xhttp::serve(stream, transport, peer, handler).await;
    }
    handler(apply_server_transport(stream, transport).await?).await
}

async fn apply_server_transport<S>(
    stream: S,
    transport: &VlessTransportConfig,
) -> Result<BoxedTransportStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match transport.kind {
        VlessTransportKind::Tcp => Ok(Box::new(stream)),
        VlessTransportKind::TcpHttpHeader => {
            let mut stream = stream;
            let options = transport
                .http_header
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("TCP HTTP header transport is missing options"))?;
            tokio::time::timeout(
                crate::io_util::HANDSHAKE_TIMEOUT,
                tcp_http_header::server_handshake(&mut stream, options),
            )
            .await
            .map_err(|_| anyhow::anyhow!("TCP HTTP header handshake timed out"))??;
            Ok(Box::new(stream))
        }
        VlessTransportKind::HttpUpgrade => {
            let mut stream = stream;
            // Bounded upgrade-head read: a slow-loris peer must
            // not pin the connection before authentication.
            tokio::time::timeout(
                crate::io_util::HANDSHAKE_TIMEOUT,
                vless_http::server_upgrade(&mut stream, transport),
            )
            .await
            .map_err(|_| anyhow::anyhow!("HTTPUpgrade handshake timed out"))??;
            Ok(Box::new(stream))
        }
        VlessTransportKind::WebSocket => Ok(Box::new(
            tokio::time::timeout(
                crate::io_util::HANDSHAKE_TIMEOUT,
                vless_websocket::server(stream, transport),
            )
            .await
            .map_err(|_| anyhow::anyhow!("WebSocket handshake timed out"))??,
        )),
        VlessTransportKind::Http2 | VlessTransportKind::Grpc => {
            bail!("HTTP/2 transports require the connection dispatcher")
        }
        VlessTransportKind::Xhttp => {
            bail!("XHTTP transports require the session dispatcher")
        }
    }
}

#[cfg(test)]
mod tests;
