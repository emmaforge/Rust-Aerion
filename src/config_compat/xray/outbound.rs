//! Auto-extracted from the xray compatibility module. See `mod.rs` for shared
//! types, imports, and helper functions (brought in via `use super::*`).

use super::*;

impl XrayOutbound {
    pub fn name(&self) -> &str {
        self.tag.as_deref().unwrap_or(&self.protocol)
    }

    pub fn to_client_config(&self, listen: SocketAddr) -> Result<XrayClientConfig> {
        ensure!(
            self.decode_error.is_none(),
            "parse xray outbound {} failed: {}",
            self.name(),
            self.decode_error.as_deref().unwrap_or_default()
        );
        let owner = format!("xray {} outbound {}", self.protocol, self.name());
        ensure_no_extra_fields(&owner, &self.extra)?;
        self.settings.reject_unsupported_extra_fields(&owner)?;
        self.settings
            .reject_irrelevant_fields(&owner, &self.protocol, false)?;
        let allow_tcp_http_header = matches!(
            self.protocol.trim().to_ascii_lowercase().as_str(),
            "vless" | "vmess" | "trojan"
        );
        self.stream_settings.reject_unsupported_fields(
            &owner,
            allow_tcp_http_header,
            &self.protocol,
        )?;
        ensure!(
            xray_tls_ech_server_keys(self.stream_settings.tls_settings.as_ref())?.is_none(),
            "{owner} sets tlsSettings.echServerKeys; ECH server keys do not apply to an outbound and Aerion client does not implement ECH"
        );
        match self.protocol.trim().to_ascii_lowercase().as_str() {
            "anytls" | "any-tls" => Ok(XrayClientConfig::AnyTls(
                self.to_anytls_client_config(listen)?,
            )),
            "freedom" => Ok(XrayClientConfig::Route(
                self.to_route_client_config(listen, RouteDecision::Direct)?,
            )),
            "blackhole" => Ok(XrayClientConfig::Route(
                self.to_route_client_config(listen, RouteDecision::Block)?,
            )),
            "shadowsocks" | "ss" => Ok(XrayClientConfig::Shadowsocks(
                self.to_shadowsocks_client_config(listen)?,
            )),
            "socks" | "socks5" => Ok(XrayClientConfig::SocksProxy(
                self.to_socks_client_config(listen)?,
            )),
            "http" => Ok(XrayClientConfig::HttpProxy(
                self.to_http_client_config(listen)?,
            )),
            "vless" => Ok(XrayClientConfig::Vless(
                self.to_vless_client_config(listen)?,
            )),
            "vmess" => Ok(XrayClientConfig::Vmess(
                self.to_vmess_client_config(listen)?,
            )),
            "trojan" => Ok(XrayClientConfig::Trojan(
                self.to_trojan_client_config(listen)?,
            )),
            "hysteria" | "hysteria2" | "hy2" => Ok(XrayClientConfig::Hysteria2(
                self.to_hysteria2_client_config(listen)?,
            )),
            "mieru" => Ok(XrayClientConfig::Mieru(
                self.to_mieru_client_config(listen)?,
            )),
            other => bail!("unsupported xray outbound protocol {other}"),
        }
    }

    fn to_route_client_config(
        &self,
        listen: SocketAddr,
        default: RouteDecision,
    ) -> Result<RouteClientConfig> {
        ensure_xray_mux_disabled(
            &format!("xray {} outbound {}", self.protocol, self.name()),
            self.mux.as_ref(),
            "Aerion route client does not use Xray mux",
        )?;
        ensure_tcp_network("xray route", self.name(), &self.stream_settings.network)?;
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.is_empty() || stream_security.eq_ignore_ascii_case("none"),
            "xray {} outbound {} uses stream security {}; Aerion route client does not use Xray stream security",
            self.protocol,
            self.name(),
            stream_security
        );
        ensure!(
            self.stream_settings
                .hysteria_settings
                .as_ref()
                .is_none_or(hysteria_settings_is_placeholder)
                && self
                    .stream_settings
                    .finalmask
                    .as_ref()
                    .is_none_or(finalmask_is_placeholder)
                && self
                    .stream_settings
                    .tls_settings
                    .as_ref()
                    .is_none_or(tls_settings_is_placeholder)
                && self
                    .stream_settings
                    .reality_settings
                    .as_ref()
                    .is_none_or(reality_settings_is_placeholder)
                && self
                    .stream_settings
                    .ws_settings
                    .as_ref()
                    .is_none_or(ws_settings_is_placeholder)
                && self
                    .stream_settings
                    .http_upgrade_settings
                    .as_ref()
                    .is_none_or(http_upgrade_settings_is_placeholder)
                && self
                    .stream_settings
                    .grpc_settings
                    .as_ref()
                    .is_none_or(grpc_settings_is_placeholder)
                && self
                    .stream_settings
                    .http_settings
                    .as_ref()
                    .is_none_or(http_settings_is_placeholder)
                && self
                    .stream_settings
                    .xhttp_settings
                    .as_ref()
                    .is_none_or(xhttp_settings_is_placeholder)
                && self
                    .stream_settings
                    .split_http_settings
                    .as_ref()
                    .is_none_or(xhttp_settings_is_placeholder),
            "xray {} outbound {} sets stream transport options; Aerion route client handles plain direct/block routing",
            self.protocol,
            self.name()
        );
        ensure_empty_route_settings(&self.settings, &self.protocol, self.name())?;
        Ok(RouteClientConfig {
            listen,
            default,
            private_block: false,
        })
    }

    fn to_anytls_client_config(&self, listen: SocketAddr) -> Result<ClientConfig> {
        ensure_xray_mux_disabled(
            &format!("xray AnyTLS outbound {}", self.name()),
            self.mux.as_ref(),
            "Aerion AnyTLS client does not use Xray mux",
        )?;
        ensure_tcp_network("xray", self.name(), &self.stream_settings.network)?;
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.is_empty() || stream_security.eq_ignore_ascii_case("tls"),
            "xray AnyTLS outbound {} uses stream security {}; AnyTLS requires TLS",
            self.name(),
            stream_security
        );
        let server = self.first_trojan_server()?;
        self.reject_server_users("AnyTLS", &server)?;
        let tls = self.stream_settings.tls_settings.as_ref();
        ensure_no_alpn(
            "xray",
            self.name(),
            tls.and_then(|settings| settings.alpn.as_ref()),
        )?;
        let (ca_cert_paths, ca_certificates) = xray_tls_client_roots(tls)?;
        Ok(ClientConfig {
            listen,
            server_host: server.address.clone(),
            server_port: server.port,
            password: merge_optional_text(
                &format!("xray AnyTLS outbound {}", self.name()),
                "password",
                server.password,
                self.settings.password.clone(),
            )?
            .with_context(|| format!("xray AnyTLS outbound {} is missing password", self.name()))?,
            sni: sni_or_server(
                tls.and_then(|settings| settings.server_name.as_deref()),
                &server.address,
                self.name(),
            ),
            insecure: tls.map(|settings| settings.allow_insecure).unwrap_or(false),
            client_fingerprint: tls.and_then(|settings| settings.fingerprint),
            ca_cert_paths,
            ca_certificates,
            disable_system_roots: xray_disable_system_roots(tls, true),
            pinned_cert_sha256: xray_pinned_cert_sha256(tls, true),
            padding_scheme: PaddingScheme::default_lines(),
            heartbeat_interval_secs: 30,
            udp: true,
            multiplex: Default::default(),
        })
    }

    fn to_mieru_client_config(&self, listen: SocketAddr) -> Result<MieruClientConfig> {
        ensure_xray_mux_disabled(
            &format!("xray Mieru outbound {}", self.name()),
            self.mux.as_ref(),
            "Aerion Mieru client does not use Xray mux",
        )?;
        ensure_tcp_network("xray", self.name(), &self.stream_settings.network)?;
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.is_empty() || stream_security.eq_ignore_ascii_case("none"),
            "xray Mieru outbound {} uses stream security {}; Mieru uses its own transport crypto",
            self.name(),
            stream_security
        );
        let server = self.first_trojan_server()?;
        self.reject_server_users("Mieru", &server)?;
        let password = merge_optional_text(
            &format!("xray Mieru outbound {}", self.name()),
            "password",
            server.password,
            self.settings.password.clone(),
        )?
        .with_context(|| format!("xray Mieru outbound {} is missing password", self.name()))?;
        // settings.network selects the Mieru underlay; a
        // conflicting stream network was already rejected above
        // unless it is tcp/raw, which is the xray default
        // spelling and does not override an explicit udp.
        if let Some(network) = self.settings.network.as_deref().map(str::trim)
            && !network.is_empty()
            && !network.eq_ignore_ascii_case("tcp")
            && !network.eq_ignore_ascii_case("udp")
        {
            bail!(
                "xray Mieru outbound {} uses settings.network {network}; Aerion Mieru supports tcp or udp",
                self.name()
            );
        }
        Ok(MieruClientConfig {
            listen,
            server_host: server.address,
            server_port: server.port,
            username: self
                .settings
                .user
                .clone()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| password.clone()),
            password,
            hashed_password: None,
            mtu: 0,
            udp: true,
            transport: MieruTransport::parse(
                self.settings
                    .network
                    .as_deref()
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or(&self.stream_settings.network),
            )?,
            traffic_pattern: None,
        })
    }

    fn to_http_client_config(&self, listen: SocketAddr) -> Result<HttpProxyClientConfig> {
        ensure_xray_mux_disabled(
            &format!("xray HTTP outbound {}", self.name()),
            self.mux.as_ref(),
            "HTTP CONNECT proxying does not use Xray mux",
        )?;
        // Without this, network ws/grpc/xhttp plus its settings
        // passed the selected-sub-object check and was silently
        // downgraded to bare TCP CONNECT.
        ensure_tcp_network("xray HTTP", self.name(), &self.stream_settings.network)?;
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.is_empty()
                || stream_security.eq_ignore_ascii_case("none")
                || stream_security.eq_ignore_ascii_case("tls"),
            "xray HTTP outbound {} uses stream security {}; Aerion HTTP proxy supports raw TCP or TLS",
            self.name(),
            stream_security
        );
        let tls_enabled = stream_security.eq_ignore_ascii_case("tls");
        if tls_enabled {
            ensure_http_alpn("xray", self.name(), self.stream_alpn())?;
        } else {
            ensure_no_alpn("xray", self.name(), self.stream_alpn())?;
        }
        let tls = self.stream_settings.tls_settings.as_ref();
        if !tls_enabled {
            ensure!(
                tls.is_none_or(tls_settings_is_placeholder),
                "xray HTTP outbound {} sets TLS-only options while stream security is not tls",
                self.name()
            );
        }
        let (ca_cert_paths, ca_certificates) = if tls_enabled {
            xray_tls_client_roots(tls)?
        } else {
            (Vec::new(), Vec::new())
        };
        let server = self.first_trojan_server()?;
        let server_user = server.users.first();
        let owner = format!("xray HTTP outbound {}", self.name());
        let username = merge_optional_text(
            &owner,
            "user",
            self.settings.user.clone(),
            server_user.and_then(|user| user.user.clone()),
        )?
        .unwrap_or_default();
        let password = merge_optional_text(
            &owner,
            "pass",
            self.settings.pass.clone(),
            server_user.and_then(|user| user.pass.clone()),
        )?
        .unwrap_or_default();
        let server_host = server.address.clone();
        Ok(HttpProxyClientConfig {
            listen,
            server_host: server_host.clone(),
            server_port: server.port,
            username,
            password,
            tls: tls_enabled,
            sni: sni_or_server(
                tls.and_then(|settings| settings.server_name.as_deref()),
                &server_host,
                self.name(),
            ),
            insecure: if tls_enabled {
                tls.map(|settings| settings.allow_insecure).unwrap_or(false)
            } else {
                false
            },
            ca_cert_paths,
            ca_certificates,
            disable_system_roots: xray_disable_system_roots(tls, tls_enabled),
            pinned_cert_sha256: xray_pinned_cert_sha256(tls, tls_enabled),
            client_fingerprint: if tls_enabled {
                tls.and_then(|settings| settings.fingerprint)
            } else {
                None
            },
            extra_headers: self.settings.headers.clone().into_iter().collect(),
        })
    }

    fn to_socks_client_config(&self, listen: SocketAddr) -> Result<SocksProxyClientConfig> {
        ensure_xray_mux_disabled(
            &format!("xray SOCKS outbound {}", self.name()),
            self.mux.as_ref(),
            "SOCKS proxying does not use Xray mux",
        )?;
        ensure_tcp_network("xray SOCKS", self.name(), &self.stream_settings.network)?;
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.is_empty() || stream_security.eq_ignore_ascii_case("none"),
            "xray SOCKS outbound {} uses stream security {}; Aerion SOCKS outbound is plain SOCKS5",
            self.name(),
            stream_security
        );
        ensure_no_alpn("xray", self.name(), self.stream_alpn())?;
        let tls = self.stream_settings.tls_settings.as_ref();
        ensure!(
            tls.is_none_or(tls_settings_is_placeholder),
            "xray SOCKS outbound {} sets TLS-only options",
            self.name()
        );
        ensure!(
            self.settings.headers.is_empty(),
            "xray SOCKS outbound {} sets HTTP headers; SOCKS does not use headers",
            self.name()
        );
        let (tcp, udp) = xray_tcp_udp_outbound_network(self.settings.network.as_deref())?;
        ensure!(
            tcp,
            "xray SOCKS outbound {} uses udp-only network; Aerion SOCKS outbound requires TCP control channel",
            self.name()
        );
        let server = self.first_trojan_server()?;
        let server_user = server.users.first();
        let owner = format!("xray SOCKS outbound {}", self.name());
        let username = merge_optional_text(
            &owner,
            "user",
            self.settings.user.clone(),
            server_user.and_then(|user| user.user.clone()),
        )?
        .unwrap_or_default();
        let password = merge_optional_text(
            &owner,
            "pass",
            self.settings.pass.clone(),
            server_user.and_then(|user| user.pass.clone()),
        )?
        .unwrap_or_default();
        Ok(SocksProxyClientConfig {
            listen,
            server_host: server.address.clone(),
            server_port: server.port,
            username,
            password,
            udp,
        })
    }

    fn to_vless_client_config(&self, listen: SocketAddr) -> Result<VlessClientConfig> {
        let peer = self.first_vless_or_vmess_peer()?;
        let mux = xray_mux_enabled(
            &format!("xray VLESS outbound {}", self.name()),
            self.mux.as_ref(),
        )?;
        let encryption = crate::vless_encryption::VlessEncryptionClient::parse(
            peer.user.encryption.as_deref().unwrap_or_default(),
        )
        .with_context(|| format!("xray VLESS outbound {} encryption", self.name()))?;
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.is_empty()
                || stream_security.eq_ignore_ascii_case("none")
                || stream_security.eq_ignore_ascii_case("tls")
                || stream_security.eq_ignore_ascii_case("reality"),
            "xray VLESS outbound {} uses stream security {}; Aerion VLESS supports raw TCP, TLS, or REALITY",
            self.name(),
            stream_security
        );
        let transport = self.vless_transport_config()?;
        let tls_enabled = stream_security.eq_ignore_ascii_case("tls");
        let reality = if self.is_reality() {
            Some(self.reality_client_config()?)
        } else {
            None
        };
        let owner = format!("xray VLESS outbound {}", self.name());
        let flow = merge_optional_trimmed_text(
            &owner,
            "flow",
            peer.user.flow.clone(),
            self.settings.flow.clone(),
        )?
        .unwrap_or_default();
        let packet_encoding = merge_optional_trimmed_text(
            &owner,
            "packetEncoding",
            peer.user.packet_encoding.clone(),
            self.settings.packet_encoding.clone(),
        )?
        .unwrap_or_default();
        crate::vless::validate_vision_transport(
            &flow,
            &transport,
            tls_enabled || reality.is_some(),
        )
        .with_context(|| format!("xray VLESS outbound {}", self.name()))?;
        if tls_enabled || reality.is_some() {
            ensure_vless_alpn("xray", self.name(), &transport, self.stream_alpn())?;
        } else {
            ensure_no_alpn("xray", self.name(), self.stream_alpn())?;
        }
        let tls = self.stream_settings.tls_settings.as_ref();
        let reality_settings = self.stream_settings.reality_settings.as_ref();
        let tls_server_name = if reality.is_some() {
            reality_settings.and_then(|settings| settings.server_name.as_deref())
        } else if tls_enabled {
            tls.and_then(|settings| settings.server_name.as_deref())
        } else {
            None
        };
        let client_fingerprint = if reality.is_some() {
            reality_settings.and_then(|settings| settings.fingerprint)
        } else if tls_enabled {
            tls.and_then(|settings| settings.fingerprint)
        } else {
            None
        };
        let (ca_cert_paths, ca_certificates) = if tls_enabled {
            xray_tls_client_roots(tls)?
        } else {
            (Vec::new(), Vec::new())
        };
        let server_host = peer.address.clone();
        Ok(VlessClientConfig {
            listen,
            server_host: server_host.clone(),
            server_port: peer.port,
            user_id: peer.user.id.with_context(|| {
                format!("xray VLESS outbound {} is missing user id", self.name())
            })?,
            tls: tls_enabled,
            sni: sni_or_server(tls_server_name, &server_host, self.name()),
            insecure: if tls_enabled {
                tls.map(|settings| settings.allow_insecure).unwrap_or(false)
            } else {
                false
            },
            ca_cert_paths,
            ca_certificates,
            disable_system_roots: xray_disable_system_roots(tls, tls_enabled),
            pinned_cert_sha256: xray_pinned_cert_sha256(tls, tls_enabled),
            flow,
            packet_encoding,
            mux,
            udp: true,
            client_fingerprint,
            reality,
            transport,
            encryption,
            multiplex: Default::default(),
            mux_pool: None,
        })
    }

    fn to_shadowsocks_client_config(&self, listen: SocketAddr) -> Result<ShadowsocksClientConfig> {
        ensure_xray_mux_disabled(
            &format!("xray Shadowsocks outbound {}", self.name()),
            self.mux.as_ref(),
            "Aerion Shadowsocks client does not use Xray mux",
        )?;
        let server = self.first_trojan_server()?;
        self.reject_server_users("Shadowsocks", &server)?;
        ensure_tcp_network("xray", self.name(), &self.stream_settings.network)?;
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.is_empty() || stream_security.eq_ignore_ascii_case("none"),
            "xray Shadowsocks outbound {} uses stream security {}; Aerion Shadowsocks expects raw Shadowsocks transport",
            self.name(),
            stream_security
        );
        // settings.network is the SS tcp/udp switch: honour it
        // instead of hardcoding udp: true. UDP-only cannot be
        // represented (the client always serves TCP), so it
        // fails explicitly like the SOCKS outbound.
        let (tcp, udp) = xray_tcp_udp_outbound_network(self.settings.network.as_deref())
            .with_context(|| format!("xray Shadowsocks outbound {}", self.name()))?;
        ensure!(
            tcp,
            "xray Shadowsocks outbound {} uses udp-only network; Aerion Shadowsocks client requires TCP",
            self.name()
        );
        let owner = format!("xray Shadowsocks outbound {}", self.name());
        let method = merge_optional_trimmed_text(
            &owner,
            "method",
            server.method,
            merge_optional_trimmed_text(
                &owner,
                "method/security",
                self.settings.method.clone(),
                self.settings.security.clone(),
            )?,
        )?
        .with_context(|| {
            format!(
                "xray Shadowsocks outbound {} is missing method",
                self.name()
            )
        })?;
        let password = merge_optional_text(
            &owner,
            "password",
            server.password,
            self.settings.password.clone(),
        )?
        .with_context(|| {
            format!(
                "xray Shadowsocks outbound {} is missing password",
                self.name()
            )
        })?;
        Ok(ShadowsocksClientConfig {
            listen,
            server_host: server.address.clone(),
            server_port: server.port,
            method,
            password,
            udp,
            udp_over_tcp: false,
            multiplex: Default::default(),
            mux_pool: None,
        })
    }

    fn to_vmess_client_config(&self, listen: SocketAddr) -> Result<VmessClientConfig> {
        ensure_xray_mux_disabled(
            &format!("xray VMess outbound {}", self.name()),
            self.mux.as_ref(),
            "Aerion VMess client does not use Xray mux",
        )?;
        let peer = self.first_vless_or_vmess_peer()?;
        ensure_raw_or_tls_stream_security(
            "xray VMess",
            self.name(),
            &self.stream_settings.security,
        )?;
        let transport = self.vless_transport_config()?;
        if let (Some(user_alter), Some(settings_alter)) =
            (peer.user.alter_id, self.settings.alter_id)
        {
            ensure!(
                user_alter == settings_alter,
                "xray VMess outbound {} sets alterId in two places with different values; keep one",
                self.name()
            );
        }
        let alter_id = peer.user.alter_id.or(self.settings.alter_id).unwrap_or(0);
        ensure!(
            alter_id == 0,
            "xray VMess outbound {} uses legacy alterId {}; Aerion implements AEAD VMess only",
            self.name(),
            alter_id
        );
        let owner = format!("xray VMess outbound {}", self.name());
        let packet_encoding = merge_optional_trimmed_text(
            &owner,
            "packetEncoding",
            peer.user.packet_encoding.clone(),
            self.settings.packet_encoding.clone(),
        )?
        .unwrap_or_default();
        let security = merge_optional_trimmed_text(
            &owner,
            "security",
            peer.user.security.clone(),
            self.settings.security.clone(),
        )?
        .unwrap_or_else(|| "auto".to_string());
        ensure_vmess_packet_encoding(&packet_encoding)
            .with_context(|| format!("xray VMess outbound {} packetEncoding", self.name()))?;
        let tls = self.stream_settings.tls_settings.as_ref();
        let tls_enabled = self
            .stream_settings
            .security
            .trim()
            .eq_ignore_ascii_case("tls");
        if tls_enabled {
            ensure_vless_alpn("xray", self.name(), &transport, self.stream_alpn())?;
        } else {
            ensure_no_alpn("xray", self.name(), self.stream_alpn())?;
        }
        let (ca_cert_paths, ca_certificates) = if tls_enabled {
            xray_tls_client_roots(tls)?
        } else {
            (Vec::new(), Vec::new())
        };
        let server_host = peer.address.clone();
        Ok(VmessClientConfig {
            listen,
            server_host: server_host.clone(),
            server_port: peer.port,
            user_id: peer.user.id.with_context(|| {
                format!("xray VMess outbound {} is missing user id", self.name())
            })?,
            security,
            packet_encoding,
            udp: true,
            tls: tls_enabled,
            sni: sni_or_server(
                tls.and_then(|settings| settings.server_name.as_deref()),
                &server_host,
                self.name(),
            ),
            insecure: if tls_enabled {
                tls.map(|settings| settings.allow_insecure).unwrap_or(false)
            } else {
                false
            },
            ca_cert_paths,
            ca_certificates,
            disable_system_roots: xray_disable_system_roots(tls, tls_enabled),
            pinned_cert_sha256: xray_pinned_cert_sha256(tls, tls_enabled),
            client_fingerprint: if tls_enabled {
                tls.and_then(|settings| settings.fingerprint)
            } else {
                None
            },
            transport,
            multiplex: Default::default(),
            mux_pool: None,
        })
    }

    fn to_trojan_client_config(&self, listen: SocketAddr) -> Result<TrojanClientConfig> {
        ensure_xray_mux_disabled(
            &format!("xray Trojan outbound {}", self.name()),
            self.mux.as_ref(),
            "Aerion Trojan client does not use Xray mux",
        )?;
        let server = self.first_trojan_server()?;
        let transport = self.vless_transport_config()?;
        ensure_tls_or_reality("xray Trojan", self.name(), &self.stream_settings.security)?;
        ensure_vless_alpn("xray", self.name(), &transport, self.stream_alpn())?;
        let reality = if self.is_reality() {
            Some(self.reality_client_config()?)
        } else {
            None
        };
        let tls = self.stream_settings.tls_settings.as_ref();
        let reality_settings = self.stream_settings.reality_settings.as_ref();
        let (ca_cert_paths, ca_certificates) = if reality.is_some() {
            (Vec::new(), Vec::new())
        } else {
            xray_tls_client_roots(tls)?
        };
        self.reject_server_users("Trojan", &server)?;
        let password = merge_optional_text(
            &format!("xray Trojan outbound {}", self.name()),
            "password",
            server.password.clone(),
            self.settings.password.clone(),
        )?
        .with_context(|| format!("xray Trojan outbound {} is missing password", self.name()))?;
        let server_host = server.address.clone();
        Ok(TrojanClientConfig {
            listen,
            server_host: server_host.clone(),
            server_port: server.port,
            password,
            sni: sni_or_server(
                if reality.is_some() {
                    reality_settings.and_then(|settings| settings.server_name.as_deref())
                } else {
                    tls.and_then(|settings| settings.server_name.as_deref())
                },
                &server_host,
                self.name(),
            ),
            insecure: if reality.is_some() {
                false
            } else {
                tls.map(|settings| settings.allow_insecure).unwrap_or(false)
            },
            ca_cert_paths,
            ca_certificates,
            disable_system_roots: xray_disable_system_roots(tls, reality.is_none()),
            pinned_cert_sha256: xray_pinned_cert_sha256(tls, reality.is_none()),
            udp: true,
            client_fingerprint: if reality.is_some() {
                reality_settings.and_then(|settings| settings.fingerprint)
            } else {
                tls.and_then(|settings| settings.fingerprint)
            },
            reality,
            transport,
            multiplex: Default::default(),
            mux_pool: None,
        })
    }

    fn to_hysteria2_client_config(&self, listen: SocketAddr) -> Result<Hysteria2ClientConfig> {
        ensure_xray_mux_disabled(
            &format!("xray Hysteria outbound {}", self.name()),
            self.mux.as_ref(),
            "Aerion Hysteria2 client does not use Xray mux",
        )?;
        let server = self.first_trojan_server()?;
        self.reject_server_users("Hysteria", &server)?;
        // Hysteria2 is always TLS-backed: security reality/none
        // (or anything else) must fail instead of being silently
        // run as plain TLS. realitySettings with data is already
        // rejected as unselected unless security is reality,
        // which lands here.
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.is_empty() || stream_security.eq_ignore_ascii_case("tls"),
            "xray Hysteria outbound {} uses stream security {}; Aerion Hysteria2 expects TLS-backed hysteria transport",
            self.name(),
            stream_security
        );
        let hysteria = self.stream_settings.hysteria_settings.as_ref();
        let version = xray_hysteria_version(
            &format!("xray Hysteria outbound {}", self.name()),
            self.settings.version,
            hysteria.and_then(|settings| settings.version),
        )?;
        ensure!(
            !self.protocol.trim().eq_ignore_ascii_case("hysteria") || version == Some(2),
            "xray Hysteria outbound {} uses version {:?}; Aerion supports Hysteria2 version 2",
            self.name(),
            version
        );
        if let Some(version) = version {
            ensure!(
                version == 2,
                "xray Hysteria outbound {} uses version {}; Aerion supports Hysteria2 version 2",
                self.name(),
                version
            );
        }
        let network = self.stream_settings.network.trim();
        if self.protocol.trim().eq_ignore_ascii_case("hysteria") {
            ensure!(
                network.eq_ignore_ascii_case("hysteria"),
                "xray Hysteria outbound {} uses network {}; Xray Hysteria profiles use hysteria transport",
                self.name(),
                network
            );
        } else {
            ensure!(
                network.is_empty()
                    || network.eq_ignore_ascii_case("tcp")
                    || network.eq_ignore_ascii_case("hysteria"),
                "xray Hysteria2 outbound {} uses network {}; Aerion Hysteria2 expects hysteria transport",
                self.name(),
                network
            );
        }
        let tls = self.stream_settings.tls_settings.as_ref();
        ensure_hysteria_alpn(
            "xray",
            self.name(),
            tls.and_then(|settings| settings.alpn.as_ref()),
        )?;
        ensure!(
            !hysteria
                .and_then(|settings| settings.udp_hop.as_ref())
                .is_some_and(|value| !value_is_default_placeholder(value)),
            "xray Hysteria outbound {} enables UDP port hopping; Aerion Hysteria2 client expects one fixed port",
            self.name()
        );
        ensure!(
            !hysteria
                .and_then(|settings| settings.masquerade.as_ref())
                .is_some_and(|value| !value_is_default_placeholder(value)),
            "xray Hysteria outbound {} sets masquerade; Aerion Hysteria2 client binding does not expose masquerade",
            self.name()
        );
        let finalmask = self.stream_settings.finalmask.as_ref();
        if let Some(finalmask) = finalmask {
            ensure!(
                finalmask.tcp.is_empty(),
                "xray Hysteria outbound {} sets finalmask TCP masks; Aerion Hysteria2 only maps salamander UDP obfs",
                self.name()
            );
            ensure!(
                finalmask.udp.len() <= 1,
                "xray Hysteria outbound {} sets multiple finalmask UDP masks; Aerion Hysteria2 exposes one obfs layer",
                self.name()
            );
            ensure!(
                !finalmask
                    .quic_params
                    .as_ref()
                    .and_then(|params| params.udp_hop.as_ref())
                    .is_some_and(|value| !value_is_default_placeholder(value)),
                "xray Hysteria outbound {} enables finalmask UDP port hopping; Aerion Hysteria2 client expects one fixed port",
                self.name()
            );
            ensure!(
                finalmask
                    .quic_params
                    .as_ref()
                    .and_then(|params| params.bbr_profile.as_deref())
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .is_none_or(|value| value.eq_ignore_ascii_case("standard")),
                "xray Hysteria outbound {} sets finalmask bbrProfile {:?}; Aerion Hysteria2 uses the default BBR profile",
                self.name(),
                finalmask
                    .quic_params
                    .as_ref()
                    .and_then(|params| params.bbr_profile.as_ref())
            );
            ensure!(
                !finalmask
                    .quic_params
                    .as_ref()
                    .map(|params| params.debug)
                    .unwrap_or(false),
                "xray Hysteria outbound {} enables finalmask quicParams debug; Aerion Hysteria2 client does not expose QUIC debug toggles",
                self.name()
            );
        }
        let (obfs, obfs_password) = match finalmask.and_then(|finalmask| finalmask.udp.first()) {
            Some(mask) => {
                ensure!(
                    mask.kind.eq_ignore_ascii_case("salamander"),
                    "xray Hysteria outbound {} uses finalmask UDP mask {}; Aerion supports salamander",
                    self.name(),
                    mask.kind
                );
                let password = mask
                    .settings
                    .as_ref()
                    .and_then(|settings| settings.get("password"))
                    .and_then(Value::as_str)
                    .with_context(|| {
                        format!(
                            "xray Hysteria outbound {} salamander mask is missing password",
                            self.name()
                        )
                    })?
                    .to_string();
                ensure!(
                    !password.is_empty(),
                    "xray Hysteria outbound {} salamander mask password must not be empty",
                    self.name()
                );
                (Some("salamander".to_string()), Some(password))
            }
            None => (None, None),
        };
        let owner = format!("xray Hysteria outbound {}", self.name());
        let congestion_control = xray_hysteria_congestion(
            &owner,
            finalmask
                .and_then(|finalmask| finalmask.quic_params.as_ref())
                .and_then(|params| params.congestion.clone()),
            hysteria.and_then(|settings| settings.congestion.clone()),
        )?;
        let download_bandwidth = xray_hysteria_bandwidth(
            &owner,
            "download bandwidth",
            finalmask
                .and_then(|finalmask| finalmask.quic_params.as_ref())
                .and_then(|params| params.brutal_down),
            hysteria.and_then(|settings| settings.down),
        )?;
        let upload_bandwidth = xray_hysteria_bandwidth(
            &owner,
            "upload bandwidth",
            finalmask
                .and_then(|finalmask| finalmask.quic_params.as_ref())
                .and_then(|params| params.brutal_up),
            hysteria.and_then(|settings| settings.up),
        )?;
        // Every credential spelling merges: hysteriaSettings
        // .auth, servers[].password, settings.password,
        // settings.auth. Distinct values conflict.
        let password = merge_optional_text(
            &owner,
            "auth/password",
            hysteria.and_then(|settings| settings.auth.clone()),
            merge_optional_text(
                &owner,
                "auth/password",
                server.password.clone(),
                merge_optional_text(
                    &owner,
                    "auth/password",
                    self.settings.password.clone(),
                    self.settings.auth.clone(),
                )?,
            )?,
        )?
        .with_context(|| {
            format!(
                "xray Hysteria2 outbound {} is missing password",
                self.name()
            )
        })?;
        let (ca_cert_paths, ca_certificates) = xray_tls_client_roots(tls)?;
        Ok(Hysteria2ClientConfig {
            listen,
            server_host: server.address.clone(),
            server_port: server.port,
            password,
            sni: sni_or_server(
                tls.and_then(|settings| settings.server_name.as_deref()),
                &server.address,
                self.name(),
            ),
            insecure: tls.map(|settings| settings.allow_insecure).unwrap_or(false),
            certificate_fingerprint: None,
            ca_cert_paths,
            ca_certificates,
            disable_system_roots: xray_disable_system_roots(tls, true),
            pinned_cert_sha256: xray_pinned_cert_sha256(tls, true),
            obfs,
            obfs_password,
            upload_bandwidth,
            download_bandwidth,
            udp: true,
            congestion_control,
        })
    }

    /// servers[].users is the HTTP/SOCKS credential shape;
    /// other protocols must not silently ignore it.
    fn reject_server_users(&self, protocol: &str, server: &XrayServer) -> Result<()> {
        ensure!(
            server.users.iter().all(|user| {
                !option_text_has_data(&user.user) && !option_text_has_data(&user.pass)
            }),
            "xray {protocol} outbound {} sets servers[].users; this protocol does not use HTTP/SOCKS server users",
            self.name()
        );
        Ok(())
    }

    fn first_vless_or_vmess_peer(&self) -> Result<XrayServerUser> {
        ensure!(
            self.settings.vnext.len() <= 1
                && self
                    .settings
                    .vnext
                    .first()
                    .is_none_or(|vnext| vnext.users.len() <= 1),
            "xray outbound {} sets multiple vnext entries or users; Aerion uses one peer per outbound",
            self.name()
        );
        let owner = format!("xray {} outbound {}", self.protocol.trim(), self.name());
        if let Some(vnext) = self.settings.vnext.first() {
            let mut user = vnext
                .users
                .first()
                .cloned()
                .with_context(|| format!("xray outbound {} has no users", self.name()))?;
            user.reject_irrelevant_fields(&owner, &self.protocol, false)?;
            // Flat address/port/id merge with the vnext shape:
            // identical values are fine, distinct values fail
            // instead of the flat spelling being dropped.
            let address = merge_optional_trimmed_text(
                &owner,
                "address",
                Some(vnext.address.clone()),
                self.settings.address.clone(),
            )?
            .with_context(|| format!("xray outbound {} is missing address", self.name()))?;
            let port = merge_peer_port(&owner, vnext.port, self.settings.port)?;
            user.id = merge_optional_trimmed_text(
                &owner,
                "id",
                user.id.clone(),
                self.settings.id.clone(),
            )?;
            let address = validate_xray_peer(&owner, &address, port)?;
            return Ok(XrayServerUser {
                address,
                port,
                user,
            });
        }
        let address = self
            .settings
            .address
            .clone()
            .with_context(|| format!("xray outbound {} is missing address", self.name()))?;
        let port = self
            .settings
            .port
            .filter(|port| *port != 0)
            .with_context(|| format!("xray outbound {} is missing port", self.name()))?;
        let address = validate_xray_peer(&owner, &address, port)?;
        let user = XrayUser {
            id: self.settings.id.clone(),
            password: None,
            auth: None,
            method: None,
            encryption: None,
            flow: self.settings.flow.clone(),
            packet_encoding: self.settings.packet_encoding.clone(),
            security: self.settings.security.clone(),
            alter_id: self.settings.alter_id,
            extra: Map::new(),
        };
        user.reject_irrelevant_fields(&owner, &self.protocol, false)?;
        Ok(XrayServerUser {
            address,
            port,
            user,
        })
    }

    fn first_trojan_server(&self) -> Result<XrayServer> {
        ensure!(
            self.settings.servers.len() <= 1
                && self
                    .settings
                    .servers
                    .first()
                    .is_none_or(|server| server.users.len() <= 1),
            "xray outbound {} sets multiple servers or server users; Aerion uses one peer per outbound",
            self.name()
        );
        let owner = format!("xray {} outbound {}", self.protocol.trim(), self.name());
        if let Some(server) = self.settings.servers.first() {
            let mut server = server.clone();
            server.address = merge_optional_trimmed_text(
                &owner,
                "address",
                Some(server.address.clone()),
                self.settings.address.clone(),
            )?
            .with_context(|| format!("xray outbound {} is missing address", self.name()))?;
            server.port = merge_peer_port(&owner, server.port, self.settings.port)?;
            server.address = validate_xray_peer(&owner, &server.address, server.port)?;
            return Ok(server);
        }
        let address = self
            .settings
            .address
            .clone()
            .with_context(|| format!("xray outbound {} is missing address", self.name()))?;
        let port = self
            .settings
            .port
            .filter(|port| *port != 0)
            .with_context(|| format!("xray outbound {} is missing port", self.name()))?;
        let address = validate_xray_peer(&owner, &address, port)?;
        Ok(XrayServer {
            address,
            port,
            password: self.settings.password.clone(),
            method: self.settings.method.clone(),
            users: Vec::new(),
            extra: Map::new(),
        })
    }

    fn is_reality(&self) -> bool {
        self.stream_settings
            .security
            .trim()
            .eq_ignore_ascii_case("reality")
    }

    fn reality_client_config(&self) -> Result<RealityClientConfig> {
        let settings = self
            .stream_settings
            .reality_settings
            .as_ref()
            .with_context(|| {
                format!(
                    "xray REALITY outbound {} is missing realitySettings",
                    self.name()
                )
            })?;
        ensure!(
            !settings.show
                && !option_text_has_data(&settings.dest)
                && settings.xver.is_none_or(|xver| xver == 0)
                && settings
                    .server_names
                    .iter()
                    .all(|value| value.trim().is_empty())
                && !option_text_has_data(&settings.private_key)
                && settings
                    .short_ids
                    .iter()
                    .all(|value| value.trim().is_empty())
                && !option_text_has_data(&settings.min_client_ver)
                && !option_text_has_data(&settings.max_client_ver)
                && settings.max_time_diff_ms.is_none_or(|value| value == 0)
                && settings.after_bytes.is_none()
                && settings.bytes_per_sec.is_none()
                && settings.burst_bytes_per_sec.is_none()
                && !option_text_has_data(&settings.mldsa65_seed)
                && !option_text_has_data(&settings.mldsa65_verify),
            "xray REALITY outbound {} sets server-only realitySettings fields",
            self.name()
        );
        ensure!(
            settings
                .spider_x
                .as_deref()
                .map(str::trim)
                .is_none_or(|value| value.is_empty() || value == "/")
                && !settings
                    .spider_y
                    .as_ref()
                    .is_some_and(|value| !value_is_default_placeholder(value)),
            "xray REALITY outbound {} sets spiderX/spiderY camouflage crawling; Aerion REALITY client does not implement it",
            self.name()
        );
        RealityClientConfig::from_strings(
            settings.public_key.as_deref().with_context(|| {
                format!("xray REALITY outbound {} is missing publicKey", self.name())
            })?,
            settings.short_id.as_deref().unwrap_or_default(),
        )
    }

    fn stream_alpn(&self) -> Option<&OneOrManyStrings> {
        if self.is_reality() {
            self.stream_settings
                .reality_settings
                .as_ref()
                .and_then(|settings| settings.alpn.as_ref())
        } else {
            self.stream_settings
                .tls_settings
                .as_ref()
                .and_then(|settings| settings.alpn.as_ref())
        }
    }

    pub(super) fn vless_transport_config(&self) -> Result<VlessTransportConfig> {
        if let Some(header) = self.stream_settings.tcp_http_header(&format!(
            "xray {} {}",
            self.protocol,
            self.name()
        ))? {
            let network = self.stream_settings.network.trim();
            ensure!(
                network.is_empty()
                    || network.eq_ignore_ascii_case("tcp")
                    || network.eq_ignore_ascii_case("raw"),
                "xray {} {} sets tcpSettings.header type http with network {}; HTTP header camouflage requires raw TCP",
                self.protocol,
                self.name(),
                network
            );
            return VlessTransportConfig::tcp_http_header(header);
        }
        // Trim like every other branch: " ws " used to fall
        // through to from_network and drop wsSettings.
        if self
            .stream_settings
            .network
            .trim()
            .eq_ignore_ascii_case("ws")
            || self
                .stream_settings
                .network
                .trim()
                .eq_ignore_ascii_case("websocket")
        {
            return VlessTransportConfig::from_headers(
                &self.stream_settings.network,
                self.stream_settings
                    .ws_settings
                    .as_ref()
                    .and_then(|settings| settings.path.clone()),
                self.stream_settings
                    .ws_settings
                    .as_ref()
                    .map(|settings| settings.headers.clone())
                    .unwrap_or_default(),
            );
        }
        if self
            .stream_settings
            .network
            .trim()
            .eq_ignore_ascii_case("httpupgrade")
        {
            let settings = self.stream_settings.http_upgrade_settings.as_ref();
            return VlessTransportConfig::from_network(
                &self.stream_settings.network,
                settings.and_then(|settings| settings.path.clone()),
                settings.and_then(|settings| settings.host.clone()),
                settings
                    .map(|settings| settings.headers.clone().into_iter().collect())
                    .unwrap_or_default(),
            );
        }
        if self
            .stream_settings
            .network
            .trim()
            .eq_ignore_ascii_case("grpc")
        {
            let settings = self.stream_settings.grpc_settings.as_ref();
            return VlessTransportConfig::from_network(
                &self.stream_settings.network,
                settings.and_then(|settings| settings.service_name.clone()),
                settings.and_then(|settings| settings.authority.clone()),
                settings
                    .map(|settings| settings.headers.clone().into_iter().collect())
                    .unwrap_or_default(),
            );
        }
        // network "http" is the xray HTTP/2 transport spelling;
        // it must consume httpSettings like h2/http2 instead of
        // falling through and dropping path/host/headers.
        if self
            .stream_settings
            .network
            .trim()
            .eq_ignore_ascii_case("h2")
            || self
                .stream_settings
                .network
                .trim()
                .eq_ignore_ascii_case("http2")
            || self
                .stream_settings
                .network
                .trim()
                .eq_ignore_ascii_case("http")
        {
            let settings = self.stream_settings.http_settings.as_ref();
            return VlessTransportConfig::from_network(
                &self.stream_settings.network,
                settings.and_then(|settings| settings.path.clone()),
                single_transport_host(
                    settings.and_then(|settings| settings.host.as_ref()),
                    "httpSettings.host",
                )?,
                settings
                    .map(|settings| settings.headers.clone().into_iter().collect())
                    .unwrap_or_default(),
            );
        }
        if self
            .stream_settings
            .network
            .trim()
            .eq_ignore_ascii_case("xhttp")
            || self
                .stream_settings
                .network
                .trim()
                .eq_ignore_ascii_case("splithttp")
        {
            // xhttpSettings and splitHTTPSettings are two
            // spellings of one block: identical/placeholder
            // values merge, distinct values conflict.
            let settings = match (
                self.stream_settings.xhttp_settings.as_ref(),
                self.stream_settings.split_http_settings.as_ref(),
            ) {
                (Some(xhttp), Some(split))
                    if !xhttp_settings_is_placeholder(xhttp)
                        && !xhttp_settings_is_placeholder(split) =>
                {
                    ensure!(
                        xhttp == split,
                        "xray {} {} sets both xhttpSettings and splitHTTPSettings with different values; keep one",
                        self.protocol,
                        self.name()
                    );
                    Some(xhttp)
                }
                (Some(xhttp), _) if !xhttp_settings_is_placeholder(xhttp) => Some(xhttp),
                (_, split) => split,
            };
            return VlessTransportConfig::xhttp(
                settings.and_then(|settings| settings.path.clone()),
                single_transport_host(
                    settings.and_then(|settings| settings.host.as_ref()),
                    "xhttpSettings.host",
                )?,
                settings
                    .map(|settings| settings.headers.clone().into_iter().collect())
                    .unwrap_or_default(),
                settings.and_then(|settings| settings.mode.clone()),
            );
        }
        VlessTransportConfig::from_network(&self.stream_settings.network, None, None, Vec::new())
    }
}

/// A transport host array with several distinct values cannot
/// be represented by the single-host transport config; taking
/// the first silently would change the camouflage host.
fn single_transport_host(host: Option<&OneOrManyStrings>, field: &str) -> Result<Option<String>> {
    let mut hosts: Vec<String> = host
        .map(|host| host.to_vec())
        .unwrap_or_default()
        .into_iter()
        .map(|host| host.trim().to_string())
        .filter(|host| !host.is_empty())
        .collect();
    hosts.sort();
    hosts.dedup();
    ensure!(
        hosts.len() <= 1,
        "xray streamSettings {field} sets multiple hosts {hosts:?}; Aerion transport config carries one host"
    );
    Ok(hosts.into_iter().next())
}
