//! Auto-extracted from the xray compatibility module. See `mod.rs` for shared
//! types, imports, and helper functions (brought in via `use super::*`).

use super::*;

impl XrayInbound {
    pub fn name(&self) -> &str {
        self.tag.as_deref().unwrap_or(&self.protocol)
    }

    pub fn to_server_config(&self) -> Result<XrayServerConfig> {
        let owner = format!("xray {} inbound {}", self.protocol, self.name());
        ensure_no_extra_fields(&owner, &self.extra)?;
        self.settings.reject_unsupported_extra_fields(&owner)?;
        self.settings
            .reject_irrelevant_fields(&owner, &self.protocol, true)?;
        for (index, client) in self.settings.clients.iter().enumerate() {
            client.reject_irrelevant_fields(
                &format!("{owner} settings.clients[{index}]"),
                &self.protocol,
                true,
            )?;
        }
        if self.listen.is_none() {
            tracing::warn!(
                inbound = %self.name(),
                "xray inbound has no listen address; defaulting to 0.0.0.0 (all interfaces)"
            );
        }
        let allow_tcp_http_header = matches!(
            self.protocol.trim().to_ascii_lowercase().as_str(),
            "vless" | "vmess" | "trojan"
        );
        self.stream_settings.reject_unsupported_fields(
            &owner,
            allow_tcp_http_header,
            &self.protocol,
        )?;
        match self.protocol.trim().to_ascii_lowercase().as_str() {
            "anytls" | "any-tls" => Ok(XrayServerConfig::AnyTls(
                self.to_anytls_server_config()
                    .with_context(|| format!("convert xray AnyTLS inbound {}", self.name()))?,
            )),
            "shadowsocks" | "ss" => Ok(XrayServerConfig::Shadowsocks(
                self.to_shadowsocks_server_config()
                    .with_context(|| format!("convert xray Shadowsocks inbound {}", self.name()))?,
            )),
            "hysteria" | "hysteria2" | "hy2" => Ok(XrayServerConfig::Hysteria2(
                self.to_hysteria2_server_config()
                    .with_context(|| format!("convert xray Hysteria2 inbound {}", self.name()))?,
            )),
            "mieru" => Ok(XrayServerConfig::Mieru(
                self.to_mieru_server_config()
                    .with_context(|| format!("convert xray Mieru inbound {}", self.name()))?,
            )),
            "trojan" => Ok(XrayServerConfig::Trojan(
                self.to_trojan_server_config()
                    .with_context(|| format!("convert xray Trojan inbound {}", self.name()))?,
            )),
            "vless" => Ok(XrayServerConfig::Vless(
                self.to_vless_server_config()
                    .with_context(|| format!("convert xray VLESS inbound {}", self.name()))?,
            )),
            "vmess" => Ok(XrayServerConfig::Vmess(
                self.to_vmess_server_config()
                    .with_context(|| format!("convert xray VMess inbound {}", self.name()))?,
            )),
            other => bail!(
                "unsupported xray inbound {} protocol {}; Aerion cannot run this inbound protocol as a server",
                self.name(),
                other
            ),
        }
    }

    fn to_shadowsocks_server_config(&self) -> Result<ShadowsocksServerConfig> {
        ensure_tcp_network("xray", self.name(), &self.stream_settings.network)?;
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.is_empty() || stream_security.eq_ignore_ascii_case("none"),
            "xray Shadowsocks inbound {} uses stream security {}; Aerion Shadowsocks expects raw Shadowsocks transport",
            self.name(),
            stream_security
        );
        let primary = self.settings.clients.first();
        let owner = format!("xray Shadowsocks inbound {}", self.name());
        let method = merge_optional_trimmed_text(
            &owner,
            "method",
            primary.and_then(|user| user.method.clone()),
            merge_optional_trimmed_text(
                &owner,
                "method/security",
                primary.and_then(|user| user.security.clone()),
                merge_optional_trimmed_text(
                    &owner,
                    "method/security",
                    self.settings.method.clone(),
                    self.settings.security.clone(),
                )?,
            )?,
        )?
        .with_context(|| format!("xray Shadowsocks inbound {} is missing method", self.name()))?;
        // Multi-client shape: every client is a user and
        // settings.password (if any) is the server key. Promoting
        // the first client to `password` would drop that user from
        // trial-decryption/EIH multi-user serving entirely.
        let multi_client = self.settings.clients.len() > 1;
        let password = if multi_client {
            crate::config_compat::common::warn_if_empty_credential(
                "password",
                self.settings.password.clone().unwrap_or_default(),
            )
        } else {
            primary
                .and_then(|user| user.password.clone())
                .or(self.settings.password.clone())
                .with_context(|| {
                    format!(
                        "xray Shadowsocks inbound {} is missing password",
                        self.name()
                    )
                })?
        };
        let (tcp, udp) = xray_tcp_udp_network(self.settings.network.as_deref())?;
        Ok(ShadowsocksServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("xray", self.listen.as_deref().unwrap_or("0.0.0.0"))?,
                self.port.with_context(|| {
                    format!("xray Shadowsocks inbound {} is missing port", self.name())
                })?,
            ),
            method: method.clone(),
            password: password.clone(),
            users: {
                let mut users = Vec::new();
                // Single-client shape: a differing settings.password
                // is another credential, not an override to drop.
                if !multi_client
                    && let Some(extra) = self
                        .settings
                        .password
                        .as_ref()
                        .filter(|extra| !extra.trim().is_empty() && **extra != password)
                {
                    users.push(extra.clone());
                }
                users.extend(
                    self.settings
                        .clients
                        .iter()
                        .skip(if multi_client { 0 } else { 1 })
                        .map(|user| {
                    let user_method = merge_optional_trimmed_text(
                        &format!("xray Shadowsocks inbound {}", self.name()),
                        "method/security",
                        user.method.clone(),
                        user.security.clone(),
                    )?
                    .unwrap_or_default();
                    ensure!(
                        user_method.trim().is_empty() || user_method.eq_ignore_ascii_case(&method),
                        "xray Shadowsocks inbound {} client uses method {}; Aerion Shadowsocks server expects one method per inbound",
                        self.name(),
                        user_method
                    );
                            user.password.clone().with_context(|| {
                                format!(
                                    "xray Shadowsocks inbound {} client is missing password",
                                    self.name()
                                )
                            })
                        })
                        .collect::<Result<Vec<_>>>()?,
                );
                // Duplicate credentials serve one user; dedupe
                // (never log the credential itself).
                {
                    let before = users.len();
                    let mut seen = std::collections::HashSet::new();
                    users.retain(|user| seen.insert(user.clone()));
                    if users.len() != before {
                        tracing::warn!(
                            "xray Shadowsocks inbound {} has duplicate client credentials; deduplicated",
                            self.name()
                        );
                    }
                }
                // Legacy multi-client shape: settings.password is
                // optional and `password` stays empty while every
                // client is a user (checked non-empty below). A
                // 2022 method instead needs settings.password as
                // the server key (iPSK), so empty stays an error.
                let is_2022 = method.trim().to_ascii_lowercase().starts_with("2022-");
                ensure!(
                    !method.trim().is_empty()
                        && (!password.trim().is_empty() || (multi_client && !is_2022))
                        && users.iter().all(|user| !user.trim().is_empty()),
                    "xray Shadowsocks inbound {} has an empty method or password",
                    self.name()
                );
                users
            },
            tcp,
            udp,
            udp_over_tcp: false,
        })
    }

    fn to_anytls_server_config(&self) -> Result<ServerConfig> {
        ensure_tcp_network("xray", self.name(), &self.stream_settings.network)?;
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.is_empty() || stream_security.eq_ignore_ascii_case("tls"),
            "xray AnyTLS inbound {} uses stream security {}; AnyTLS requires TLS",
            self.name(),
            stream_security
        );
        ensure_no_alpn(
            "xray",
            self.name(),
            self.stream_settings
                .tls_settings
                .as_ref()
                .and_then(|settings| settings.alpn.as_ref()),
        )?;
        let certificate = xray_first_server_certificate(
            self.stream_settings.tls_settings.as_ref(),
            "AnyTLS",
            self.name(),
        )?;
        let (cert_path, key_path, certificates, key) =
            xray_tls_server_identity(certificate, "AnyTLS", self.name())?;
        let ech = xray_tls_ech_server_keys(self.stream_settings.tls_settings.as_ref())?;
        // Merge every credential source: settings.password and
        // all clients. Taking one source used to drop the first
        // client whenever settings.password was also present.
        let mut credentials: Vec<String> = Vec::new();
        if let Some(password) = &self.settings.password {
            credentials.push(password.clone());
        }
        for user in &self.settings.clients {
            let credential = merge_optional_text(
                &format!("xray AnyTLS inbound {}", self.name()),
                "password/id",
                user.password.clone(),
                user.id.clone(),
            )?
            .with_context(|| {
                format!(
                    "xray AnyTLS inbound {} client is missing password",
                    self.name()
                )
            })?;
            ensure!(
                !credential.trim().is_empty(),
                "xray AnyTLS inbound {} has a client with an empty password",
                self.name()
            );
            credentials.push(credential);
        }
        // settings.password "" is a generator placeholder.
        credentials.retain(|password| !password.trim().is_empty());
        // Dedupe preserving source order: the first credential
        // is the primary password, sorting would silently
        // promote a different user to primary.
        let mut seen = std::collections::HashSet::new();
        credentials.retain(|password| seen.insert(password.clone()));
        let mut credentials = credentials.into_iter();
        let password = credentials
            .next()
            .with_context(|| format!("xray AnyTLS inbound {} is missing password", self.name()))?;
        let users: Vec<String> = credentials.collect();
        Ok(ServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("xray", self.listen.as_deref().unwrap_or("0.0.0.0"))?,
                self.port.with_context(|| {
                    format!("xray AnyTLS inbound {} is missing port", self.name())
                })?,
            ),
            password,
            users,
            cert_path,
            key_path,
            certificates,
            key,
            padding_scheme: PaddingScheme::default_lines(),
            heartbeat_interval_secs: 30,
            ech,
            multiplex: Default::default(),
        })
    }

    fn to_mieru_server_config(&self) -> Result<MieruServerConfig> {
        ensure_tcp_network("xray", self.name(), &self.stream_settings.network)?;
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.is_empty() || stream_security.eq_ignore_ascii_case("none"),
            "xray Mieru inbound {} uses stream security {}; Mieru uses its own transport crypto",
            self.name(),
            stream_security
        );
        if let Some(network) = self.settings.network.as_deref().map(str::trim)
            && !network.is_empty()
            && !network.eq_ignore_ascii_case("tcp")
            && !network.eq_ignore_ascii_case("udp")
        {
            bail!(
                "xray Mieru inbound {} uses settings.network {network}; Aerion Mieru supports tcp or udp",
                self.name()
            );
        }
        // Merge every credential source: each client plus the
        // top-level user/password/auth spelling. Taking the
        // clients alone used to drop the top-level user.
        let mut pairs: Vec<(String, String)> = Vec::new();
        for user in &self.settings.clients {
            let password = merge_optional_text(
                &format!("xray Mieru inbound {}", self.name()),
                "password/auth",
                user.password.clone(),
                user.auth.clone(),
            )?
            .with_context(|| {
                format!(
                    "xray Mieru inbound {} user is missing password",
                    self.name()
                )
            })?;
            ensure!(
                !password.trim().is_empty(),
                "xray Mieru inbound {} has a user with an empty password",
                self.name()
            );
            let username = user
                .id
                .clone()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| password.clone());
            pairs.push((username, password));
        }
        let top_password = merge_optional_text(
            &format!("xray Mieru inbound {}", self.name()),
            "password/auth",
            self.settings.password.clone(),
            self.settings.auth.clone(),
        )?;
        if let Some(password) = top_password.filter(|value| !value.trim().is_empty()) {
            let username = self
                .settings
                .user
                .clone()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| password.clone());
            pairs.push((username, password));
        } else if self
            .settings
            .user
            .as_deref()
            .map(str::trim)
            .is_some_and(|user| {
                !user.is_empty() && !pairs.iter().any(|(username, _)| username == user)
            })
        {
            bail!(
                "xray Mieru inbound {} sets settings.user without a password",
                self.name()
            );
        }
        let mut seen = std::collections::HashSet::new();
        pairs.retain(|pair| seen.insert(pair.clone()));
        let mut pairs = pairs.into_iter();
        let (username, password) = pairs
            .next()
            .with_context(|| format!("xray Mieru inbound {} is missing password", self.name()))?;
        let users = pairs
            .map(|(username, password)| MieruUser::password(username, password))
            .collect::<Vec<_>>();
        Ok(MieruServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("xray", self.listen.as_deref().unwrap_or("0.0.0.0"))?,
                self.port.with_context(|| {
                    format!("xray Mieru inbound {} is missing port", self.name())
                })?,
            ),
            username,
            password,
            users,
            mtu: 0,
            user_hint_mandatory: false,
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

    fn to_hysteria2_server_config(&self) -> Result<Hysteria2ServerConfig> {
        let hysteria = self.stream_settings.hysteria_settings.as_ref();
        let version = xray_hysteria_version(
            &format!("xray Hysteria inbound {}", self.name()),
            self.settings.version,
            hysteria.and_then(|settings| settings.version),
        )?;
        ensure!(
            !self.protocol.trim().eq_ignore_ascii_case("hysteria") || version == Some(2),
            "xray Hysteria inbound {} uses version {:?}; Aerion supports Hysteria2 version 2",
            self.name(),
            version
        );
        if let Some(version) = version {
            ensure!(
                version == 2,
                "xray Hysteria inbound {} uses version {}; Aerion supports Hysteria2 version 2",
                self.name(),
                version
            );
        }
        let network = self.stream_settings.network.trim();
        ensure!(
            network.eq_ignore_ascii_case("hysteria"),
            "xray Hysteria inbound {} uses network {}; Aerion Hysteria2 expects hysteria transport",
            self.name(),
            network
        );
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.is_empty()
                || stream_security.eq_ignore_ascii_case("none")
                || stream_security.eq_ignore_ascii_case("tls"),
            "xray Hysteria inbound {} uses stream security {}; Aerion Hysteria2 expects TLS-backed hysteria transport",
            self.name(),
            stream_security
        );
        ensure!(
            !hysteria
                .and_then(|settings| settings.udp_hop.as_ref())
                .is_some_and(|value| !value_is_default_placeholder(value)),
            "xray Hysteria inbound {} enables UDP port hopping; Aerion Hysteria2 server expects one fixed port",
            self.name()
        );
        let masquerade = match hysteria.and_then(|settings| settings.masquerade.as_ref()) {
            Some(value) if !value_is_default_placeholder(value) => {
                crate::hysteria2::parse_masquerade_value(value)
                    .with_context(|| format!("xray Hysteria inbound {} masquerade", self.name()))?
            }
            _ => None,
        };
        let tls = self.stream_settings.tls_settings.as_ref();
        let ech = xray_tls_ech_server_keys(tls)?;
        ensure_hysteria_alpn(
            "xray",
            self.name(),
            tls.and_then(|settings| settings.alpn.as_ref()),
        )?;
        let certificate = xray_first_server_certificate(tls, "Hysteria", self.name())?;
        let finalmask = self.stream_settings.finalmask.as_ref();
        if let Some(finalmask) = finalmask {
            ensure!(
                finalmask.tcp.is_empty(),
                "xray Hysteria inbound {} sets finalmask TCP masks; Aerion Hysteria2 only maps salamander UDP obfs",
                self.name()
            );
            ensure!(
                finalmask.udp.len() <= 1,
                "xray Hysteria inbound {} sets multiple finalmask UDP masks; Aerion Hysteria2 exposes one obfs layer",
                self.name()
            );
            ensure!(
                !finalmask
                    .quic_params
                    .as_ref()
                    .and_then(|params| params.udp_hop.as_ref())
                    .is_some_and(|value| !value_is_default_placeholder(value)),
                "xray Hysteria inbound {} enables finalmask UDP port hopping; Aerion Hysteria2 server expects one fixed port",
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
                "xray Hysteria inbound {} sets finalmask bbrProfile {:?}; Aerion Hysteria2 uses the default BBR profile",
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
                "xray Hysteria inbound {} enables finalmask quicParams debug; Aerion Hysteria2 server does not expose QUIC debug toggles",
                self.name()
            );
        }
        let (obfs, obfs_password) = match finalmask.and_then(|finalmask| finalmask.udp.first()) {
            Some(mask) => {
                ensure!(
                    mask.kind.eq_ignore_ascii_case("salamander"),
                    "xray Hysteria inbound {} uses finalmask UDP mask {}; Aerion supports salamander",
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
                            "xray Hysteria inbound {} salamander mask is missing password",
                            self.name()
                        )
                    })?
                    .to_string();
                ensure!(
                    !password.is_empty(),
                    "xray Hysteria inbound {} salamander mask password must not be empty",
                    self.name()
                );
                (Some("salamander".to_string()), Some(password))
            }
            None => (None, None),
        };
        let owner = format!("xray Hysteria inbound {}", self.name());
        let congestion_control = xray_hysteria_congestion(
            &owner,
            finalmask
                .and_then(|finalmask| finalmask.quic_params.as_ref())
                .and_then(|params| params.congestion.clone()),
            hysteria.and_then(|settings| settings.congestion.clone()),
        )?;
        // Merge all four credential sources (clients,
        // hysteriaSettings.auth, settings.auth,
        // settings.password) instead of silently keeping one.
        let mut credentials: Vec<String> = Vec::new();
        for user in &self.settings.clients {
            let credential = merge_optional_text(
                &owner,
                "auth/password",
                user.auth.clone(),
                user.password.clone(),
            )?
            .with_context(|| {
                format!(
                    "xray Hysteria inbound {} client is missing auth",
                    self.name()
                )
            })?;
            ensure!(
                !credential.trim().is_empty(),
                "xray Hysteria inbound {} has a client with empty auth",
                self.name()
            );
            credentials.push(credential);
        }
        for credential in [
            hysteria.and_then(|settings| settings.auth.clone()),
            self.settings.auth.clone(),
            self.settings.password.clone(),
        ]
        .into_iter()
        .flatten()
        {
            credentials.push(credential);
        }
        credentials.retain(|credential| !credential.trim().is_empty());
        let mut seen = std::collections::HashSet::new();
        credentials.retain(|credential| seen.insert(credential.clone()));
        let mut credentials = credentials.into_iter();
        let password = credentials
            .next()
            .with_context(|| format!("xray Hysteria inbound {} is missing auth", self.name()))?;
        let users: Vec<String> = credentials.collect();
        let cc_rx = xray_hysteria_bandwidth(
            &owner,
            "download bandwidth",
            finalmask
                .and_then(|finalmask| finalmask.quic_params.as_ref())
                .and_then(|params| params.brutal_down),
            hysteria.and_then(|settings| settings.down),
        )?
        .map(|mbps| mbps.saturating_mul(125_000).to_string())
        .unwrap_or_else(|| "0".to_string());
        let (cert_path, key_path, certificates, key) =
            xray_tls_server_identity(certificate, "Hysteria", self.name())?;
        let upload_bandwidth = xray_hysteria_bandwidth(
            &owner,
            "upload bandwidth",
            finalmask
                .and_then(|finalmask| finalmask.quic_params.as_ref())
                .and_then(|params| params.brutal_up),
            hysteria.and_then(|settings| settings.up),
        )?;
        Ok(Hysteria2ServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("xray", self.listen.as_deref().unwrap_or("0.0.0.0"))?,
                self.port.with_context(|| {
                    format!("xray Hysteria inbound {} is missing port", self.name())
                })?,
            ),
            password,
            users,
            cert_path,
            key_path,
            certificates,
            key,
            obfs,
            obfs_password,
            upload_bandwidth,
            udp: true,
            cc_rx,
            congestion_control,
            auth_timeout: crate::hysteria2::DEFAULT_AUTH_TIMEOUT,
            masquerade,
            alpn_protocols: alpn_values(tls.and_then(|settings| settings.alpn.as_ref())),
            ech,
        })
    }

    fn to_trojan_server_config(&self) -> Result<TrojanServerConfig> {
        ensure!(
            self.settings.fallbacks.is_empty(),
            "xray Trojan inbound {} sets fallbacks; Aerion Trojan server does not expose fallback routing",
            self.name()
        );
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.eq_ignore_ascii_case("tls")
                || stream_security.eq_ignore_ascii_case("reality"),
            "xray Trojan inbound {} uses stream security {}; Aerion Trojan server requires TLS or REALITY",
            self.name(),
            stream_security
        );
        let reality_enabled = stream_security.eq_ignore_ascii_case("reality");
        let transport = XrayOutbound {
            tag: self.tag.clone(),
            protocol: self.protocol.clone(),
            settings: XrayOutboundSettings::default(),
            stream_settings: self.stream_settings.clone(),
            mux: None,
            decode_error: None,
            extra: Map::new(),
        }
        .vless_transport_config()?;
        ensure_vless_alpn(
            "xray",
            self.name(),
            &transport,
            if reality_enabled {
                self.stream_settings
                    .reality_settings
                    .as_ref()
                    .and_then(|settings| settings.alpn.as_ref())
            } else {
                self.stream_settings
                    .tls_settings
                    .as_ref()
                    .and_then(|tls| tls.alpn.as_ref())
            },
        )?;
        let primary = self
            .settings
            .clients
            .first()
            .context("xray Trojan inbound is missing settings.clients")?;
        ensure!(
            self.settings.clients.iter().all(|user| user
                .password
                .as_deref()
                .is_some_and(|password| !password.trim().is_empty())),
            "xray Trojan inbound {} has a client with an empty password",
            self.name()
        );
        let (cert_path, key_path, certificates, key, ech, reality) = if reality_enabled {
            ensure!(
                xray_tls_ech_server_keys(self.stream_settings.tls_settings.as_ref())?.is_none(),
                "xray Trojan inbound {} sets tlsSettings.echServerKeys with REALITY; the two are mutually exclusive",
                self.name()
            );
            let settings = self
                .stream_settings
                .reality_settings
                .as_ref()
                .with_context(|| {
                    format!(
                        "xray Trojan inbound {} is missing realitySettings",
                        self.name()
                    )
                })?;
            let reality = xray_reality_server_config(self.name(), settings, &transport)?;
            (
                PathBuf::new(),
                PathBuf::new(),
                Vec::new(),
                None,
                None,
                Some(reality),
            )
        } else {
            let certificate = xray_first_server_certificate(
                self.stream_settings.tls_settings.as_ref(),
                "Trojan",
                self.name(),
            )?;
            let (cert_path, key_path, certificates, key) =
                xray_tls_server_identity(certificate, "Trojan", self.name())?;
            let ech = xray_tls_ech_server_keys(self.stream_settings.tls_settings.as_ref())?;
            (cert_path, key_path, certificates, key, ech, None)
        };
        let password = primary
            .password
            .clone()
            .context("xray Trojan inbound primary client is missing password")?;
        let users = dedupe_extra_credentials(
            &format!("xray Trojan inbound {}", self.name()),
            &password,
            self.settings
                .clients
                .iter()
                .skip(1)
                .map(|user| {
                    user.password
                        .clone()
                        .context("xray Trojan inbound extra client is missing password")
                })
                .collect::<Result<Vec<_>>>()?,
        );
        Ok(TrojanServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("xray", self.listen.as_deref().unwrap_or("0.0.0.0"))?,
                self.port.with_context(|| {
                    format!("xray Trojan inbound {} is missing port", self.name())
                })?,
            ),
            password,
            users,
            cert_path,
            key_path,
            certificates,
            key,
            transport,
            ech,
            reality,
            fallback: TrojanServerConfig::default_fallback(),
            multiplex: Default::default(),
        })
    }

    fn to_vless_server_config(&self) -> Result<VlessServerConfig> {
        let decryption = self
            .settings
            .decryption
            .as_deref()
            .unwrap_or("none")
            .to_string();
        // Fail at config load, not first connection, on a malformed
        // decryption string. The key material itself is never logged.
        crate::vless_encryption::VlessEncryptionServer::parse(&decryption).with_context(|| {
            format!("xray VLESS inbound {} has invalid decryption", self.name())
        })?;
        ensure!(
            self.settings.fallbacks.is_empty(),
            "xray VLESS inbound {} sets fallbacks; Aerion VLESS server does not expose fallback routing",
            self.name()
        );
        let stream_security = self.stream_settings.security.trim();
        ensure!(
            stream_security.is_empty()
                || stream_security.eq_ignore_ascii_case("none")
                || stream_security.eq_ignore_ascii_case("tls")
                || stream_security.eq_ignore_ascii_case("reality"),
            "xray VLESS inbound {} uses stream security {}; Aerion maps raw TCP, TLS, or REALITY VLESS server configs",
            self.name(),
            stream_security
        );
        let tls = self.stream_settings.tls_settings.as_ref();
        let reality_settings = self.stream_settings.reality_settings.as_ref();
        let transport = XrayOutbound {
            tag: self.tag.clone(),
            protocol: self.protocol.clone(),
            settings: XrayOutboundSettings::default(),
            stream_settings: self.stream_settings.clone(),
            mux: None,
            decode_error: None,
            extra: Map::new(),
        }
        .vless_transport_config()?;
        if stream_security.eq_ignore_ascii_case("tls")
            || stream_security.eq_ignore_ascii_case("reality")
        {
            ensure_vless_alpn(
                "xray",
                self.name(),
                &transport,
                if stream_security.eq_ignore_ascii_case("reality") {
                    reality_settings.and_then(|settings| settings.alpn.as_ref())
                } else {
                    tls.and_then(|settings| settings.alpn.as_ref())
                },
            )?;
        } else {
            ensure_no_alpn("xray", self.name(), tls.and_then(|tls| tls.alpn.as_ref()))?;
        }
        let primary = self
            .settings
            .clients
            .first()
            .context("xray VLESS inbound is missing settings.clients")?;
        let user_id = primary
            .id
            .clone()
            .context("xray VLESS inbound primary client is missing id")?;
        ensure!(
            !user_id.trim().is_empty()
                && self
                    .settings
                    .clients
                    .iter()
                    .skip(1)
                    .all(|user| user.id.as_deref().is_some_and(|id| !id.trim().is_empty())),
            "xray VLESS inbound {} has a client with an empty id",
            self.name()
        );
        let flow = merge_optional_trimmed_text(
            &format!("xray VLESS inbound {}", self.name()),
            "flow",
            primary.flow.clone(),
            self.settings.flow.clone(),
        )?
        .unwrap_or_default();
        let users = self
            .settings
            .clients
            .iter()
            .skip(1)
            .map(|user| {
                let id = user
                    .id
                    .clone()
                    .context("xray VLESS inbound extra client is missing id")?;
                let user_flow = merge_optional_trimmed_text(
                    &format!("xray VLESS inbound {}", self.name()),
                    "flow",
                    user.flow.clone(),
                    self.settings.flow.clone(),
                )?
                .unwrap_or_default();
                ensure!(
                    user_flow == flow,
                    "xray VLESS inbound {} uses per-client flow; Aerion VLESS server expects one flow for the inbound",
                    self.name()
                );
                Ok(id)
            })
            .collect::<Result<Vec<_>>>()?;
        let users = dedupe_extra_credentials(
            &format!("xray VLESS inbound {}", self.name()),
            &user_id,
            users,
        );
        crate::vless::validate_vision_transport(
            &flow,
            &transport,
            stream_security.eq_ignore_ascii_case("tls")
                || stream_security.eq_ignore_ascii_case("reality"),
        )
        .with_context(|| format!("xray VLESS inbound {}", self.name()))?;
        let (cert_path, key_path, certificates, key) =
            if stream_security.eq_ignore_ascii_case("tls") {
                let certificate = xray_first_server_certificate(tls, "VLESS", self.name())?;
                xray_tls_server_identity(certificate, "VLESS", self.name())?
            } else {
                (PathBuf::new(), PathBuf::new(), Vec::new(), None)
            };
        let ech = if stream_security.eq_ignore_ascii_case("tls") {
            xray_tls_ech_server_keys(tls)?
        } else {
            ensure!(
                xray_tls_ech_server_keys(tls)?.is_none(),
                "xray VLESS inbound {} sets tlsSettings.echServerKeys without TLS security; ECH requires TLS and is mutually exclusive with REALITY",
                self.name()
            );
            None
        };
        let reality = if stream_security.eq_ignore_ascii_case("reality") {
            let settings = reality_settings.with_context(|| {
                format!(
                    "xray VLESS inbound {} is missing realitySettings",
                    self.name()
                )
            })?;
            Some(xray_reality_server_config(
                self.name(),
                settings,
                &transport,
            )?)
        } else {
            None
        };
        Ok(VlessServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("xray", self.listen.as_deref().unwrap_or("0.0.0.0"))?,
                self.port.with_context(|| {
                    format!("xray VLESS inbound {} is missing port", self.name())
                })?,
            ),
            user_id,
            users,
            tls: stream_security.eq_ignore_ascii_case("tls"),
            cert_path,
            key_path,
            certificates,
            key,
            flow,
            reality,
            transport,
            ech,
            decryption,
            multiplex: Default::default(),
        })
    }

    fn to_vmess_server_config(&self) -> Result<VmessServerConfig> {
        ensure_raw_or_tls_stream_security(
            "xray VMess",
            self.name(),
            &self.stream_settings.security,
        )?;
        let transport = XrayOutbound {
            tag: self.tag.clone(),
            protocol: self.protocol.clone(),
            settings: XrayOutboundSettings::default(),
            stream_settings: self.stream_settings.clone(),
            mux: None,
            decode_error: None,
            extra: Map::new(),
        }
        .vless_transport_config()?;
        let tls_enabled = self
            .stream_settings
            .security
            .trim()
            .eq_ignore_ascii_case("tls");
        if tls_enabled {
            ensure_vless_alpn(
                "xray",
                self.name(),
                &transport,
                self.stream_settings
                    .tls_settings
                    .as_ref()
                    .and_then(|tls| tls.alpn.as_ref()),
            )?;
        } else {
            ensure_no_alpn(
                "xray",
                self.name(),
                self.stream_settings
                    .tls_settings
                    .as_ref()
                    .and_then(|tls| tls.alpn.as_ref()),
            )?;
        }
        let primary = self
            .settings
            .clients
            .first()
            .context("xray VMess inbound is missing settings.clients")?;
        if let (Some(client_alter), Some(settings_alter)) =
            (primary.alter_id, self.settings.alter_id)
        {
            ensure!(
                client_alter == settings_alter,
                "xray VMess inbound {} sets alterId in two places with different values; keep one",
                self.name()
            );
        }
        let alter_id = primary.alter_id.or(self.settings.alter_id).unwrap_or(0);
        ensure!(
            alter_id == 0,
            "xray VMess inbound {} primary client uses legacy alterId {}; Aerion implements AEAD VMess only",
            self.name(),
            alter_id
        );
        let user_id = primary
            .id
            .clone()
            .context("xray VMess inbound primary client is missing id")?;
        ensure!(
            !user_id.trim().is_empty()
                && self
                    .settings
                    .clients
                    .iter()
                    .skip(1)
                    .all(|user| user.id.as_deref().is_some_and(|id| !id.trim().is_empty())),
            "xray VMess inbound {} has a client with an empty id",
            self.name()
        );
        let users = self
            .settings
            .clients
            .iter()
            .skip(1)
            .map(|user| {
                let alter_id = user.alter_id.or(self.settings.alter_id).unwrap_or(0);
                ensure!(
                    alter_id == 0,
                    "xray VMess inbound {} extra client uses legacy alterId {}; Aerion implements AEAD VMess only",
                    self.name(),
                    alter_id
                );
                user.id
                    .clone()
                    .context("xray VMess inbound extra client is missing id")
            })
            .collect::<Result<Vec<_>>>()?;
        let users = dedupe_extra_credentials(
            &format!("xray VMess inbound {}", self.name()),
            &user_id,
            users,
        );
        let (cert_path, key_path, certificates, key) = if tls_enabled {
            let certificate = xray_first_server_certificate(
                self.stream_settings.tls_settings.as_ref(),
                "VMess",
                self.name(),
            )?;
            let (cert_path, key_path, certificates, key) =
                xray_tls_server_identity(certificate, "VMess", self.name())?;
            (Some(cert_path), Some(key_path), certificates, key)
        } else {
            (None, None, Vec::new(), None)
        };
        let ech = if tls_enabled {
            xray_tls_ech_server_keys(self.stream_settings.tls_settings.as_ref())?
        } else {
            ensure!(
                xray_tls_ech_server_keys(self.stream_settings.tls_settings.as_ref())?.is_none(),
                "xray VMess inbound {} sets tlsSettings.echServerKeys while TLS is disabled",
                self.name()
            );
            None
        };
        Ok(VmessServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("xray", self.listen.as_deref().unwrap_or("0.0.0.0"))?,
                self.port.with_context(|| {
                    format!("xray VMess inbound {} is missing port", self.name())
                })?,
            ),
            user_id,
            users,
            tls: tls_enabled,
            cert_path,
            key_path,
            certificates,
            key,
            transport,
            ech,
            multiplex: Default::default(),
        })
    }
}
