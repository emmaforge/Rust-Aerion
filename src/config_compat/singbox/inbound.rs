//! Auto-extracted from the singbox compatibility module. See `mod.rs` for shared
//! types, imports, and helper functions (brought in via `use super::*`).

use super::*;

impl SingBoxInbound {
    pub fn name(&self) -> &str {
        self.tag.as_deref().unwrap_or(&self.kind)
    }

    pub fn to_server_config(&self) -> Result<SingBoxServerConfig> {
        match self.kind.trim().to_ascii_lowercase().as_str() {
            "naive" => Ok(SingBoxServerConfig::Naive(
                self.decode::<SingBoxNaiveInbound>()?.to_server_config(
                    self.name(),
                    self.listen.as_deref(),
                    self.listen_port,
                )?,
            )),
            "anytls" => Ok(SingBoxServerConfig::AnyTls(
                self.decode::<SingBoxAnyTlsInbound>()?.to_server_config(
                    self.name(),
                    self.listen.as_deref(),
                    self.listen_port,
                )?,
            )),
            "hysteria2" | "hy2" => Ok(SingBoxServerConfig::Hysteria2(
                self.decode::<SingBoxHysteria2Inbound>()?.to_server_config(
                    self.name(),
                    self.listen.as_deref(),
                    self.listen_port,
                )?,
            )),
            "hysteria" | "hy1" => Ok(SingBoxServerConfig::Hysteria(
                self.decode::<SingBoxHysteriaInbound>()?.to_server_config(
                    self.name(),
                    self.listen.as_deref(),
                    self.listen_port,
                )?,
            )),
            "socks" => Ok(SingBoxServerConfig::Socks(
                self.decode::<SingBoxSocksInbound>()?.to_server_config(
                    self.name(),
                    self.listen.as_deref(),
                    self.listen_port,
                )?,
            )),
            "http" => Ok(SingBoxServerConfig::Http(
                self.decode::<SingBoxHttpInbound>()?.to_server_config(
                    self.name(),
                    self.listen.as_deref(),
                    self.listen_port,
                )?,
            )),
            "mieru" => Ok(SingBoxServerConfig::Mieru(
                self.decode::<SingBoxMieruInbound>()?.to_server_config(
                    self.name(),
                    self.listen.as_deref(),
                    self.listen_port,
                )?,
            )),
            "shadowsocks" | "ss" => Ok(SingBoxServerConfig::Shadowsocks(
                self.decode::<SingBoxShadowsocksInbound>()?
                    .to_server_config(self.name(), self.listen.as_deref(), self.listen_port)?,
            )),
            "trojan" => Ok(SingBoxServerConfig::Trojan(
                self.decode::<SingBoxTrojanInbound>()?.to_server_config(
                    self.name(),
                    self.listen.as_deref(),
                    self.listen_port,
                )?,
            )),
            "tuic" => Ok(SingBoxServerConfig::Tuic(
                self.decode::<SingBoxTuicInbound>()?.to_server_config(
                    self.name(),
                    self.listen.as_deref(),
                    self.listen_port,
                )?,
            )),
            "vless" => Ok(SingBoxServerConfig::Vless(
                self.decode::<SingBoxVlessInbound>()?.to_server_config(
                    self.name(),
                    self.listen.as_deref(),
                    self.listen_port,
                )?,
            )),
            "vmess" => Ok(SingBoxServerConfig::Vmess(
                self.decode::<SingBoxVmessInbound>()?.to_server_config(
                    self.name(),
                    self.listen.as_deref(),
                    self.listen_port,
                )?,
            )),
            other => bail!(
                "unsupported sing-box inbound {} type {}; Aerion cannot run this inbound protocol as a server",
                self.name(),
                other
            ),
        }
    }

    pub(super) fn decode<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_value(Value::Object(self.fields.clone()))
            .with_context(|| format!("parse sing-box inbound {}", self.name()))
    }
}

/// Reject unknown fields inside `users[]` entries (the user
/// structs capture them in `extra`; previously serde silently
/// dropped e.g. a misspelled per-user limit).
fn ensure_user_fields<'a>(
    protocol: &str,
    name: &str,
    extras: impl IntoIterator<Item = &'a Map<String, Value>>,
) -> Result<()> {
    for extra in extras {
        ensure_no_extra_fields(&format!("sing-box {protocol} inbound {name} user"), extra)?;
    }
    Ok(())
}

impl SingBoxNaiveInbound {
    pub fn to_server_config(
        &self,
        name: &str,
        listen: Option<&str>,
        listen_port: Option<u16>,
    ) -> Result<NaiveServerConfig> {
        ensure_no_extra_fields(&format!("sing-box Naive inbound {name}"), &self.extra)?;
        ensure!(
            self.tls.enabled,
            "sing-box Naive inbound {name} disables TLS; Naive requires HTTPS/TLS"
        );
        // Same unsupported-field rejection as every other TLS
        // inbound: mTLS (client_authentication), TLS version /
        // cipher policy, ACME, pinning etc. must error instead
        // of being silently dropped.
        self.tls
            .ensure_supported_server_options("Naive", name, false)?;
        ensure_user_fields("Naive", name, self.users.iter().map(|user| &user.extra))?;
        let (tcp, quic) = naive_inbound_network(name, self.network.as_deref())?;
        ensure_naive_inbound_alpn(name, self.tls.alpn.as_ref(), tcp, quic)?;
        ensure!(
            !json_value_non_empty_option(self.tls.ech.as_ref()),
            "sing-box Naive inbound {name} sets ECH; Aerion Naive server does not expose ECH"
        );
        let (username, password, users) = self.credentials();
        ensure!(
            !username.is_empty() && !password.is_empty(),
            "sing-box Naive inbound {name} is missing username/password"
        );
        let (cert_path, key_path, certificates, key) =
            singbox_tls_server_identity(&self.tls, "Naive", name)?;
        Ok(NaiveServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("sing-box", listen.unwrap_or("0.0.0.0"))?,
                listen_port.with_context(|| {
                    format!("sing-box Naive inbound {name} is missing listen_port")
                })?,
            ),
            username,
            password,
            users,
            cert_path,
            key_path,
            certificates,
            key,
            udp_over_tcp: false,
            tcp,
            quic,
            quic_congestion_control: self
                .quic_congestion_control
                .clone()
                .unwrap_or_else(default_naive_quic_congestion_control),
        })
    }

    fn credentials(&self) -> (String, String, Vec<String>) {
        // Top-level username/password and users[] are merged,
        // not silently prioritised: a panel that emits both
        // expects both to authenticate.
        // audit18 L10: empty username/password entries never
        // become credentials (":x" / "user:").
        // audit19 L09: whitespace-only credentials are empty,
        // and a username containing ':' would mis-split the
        // downstream user:pass form.
        let usable = |username: &str, password: &str| {
            !username.trim().is_empty() && !password.trim().is_empty() && !username.contains(':')
        };
        let mut all: Vec<(String, String)> = self
            .users
            .iter()
            .filter(|user| usable(&user.username, &user.password))
            .map(|user| (user.username.clone(), user.password.clone()))
            .collect();
        if self.users.len() != all.len() {
            tracing::warn!(
                "sing-box Naive inbound has users with empty/whitespace username/password or ':' in username; ignoring them"
            );
        }
        let top_pair = match (&self.username, &self.password) {
            (Some(username), Some(password)) if usable(username, password) => {
                Some((username.clone(), password.clone()))
            }
            _ => None,
        };
        if (self.username.is_some() != self.password.is_some()
            || (self.username.is_some() && top_pair.is_none()))
            && !all.is_empty()
        {
            // audit17 L17: half a top-level credential pair
            // beside users[] was silently dropped.
            tracing::warn!(
                "sing-box Naive inbound sets only one of username/password beside users; ignoring the half pair"
            );
        }
        if let Some(pair) = top_pair
            && !all.contains(&pair)
        {
            all.push(pair);
        }
        if let Some((username, password)) = all.first() {
            return (
                username.clone(),
                password.clone(),
                all.iter()
                    .skip(1)
                    .map(|(username, password)| format!("{username}:{password}"))
                    .collect(),
            );
        }
        (
            self.username.clone().unwrap_or_default(),
            crate::config_compat::common::warn_if_empty_credential(
                "password",
                self.password.clone().unwrap_or_default(),
            ),
            Vec::new(),
        )
    }
}

impl SingBoxVlessInbound {
    pub fn to_server_config(
        &self,
        name: &str,
        listen: Option<&str>,
        listen_port: Option<u16>,
    ) -> Result<VlessServerConfig> {
        ensure_no_extra_fields(&format!("sing-box VLESS inbound {name}"), &self.extra)?;
        ensure_user_fields("VLESS", name, self.users.iter().map(|user| &user.extra))?;
        for user in &self.users {
            ensure!(
                !user.uuid.trim().is_empty(),
                "sing-box VLESS inbound {name} has a user with empty uuid"
            );
        }
        let multiplex = match &self.multiplex {
            Some(m) => m.to_server_options("sing-box VLESS inbound", name)?,
            None => Default::default(),
        };
        let transport = vless_transport_config(
            "sing-box",
            name,
            self.network.as_deref(),
            self.transport.as_ref(),
            false,
        )?;
        let tls = self.tls.as_ref();
        let tls_enabled = tls.map(|tls| tls.enabled).unwrap_or(false);
        if let Some(tls) = tls {
            tls.reject_unsupported_fields("VLESS", name, "inbound")?;
        }
        let reality = tls
            .and_then(|tls| tls.reality.as_ref())
            .filter(|reality| reality.enabled);
        ensure!(
            reality.is_none() || tls_enabled,
            "sing-box VLESS inbound {name} enables REALITY while TLS is disabled"
        );
        if tls_enabled || reality.is_some() {
            ensure_vless_alpn(
                "sing-box",
                name,
                &transport,
                tls.and_then(|tls| tls.alpn.as_ref()),
            )?;
        } else if let Some(tls) = tls {
            tls.ensure_supported_server_options("VLESS", name, true)?;
            ensure_no_alpn("sing-box", name, tls.alpn.as_ref())?;
        }
        let primary = self
            .users
            .first()
            .with_context(|| format!("sing-box VLESS inbound {name} is missing users"))?;
        let flow = primary.flow.clone();
        let users = self
            .users
            .iter()
            .skip(1)
            .map(|user| {
                ensure!(
                    user.flow == flow,
                    "sing-box VLESS inbound {name} uses per-user flow; Aerion VLESS server expects one flow for the inbound"
                );
                Ok(user.uuid.clone())
            })
            .collect::<Result<Vec<_>>>()?;
        crate::vless::validate_vision_transport(
            &flow,
            &transport,
            tls_enabled || reality.is_some(),
        )
        .with_context(|| format!("sing-box VLESS inbound {name}"))?;
        let reality = match tls {
            Some(tls) => singbox_reality_server_config("VLESS", name, tls, &transport)?,
            None => None,
        };
        let (cert_path, key_path, certificates, key) = if tls_enabled && reality.is_none() {
            let tls =
                tls.with_context(|| format!("sing-box VLESS inbound {name} is missing tls"))?;
            tls.ensure_supported_server_options("VLESS", name, false)?;
            singbox_tls_server_identity(tls, "VLESS", name)?
        } else {
            if let Some(tls) = tls {
                ensure_disabled_utls(name, tls)?;
                ensure!(
                    !json_value_non_empty_option(tls.certificate.as_ref())
                        && !json_value_non_empty_option(tls.key.as_ref())
                        && !json_value_non_empty_option(tls.certificate_path.as_ref())
                        && !json_value_non_empty_option(tls.key_path.as_ref()),
                    "sing-box VLESS inbound {name} sets TLS certificate fields while TLS certificate mode is disabled"
                );
            }
            (PathBuf::new(), PathBuf::new(), Vec::new(), None)
        };
        let ech = if tls_enabled && reality.is_none() {
            tls.and_then(|settings| settings.ech.as_ref())
                .map(tls_ech_from_singbox_value)
                .transpose()?
                .flatten()
        } else {
            ensure!(
                !json_value_non_empty_option(tls.and_then(|settings| settings.ech.as_ref())),
                "sing-box VLESS inbound {name} sets tls.ech without certificate TLS; ECH is mutually exclusive with REALITY"
            );
            None
        };
        Ok(VlessServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("sing-box", listen.unwrap_or("0.0.0.0"))?,
                listen_port.with_context(|| {
                    format!("sing-box VLESS inbound {name} is missing listen_port")
                })?,
            ),
            user_id: primary.uuid.clone(),
            users,
            tls: tls_enabled && reality.is_none(),
            cert_path,
            key_path,
            certificates,
            key,
            flow,
            reality,
            transport,
            ech,
            decryption: String::new(),
            multiplex,
        })
    }
}

impl SingBoxAnyTlsInbound {
    pub fn to_server_config(
        &self,
        name: &str,
        listen: Option<&str>,
        listen_port: Option<u16>,
    ) -> Result<ServerConfig> {
        ensure_no_extra_fields(&format!("sing-box AnyTLS inbound {name}"), &self.extra)?;
        if !network_allows_udp("sing-box AnyTLS inbound", name, self.network.as_deref())? {
            tracing::warn!(
                inbound = name,
                "sing-box AnyTLS inbound sets network tcp; Aerion AnyTLS server has no UDP toggle, UDP-over-TCP stays available"
            );
        }
        ensure!(
            self.tls.enabled,
            "sing-box AnyTLS inbound {name} disables TLS; AnyTLS requires TLS"
        );
        self.tls
            .ensure_supported_server_options("AnyTLS", name, false)?;
        ensure_anytls_alpn("sing-box", name, self.tls.alpn.as_ref())?;
        ensure_user_fields("AnyTLS", name, self.users.iter().map(|user| &user.extra))?;
        for user in &self.users {
            ensure!(
                !user.password.is_empty(),
                "sing-box AnyTLS inbound {name} has a user with empty password"
            );
        }
        let primary = self
            .users
            .first()
            .with_context(|| format!("sing-box AnyTLS inbound {name} is missing users"))?;
        let (cert_path, key_path, certificates, key) =
            singbox_tls_server_identity(&self.tls, "AnyTLS", name)?;
        let ech = self
            .tls
            .ech
            .as_ref()
            .map(tls_ech_from_singbox_value)
            .transpose()?
            .flatten();
        Ok(ServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("sing-box", listen.unwrap_or("0.0.0.0"))?,
                listen_port.with_context(|| {
                    format!("sing-box AnyTLS inbound {name} is missing listen_port")
                })?,
            ),
            password: primary.password.clone(),
            users: self
                .users
                .iter()
                .skip(1)
                .map(|user| user.password.clone())
                .collect(),
            cert_path,
            key_path,
            certificates,
            key,
            padding_scheme: if self.padding_scheme.is_empty() {
                PaddingScheme::default_lines()
            } else {
                self.padding_scheme.clone()
            },
            heartbeat_interval_secs: 30,
            ech,
            multiplex: match &self.multiplex {
                Some(multiplex) => multiplex.to_anytls_server_options("sing-box", name)?,
                None => Default::default(),
            },
        })
    }
}

impl SingBoxMieruInbound {
    pub fn to_server_config(
        &self,
        name: &str,
        listen: Option<&str>,
        listen_port: Option<u16>,
    ) -> Result<MieruServerConfig> {
        ensure_no_extra_fields(&format!("sing-box Mieru inbound {name}"), &self.extra)?;
        if !mieru_network_udp(name, self.network.as_deref(), &self.transport)? {
            tracing::warn!(
                inbound = name,
                "sing-box Mieru inbound sets network tcp; Aerion Mieru server has no UDP toggle"
            );
        }
        ensure_user_fields("Mieru", name, self.users.iter().map(|user| &user.extra))?;
        for user in &self.users {
            ensure!(
                !user.password.is_empty(),
                "sing-box Mieru inbound {name} has a user with empty password"
            );
        }
        let primary = self
            .users
            .first()
            .with_context(|| format!("sing-box Mieru inbound {name} is missing users"))?;
        let users = self
            .users
            .iter()
            .skip(1)
            .map(|user| {
                MieruUser::password(
                    user.username
                        .as_deref()
                        .unwrap_or(&user.password)
                        .to_string(),
                    user.password.clone(),
                )
            })
            .collect();
        Ok(MieruServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("sing-box", listen.unwrap_or("0.0.0.0"))?,
                listen_port.with_context(|| {
                    format!("sing-box Mieru inbound {name} is missing listen_port")
                })?,
            ),
            username: primary
                .username
                .clone()
                .unwrap_or_else(|| primary.password.clone()),
            password: primary.password.clone(),
            users,
            mtu: self.mtu,
            user_hint_mandatory: self.user_hint_mandatory,
            transport: MieruTransport::parse(&self.transport)?,
            traffic_pattern: MieruTrafficPattern::parse_pair(
                self.traffic_pattern.as_deref(),
                self.nonce_pattern.as_deref(),
            )
            .with_context(|| format!("parse sing-box Mieru inbound {name} traffic pattern"))?,
        })
    }
}

impl SingBoxHysteria2Inbound {
    pub fn to_server_config(
        &self,
        name: &str,
        listen: Option<&str>,
        listen_port: Option<u16>,
    ) -> Result<Hysteria2ServerConfig> {
        ensure_no_extra_fields(&format!("sing-box Hysteria2 inbound {name}"), &self.extra)?;
        ensure!(
            self.tls.enabled,
            "sing-box Hysteria2 inbound {name} disables TLS; Hysteria2 requires TLS"
        );
        self.tls
            .ensure_supported_server_options("Hysteria2", name, false)?;
        ensure_supported_network("sing-box Hysteria2", name, self.network.as_deref())?;
        ensure_hy2_alpn("sing-box", name, self.tls.alpn.as_ref())?;
        let masquerade = match &self.masquerade {
            Some(value) => crate::hysteria2::parse_masquerade_value(value)
                .with_context(|| format!("sing-box Hysteria2 inbound {name} masquerade"))?,
            None => None,
        };
        ensure!(
            self.bbr_profile
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none_or(|value| value.eq_ignore_ascii_case("standard")),
            "sing-box Hysteria2 inbound {name} sets bbr_profile {:?}; Aerion Hysteria2 uses the default BBR profile",
            self.bbr_profile
        );
        ensure!(
            !self.brutal_debug,
            "sing-box Hysteria2 inbound {name} enables brutal_debug; Aerion Hysteria2 server does not expose brutal debug"
        );
        ensure_user_fields("Hysteria2", name, self.users.iter().map(|user| &user.extra))?;
        // Merge top-level password with users[] instead of
        // silently dropping one source.
        let mut all_passwords: Vec<String> = self
            .users
            .iter()
            .map(|user| user.password.clone())
            .collect();
        if let Some(password) = &self.password
            && !all_passwords.contains(password)
        {
            all_passwords.push(password.clone());
        }
        ensure!(
            all_passwords.iter().all(|password| !password.is_empty()),
            "sing-box Hysteria2 inbound {name} has a user with empty password"
        );
        let mut all_passwords = all_passwords.into_iter();
        let password = all_passwords
            .next()
            .with_context(|| format!("sing-box Hysteria2 inbound {name} is missing password"))?;
        let users: Vec<String> = all_passwords.collect();
        let obfs = match &self.obfs {
            Some(obfs) => {
                ensure_no_extra_fields(
                    &format!("sing-box Hysteria2 inbound {name} obfs"),
                    &obfs.extra,
                )?;
                ensure!(
                    obfs.kind.eq_ignore_ascii_case("salamander"),
                    "sing-box Hysteria2 inbound {name} uses obfs {}; Aerion supports salamander",
                    obfs.kind
                );
                (Some(obfs.kind.clone()), Some(obfs.password.clone()))
            }
            None => (None, None),
        };
        let (cert_path, key_path, certificates, key) =
            singbox_tls_server_identity(&self.tls, "Hysteria2", name)?;
        Ok(Hysteria2ServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("sing-box", listen.unwrap_or("0.0.0.0"))?,
                listen_port.with_context(|| {
                    format!("sing-box Hysteria2 inbound {name} is missing listen_port")
                })?,
            ),
            password,
            users,
            cert_path,
            key_path,
            certificates,
            key,
            obfs: obfs.0,
            obfs_password: obfs.1,
            upload_bandwidth: self.up_mbps,
            udp: network_udp_native("sing-box", name, self.network.as_deref())?,
            cc_rx: {
                // audit17 L17 + audit18 L09: conflicting
                // double-write bails; 0 is the placeholder.
                if let (Some(a), Some(b)) = (self.down_mbps, self.down) {
                    ensure!(
                        a == 0 || b == 0 || a == b,
                        "sing-box Hysteria2 inbound {name} down_mbps and down conflict"
                    );
                }
                self.down_mbps
                    .filter(|mbps| *mbps > 0)
                    .or_else(|| self.down.filter(|mbps| *mbps > 0))
            }
            .map(|mbps| mbps.saturating_mul(125_000).to_string())
            .unwrap_or_else(|| "0".to_string()),
            congestion_control: "bbr".to_string(),
            auth_timeout: crate::hysteria2::DEFAULT_AUTH_TIMEOUT,
            masquerade,
            alpn_protocols: alpn_values(self.tls.alpn.as_ref()),
            ech: self
                .tls
                .ech
                .as_ref()
                .map(tls_ech_from_singbox_value)
                .transpose()?
                .flatten(),
        })
    }
}

impl SingBoxTuicInbound {
    pub fn to_server_config(
        &self,
        name: &str,
        listen: Option<&str>,
        listen_port: Option<u16>,
    ) -> Result<TuicServerConfig> {
        ensure_no_extra_fields(&format!("sing-box TUIC inbound {name}"), &self.extra)?;
        ensure!(
            self.tls.enabled,
            "sing-box TUIC inbound {name} disables TLS; TUIC requires TLS"
        );
        self.tls
            .ensure_supported_server_options("TUIC", name, false)?;
        ensure_supported_network("sing-box TUIC", name, self.network.as_deref())?;
        ensure_tuic_alpn("sing-box", name, self.tls.alpn.as_ref())?;
        ensure!(
            !self.zero_rtt_handshake,
            "sing-box TUIC inbound {name} enables zero_rtt_handshake; Aerion TUIC server does not expose 0-RTT handshakes"
        );
        if let Some(mode) = self.udp_relay_mode.as_deref().map(str::trim) {
            // The server config has no relay-mode knob; `quic`
            // was validated then silently run as native. Reject
            // it explicitly instead.
            ensure!(
                mode.is_empty() || mode.eq_ignore_ascii_case("native"),
                "sing-box TUIC inbound {name} sets udp_relay_mode {mode}; Aerion TUIC server implements native UDP relay only"
            );
        }
        ensure_user_fields("TUIC", name, self.users.iter().map(|user| &user.extra))?;
        for user in &self.users {
            ensure!(
                !user.uuid.trim().is_empty() && !user.password.is_empty(),
                "sing-box TUIC inbound {name} has a user with empty uuid/password"
            );
        }
        let primary = self
            .users
            .first()
            .with_context(|| format!("sing-box TUIC inbound {name} is missing users"))?;
        let (cert_path, key_path, certificates, key) =
            singbox_tls_server_identity(&self.tls, "TUIC", name)?;
        Ok(TuicServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("sing-box", listen.unwrap_or("0.0.0.0"))?,
                listen_port.with_context(|| {
                    format!("sing-box TUIC inbound {name} is missing listen_port")
                })?,
            ),
            uuid: primary.uuid.clone(),
            password: primary.password.clone(),
            users: self
                .users
                .iter()
                .skip(1)
                .map(|user| format!("{}:{}", user.uuid, user.password))
                .collect(),
            cert_path,
            key_path,
            certificates,
            key,
            udp: network_udp_native("sing-box", name, self.network.as_deref())?,
            congestion_control: self
                .congestion_control
                .clone()
                .unwrap_or_else(|| "cubic".to_string()),
            alpn_protocols: alpn_values(self.tls.alpn.as_ref()),
            heartbeat_interval_secs: self
                .heartbeat
                .as_deref()
                .map(parse_duration_secs)
                .transpose()?
                .unwrap_or(10),
            ech: self
                .tls
                .ech
                .as_ref()
                .map(tls_ech_from_singbox_value)
                .transpose()?
                .flatten(),
        })
    }
}

impl SingBoxShadowsocksInbound {
    pub fn to_server_config(
        &self,
        name: &str,
        listen: Option<&str>,
        listen_port: Option<u16>,
    ) -> Result<ShadowsocksServerConfig> {
        ensure_no_extra_fields(&format!("sing-box Shadowsocks inbound {name}"), &self.extra)?;
        ensure_user_fields(
            "Shadowsocks",
            name,
            self.users.iter().map(|user| &user.extra),
        )?;
        ensure!(
            !self.method.trim().is_empty() && !self.password.is_empty(),
            "sing-box Shadowsocks inbound {name} is missing method/password"
        );
        for user in &self.users {
            ensure!(
                !user.password.is_empty(),
                "sing-box Shadowsocks inbound {name} has a user with empty password"
            );
        }
        ensure!(
            !self.managed,
            "sing-box Shadowsocks inbound {name} enables managed users; Aerion does not implement the SSM API"
        );
        ensure_multiplex_disabled("sing-box", name, self.multiplex.as_ref())?;
        ensure!(
            !json_value_non_empty_option(self.destinations.as_ref()),
            "sing-box Shadowsocks inbound {name} sets relay destinations; Aerion Shadowsocks server does not implement relay mode"
        );
        let (tcp, udp) = tcp_udp_network(
            "sing-box Shadowsocks inbound",
            name,
            self.network.as_deref(),
        )?;
        Ok(ShadowsocksServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("sing-box", listen.unwrap_or("0.0.0.0"))?,
                listen_port.with_context(|| {
                    format!("sing-box Shadowsocks inbound {name} is missing listen_port")
                })?,
            ),
            method: self.method.clone(),
            password: self.password.clone(),
            users: self
                .users
                .iter()
                .map(|user| format!("{}:{}", user.name, user.password))
                .collect(),
            tcp,
            udp,
            udp_over_tcp: false,
        })
    }
}

impl SingBoxTrojanInbound {
    pub fn to_server_config(
        &self,
        name: &str,
        listen: Option<&str>,
        listen_port: Option<u16>,
    ) -> Result<TrojanServerConfig> {
        ensure_no_extra_fields(&format!("sing-box Trojan inbound {name}"), &self.extra)?;
        ensure_user_fields("Trojan", name, self.users.iter().map(|user| &user.extra))?;
        for user in &self.users {
            ensure!(
                !user.password.is_empty(),
                "sing-box Trojan inbound {name} has a user with empty password"
            );
        }
        let multiplex = match &self.multiplex {
            Some(m) => m.to_server_options("sing-box Trojan inbound", name)?,
            None => Default::default(),
        };
        ensure!(
            !json_value_non_empty_option(self.fallback.as_ref())
                && self.fallback_for_alpn.is_empty(),
            "sing-box Trojan inbound {name} sets fallback; Aerion Trojan server does not expose fallback routing"
        );
        ensure!(
            self.tls.enabled,
            "sing-box Trojan inbound {name} disables TLS; Trojan requires TLS or REALITY in Aerion"
        );
        self.tls
            .ensure_supported_server_options_allowing_reality("Trojan", name, false, true)?;
        let transport = vless_transport_config(
            "sing-box",
            name,
            self.network.as_deref(),
            self.transport.as_ref(),
            false,
        )?;
        ensure_vless_alpn("sing-box", name, &transport, self.tls.alpn.as_ref())?;
        let reality = singbox_reality_server_config("Trojan", name, &self.tls, &transport)?;
        let primary = self
            .users
            .first()
            .with_context(|| format!("sing-box Trojan inbound {name} is missing users"))?;
        ensure!(
            reality.is_some()
                || self
                    .tls
                    .server_name
                    .as_deref()
                    .is_none_or(|value| value.trim().is_empty()),
            "sing-box Trojan inbound {name} sets tls.server_name without REALITY"
        );
        let (cert_path, key_path, certificates, key, ech) = if reality.is_some() {
            ensure!(
                !json_value_non_empty_option(self.tls.ech.as_ref()),
                "sing-box Trojan inbound {name} sets tls.ech with REALITY; the two are mutually exclusive"
            );
            ensure!(
                !json_value_non_empty_option(self.tls.certificate.as_ref())
                    && !json_value_non_empty_option(self.tls.key.as_ref())
                    && !json_value_non_empty_option(self.tls.certificate_path.as_ref())
                    && !json_value_non_empty_option(self.tls.key_path.as_ref()),
                "sing-box Trojan inbound {name} sets TLS certificate fields with REALITY"
            );
            (PathBuf::new(), PathBuf::new(), Vec::new(), None, None)
        } else {
            let (cert_path, key_path, certificates, key) =
                singbox_tls_server_identity(&self.tls, "Trojan", name)?;
            let ech = self
                .tls
                .ech
                .as_ref()
                .map(tls_ech_from_singbox_value)
                .transpose()?
                .flatten();
            (cert_path, key_path, certificates, key, ech)
        };
        Ok(TrojanServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("sing-box", listen.unwrap_or("0.0.0.0"))?,
                listen_port.with_context(|| {
                    format!("sing-box Trojan inbound {name} is missing listen_port")
                })?,
            ),
            password: primary.password.clone(),
            users: self
                .users
                .iter()
                .skip(1)
                .map(|user| user.password.clone())
                .collect(),
            cert_path,
            key_path,
            certificates,
            key,
            transport,
            ech,
            reality,
            fallback: crate::trojan::TrojanServerConfig::default_fallback(),
            multiplex,
        })
    }
}

impl SingBoxVmessInbound {
    pub fn to_server_config(
        &self,
        name: &str,
        listen: Option<&str>,
        listen_port: Option<u16>,
    ) -> Result<VmessServerConfig> {
        ensure_no_extra_fields(&format!("sing-box VMess inbound {name}"), &self.extra)?;
        ensure_user_fields("VMess", name, self.users.iter().map(|user| &user.extra))?;
        let multiplex = match &self.multiplex {
            Some(m) => m.to_server_options("sing-box VMess inbound", name)?,
            None => Default::default(),
        };
        let transport = vless_transport_config(
            "sing-box",
            name,
            self.network.as_deref(),
            self.transport.as_ref(),
            false,
        )?;
        let primary = self
            .users
            .first()
            .with_context(|| format!("sing-box VMess inbound {name} is missing users"))?;
        ensure!(
            primary.alter_id == 0,
            "sing-box VMess inbound {name} primary user uses legacy alterId {}; Aerion implements AEAD VMess only",
            primary.alter_id
        );
        let user_id = primary.uuid.clone().with_context(|| {
            format!("sing-box VMess inbound {name} primary user is missing uuid")
        })?;
        let users = self
            .users
            .iter()
            .skip(1)
            .map(|user| {
                ensure!(
                    user.alter_id == 0,
                    "sing-box VMess inbound {name} extra user uses legacy alterId {}; Aerion implements AEAD VMess only",
                    user.alter_id
                );
                user.uuid
                    .clone()
                    .with_context(|| format!("sing-box VMess inbound {name} extra user is missing uuid"))
            })
            .collect::<Result<Vec<_>>>()?;
        let tls_enabled = self.tls.as_ref().map(|tls| tls.enabled).unwrap_or(false);
        if tls_enabled {
            let tls = self
                .tls
                .as_ref()
                .with_context(|| format!("sing-box VMess inbound {name} is missing tls"))?;
            tls.ensure_supported_server_options("VMess", name, false)?;
            ensure_vless_alpn("sing-box", name, &transport, tls.alpn.as_ref())?;
            let (cert_path, key_path, certificates, key) =
                singbox_tls_server_identity(tls, "VMess", name)?;
            let ech = tls
                .ech
                .as_ref()
                .map(tls_ech_from_singbox_value)
                .transpose()?
                .flatten();
            Ok(VmessServerConfig {
                allow_private_destinations: false,
                listen: SocketAddr::new(
                    parse_listen_ip("sing-box", listen.unwrap_or("0.0.0.0"))?,
                    listen_port.with_context(|| {
                        format!("sing-box VMess inbound {name} is missing listen_port")
                    })?,
                ),
                user_id,
                users,
                tls: true,
                cert_path: Some(cert_path),
                key_path: Some(key_path),
                certificates,
                key,
                transport,
                ech,
                multiplex,
            })
        } else {
            if let Some(tls) = &self.tls {
                tls.ensure_supported_server_options("VMess", name, true)?;
                ensure_no_alpn("sing-box", name, tls.alpn.as_ref())?;
                ensure!(
                    !json_value_non_empty_option(tls.ech.as_ref()),
                    "sing-box VMess inbound {name} sets tls.ech while TLS is disabled"
                );
            }
            Ok(VmessServerConfig {
                allow_private_destinations: false,
                listen: SocketAddr::new(
                    parse_listen_ip("sing-box", listen.unwrap_or("0.0.0.0"))?,
                    listen_port.with_context(|| {
                        format!("sing-box VMess inbound {name} is missing listen_port")
                    })?,
                ),
                user_id,
                users,
                tls: false,
                cert_path: None,
                key_path: None,
                certificates: Vec::new(),
                key: None,
                transport,
                ech: None,
                multiplex,
            })
        }
    }
}

/// Username/password pairs as configured (panel shape is
/// username == password == UUID, but sing-box allows arbitrary
/// pairs and so do we; billing keys on the password).
fn proxy_user_credentials(
    format: &str,
    name: &str,
    users: Option<&Vec<SingBoxProxyUser>>,
) -> Result<(Vec<(String, String)>, bool)> {
    // audit23 M5: explicit users: [] is not absent users (J1).
    if let Some(users) = users {
        ensure!(
            !users.is_empty(),
            "{format} inbound {name} sets explicit empty users placeholder container; remove users or list a user"
        );
    }
    let users: &[SingBoxProxyUser] = users.map(Vec::as_slice).unwrap_or(&[]);
    let mut pairs = Vec::with_capacity(users.len());
    for user in users {
        ensure_no_extra_fields(&format!("{format} inbound {name} user"), &user.extra)?;
        ensure!(
            !user.username.is_empty() && !user.password.is_empty(),
            "{format} inbound {name} user {:?} must have non-empty username and password",
            user.username
        );
        pairs.push((user.username.clone(), user.password.clone()));
    }
    let allow_no_auth = pairs.is_empty();
    Ok((pairs, allow_no_auth))
}

impl SingBoxSocksInbound {
    pub fn to_server_config(
        &self,
        name: &str,
        listen: Option<&str>,
        listen_port: Option<u16>,
    ) -> Result<crate::proxy_inbound::SocksServerConfig> {
        ensure_no_extra_fields(&format!("sing-box SOCKS inbound {name}"), &self.extra)?;
        ensure_supported_network("sing-box SOCKS", name, self.network.as_deref())?;
        let (user_pairs, allow_no_auth) =
            proxy_user_credentials("sing-box SOCKS", name, self.users.as_ref())?;
        if allow_no_auth {
            tracing::warn!(
                inbound = name,
                listen = listen.unwrap_or("0.0.0.0"),
                "sing-box SOCKS inbound has no users; it will accept unauthenticated proxy requests"
            );
        }
        Ok(crate::proxy_inbound::SocksServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("sing-box", listen.unwrap_or("0.0.0.0"))?,
                listen_port.with_context(|| {
                    format!("sing-box SOCKS inbound {name} is missing listen_port")
                })?,
            ),
            password: String::new(),
            users: Vec::new(),
            user_pairs,
            tcp: tcp_udp_network("sing-box SOCKS inbound", name, self.network.as_deref())?.0,
            udp: tcp_udp_network("sing-box SOCKS inbound", name, self.network.as_deref())?.1,
            allow_no_auth,
        })
    }
}

impl SingBoxHttpInbound {
    pub fn to_server_config(
        &self,
        name: &str,
        listen: Option<&str>,
        listen_port: Option<u16>,
    ) -> Result<crate::proxy_inbound::HttpServerConfig> {
        ensure_no_extra_fields(&format!("sing-box HTTP inbound {name}"), &self.extra)?;
        ensure!(
            !self.set_system_proxy,
            "sing-box HTTP inbound {name} enables set_system_proxy; Aerion does not set system proxy"
        );
        ensure!(
            self.network
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none_or(|value| value.eq_ignore_ascii_case("tcp")),
            "sing-box HTTP inbound {name} uses network {:?}; HTTP proxy is TCP only",
            self.network
        );
        let (user_pairs, allow_no_auth) =
            proxy_user_credentials("sing-box HTTP", name, self.users.as_ref())?;
        if allow_no_auth {
            tracing::warn!(
                inbound = name,
                listen = listen.unwrap_or("0.0.0.0"),
                "sing-box HTTP inbound has no users; it will accept unauthenticated proxy requests"
            );
        }
        let tls_enabled = self.tls.as_ref().is_some_and(|tls| tls.enabled);
        let (cert_path, key_path, certificates, key) = if tls_enabled {
            let tls = self.tls.as_ref().expect("tls checked");
            tls.ensure_supported_server_options("HTTP", name, false)?;
            ensure_http_alpn("sing-box", name, tls.alpn.as_ref())?;
            singbox_tls_server_identity(tls, "HTTP", name)?
        } else {
            if let Some(tls) = &self.tls {
                tls.ensure_supported_server_options("HTTP", name, true)?;
                ensure_no_alpn("sing-box", name, tls.alpn.as_ref())?;
                ensure!(
                    !json_value_non_empty_option(tls.ech.as_ref()),
                    "sing-box HTTP inbound {name} sets tls.ech while TLS is disabled"
                );
            }
            (PathBuf::new(), PathBuf::new(), Vec::new(), None)
        };
        Ok(crate::proxy_inbound::HttpServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("sing-box", listen.unwrap_or("0.0.0.0"))?,
                listen_port.with_context(|| {
                    format!("sing-box HTTP inbound {name} is missing listen_port")
                })?,
            ),
            password: String::new(),
            users: Vec::new(),
            user_pairs,
            allow_no_auth,
            tls: tls_enabled,
            cert_path,
            key_path,
            certificates,
            key,
        })
    }
}

impl SingBoxHysteriaInbound {
    pub fn to_server_config(
        &self,
        name: &str,
        listen: Option<&str>,
        listen_port: Option<u16>,
    ) -> Result<crate::hysteria::HysteriaServerConfig> {
        ensure_no_extra_fields(&format!("sing-box Hysteria inbound {name}"), &self.extra)?;
        ensure!(
            self.tls.enabled,
            "sing-box Hysteria inbound {name} disables TLS; Hysteria requires TLS"
        );
        self.tls
            .ensure_supported_server_options("Hysteria", name, false)?;
        ensure_hysteria1_alpn("sing-box", name, self.tls.alpn.as_ref())?;
        ensure_supported_network("sing-box Hysteria", name, self.network.as_deref())?;
        ensure!(
            self.recv_window_conn.is_none()
                && self.recv_window_client.is_none()
                && self.max_conn_client.is_none()
                && !self.disable_mtu_discovery,
            "sing-box Hysteria inbound {name} sets recv_window/max_conn_client/disable_mtu_discovery; Aerion Hysteria v1 does not implement those knobs"
        );
        ensure_user_fields("Hysteria", name, self.users.iter().map(|user| &user.extra))?;
        let mut credentials = Vec::with_capacity(self.users.len());
        for user in &self.users {
            // audit17 L17 + audit18 L09: auth_str + auth both
            // set must agree; null/empty auth is a placeholder.
            let auth_present = user
                .auth
                .as_ref()
                .is_some_and(|a| !a.is_null() && a.as_str().is_none_or(|v| !v.is_empty()));
            if !user.auth_str.is_empty() && auth_present {
                let encoded = user.auth.as_ref().and_then(|a| a.as_str()).unwrap_or("");
                use base64::Engine as _;
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok());
                ensure!(
                    decoded.as_deref() == Some(user.auth_str.as_str()),
                    "sing-box Hysteria inbound {name} user {:?} auth_str and auth conflict",
                    user.name
                );
            }
            let credential = if !user.auth_str.is_empty() {
                user.auth_str.clone()
            } else if auth_present {
                let auth = user.auth.as_ref().expect("auth present");
                // sing-box: base64-encoded auth bytes when auth_str
                // is absent; the decoded bytes are the credential.
                let encoded = auth.as_str().with_context(|| {
                    format!("sing-box Hysteria inbound {name} auth must be a base64 string")
                })?;
                use base64::Engine as _;
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .with_context(|| {
                        format!("sing-box Hysteria inbound {name} auth is not valid base64")
                    })?;
                String::from_utf8(decoded).with_context(|| {
                    format!("sing-box Hysteria inbound {name} auth is not UTF-8")
                })?
            } else {
                bail!(
                    "sing-box Hysteria inbound {name} user {:?} is missing auth_str",
                    user.name
                );
            };
            ensure!(
                !credential.is_empty(),
                "sing-box Hysteria inbound {name} user credential is empty"
            );
            credentials.push(credential);
        }
        ensure!(
            !credentials.is_empty(),
            "sing-box Hysteria inbound {name} is missing users"
        );
        let password = credentials.remove(0);
        let (cert_path, key_path, certificates, key) =
            singbox_tls_server_identity(&self.tls, "Hysteria", name)?;
        Ok(crate::hysteria::HysteriaServerConfig {
            allow_private_destinations: false,
            listen: SocketAddr::new(
                parse_listen_ip("sing-box", listen.unwrap_or("0.0.0.0"))?,
                listen_port.with_context(|| {
                    format!("sing-box Hysteria inbound {name} is missing listen_port")
                })?,
            ),
            password,
            users: credentials,
            cert_path,
            key_path,
            certificates,
            key,
            obfs_password: self.obfs.clone(),
            upload_bandwidth: self.up_mbps,
            download_bandwidth: self.down_mbps,
            udp: network_udp_native("sing-box", name, self.network.as_deref())?,
            auth_timeout: crate::hysteria::DEFAULT_AUTH_TIMEOUT,
        })
    }
}
