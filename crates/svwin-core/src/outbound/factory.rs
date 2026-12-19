//! Builds outbound connectors from the configuration model (design §1.4, §2.3).
//!
//! The factory is deliberately small: it maps one [`OutboundConfig`] to one
//! [`BuiltOutbound`] and rejects everything the MVP cannot dial instead of
//! silently falling back to direct traffic.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

use svwin_proto::config::{
    Endpoint, Flow, OutboundConfig, PreconnectMode, RealityOptions, SecurityKind, TlsOptions,
    TlsVersion as ConfigTlsVersion, TransportKind,
};
use svwin_transport::pacing::PacingMode;
use svwin_transport::reality::RealityClientOptions;
use svwin_transport::tls::{TlsClientOptions, TlsVersion};

use super::anytls::AnyTlsOutbound;
use super::direct::DirectOutbound;
use super::hysteria2::{Hysteria2Config, Hysteria2Outbound};
use super::naive::NaiveOutbound;
use super::preconnect::{DEFAULT_CONNECTIONS, DEFAULT_TTL, PreconnectOptions};
use super::shadowsocks::ShadowsocksOutbound;
use super::shadowtls::ShadowTlsOptions;
use super::trojan::TrojanOutbound;
use super::tuic::{TuicConfig, TuicOutbound};
use super::vless::encryption::{ClientInstance, EncryptionConfig};
use super::vless::{VlessOutbound, VlessSecurity};
use super::vmess::VmessOutbound;
use super::{
    BoxedStream, DialStrategy, HappyEyeballs, OpenUdpFuture, Outbound, OutboundError,
    SharedProtector, Target,
};
use crate::mux::{MuxOptions, MuxOutbound};

/// Builds [`BuiltOutbound`] values from parsed configuration.
#[derive(Debug, Clone)]
pub struct OutboundFactory {
    /// Applied to every socket an outbound opens.
    protector: SharedProtector,
    /// Pacing policy handed to the send paths of the built outbounds.
    pacing: PacingMode,
    /// Global preconnect override (desktop setting, T211). `Auto` follows
    /// each outbound's own config (which itself defaults to `auto`); an
    /// explicit `On`/`Off` wins over the per-outbound setting.
    preconnect_mode: PreconnectMode,
}

impl OutboundFactory {
    /// Creates a factory whose outbounds protect their sockets with
    /// `protector` and pace with [`PacingMode::Auto`].
    pub fn new(protector: SharedProtector) -> Self {
        Self {
            protector,
            pacing: PacingMode::Auto,
            preconnect_mode: PreconnectMode::Auto,
        }
    }

    /// Sets the pacing policy of the built outbounds.
    #[must_use]
    pub fn with_pacing(mut self, pacing: PacingMode) -> Self {
        self.pacing = pacing;
        self
    }

    /// Sets the global preconnect mode of the built outbounds (T211).
    ///
    /// [`PreconnectMode::Auto`] (the default) follows each outbound's
    /// config; `On` forces the pool on and `Off` forces it off everywhere,
    /// e.g. for resource saving on metered links.
    #[must_use]
    pub fn with_preconnect_mode(mut self, mode: PreconnectMode) -> Self {
        self.preconnect_mode = mode;
        self
    }

    /// Effective preconnect mode for one outbound: the factory override
    /// wins when explicit, otherwise the outbound's setting applies.
    fn preconnect_mode(&self, config_mode: PreconnectMode) -> PreconnectMode {
        if self.preconnect_mode == PreconnectMode::Auto {
            config_mode
        } else {
            self.preconnect_mode
        }
    }

    /// Builds one outbound from its configuration.
    ///
    /// `Block` is a valid outbound: its [`Outbound::connect`] always fails with
    /// [`OutboundError::Blocked`], which lets a router keep a blackhole route.
    /// Protocols that are not implemented yet fail here with
    /// [`OutboundError::Unsupported`].
    pub fn build(&self, config: &OutboundConfig) -> Result<BuiltOutbound, OutboundError> {
        match config {
            OutboundConfig::Vless {
                base,
                uuid,
                flow,
                encryption,
            } => {
                if !matches!(
                    base.transport,
                    TransportKind::Tcp
                        | TransportKind::Mkcp(_)
                        | TransportKind::Ws(_)
                        | TransportKind::Grpc(_)
                        | TransportKind::HttpUpgrade(_)
                        | TransportKind::Xhttp(_)
                ) {
                    return Err(OutboundError::Unsupported(format!(
                        "vless transport {:?}",
                        transport_name(&base.transport)
                    )));
                }
                let security = match &base.security {
                    SecurityKind::None => VlessSecurity::None,
                    SecurityKind::Tls(options) => {
                        let mut tls = tls_options(options, &base.endpoint);
                        // Xray picks the ALPN per transport when the user
                        // does not: h2 for gRPC, HTTP/1.1 for WS/HTTPUpgrade
                        // (design §4.2).
                        if tls.alpn.is_empty() {
                            tls.alpn = match &base.transport {
                                TransportKind::Ws(_) | TransportKind::HttpUpgrade(_) => {
                                    vec![b"http/1.1".to_vec()]
                                }
                                TransportKind::Grpc(_) => vec![b"h2".to_vec()],
                                // XHTTP runs over h2 when offered, and
                                // degrades to HTTP/1.1 stream-one.
                                TransportKind::Xhttp(_) => {
                                    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
                                }
                                TransportKind::Tcp | TransportKind::Mkcp(_) => Vec::new(),
                            };
                        }
                        VlessSecurity::Tls(tls)
                    }
                    SecurityKind::Reality(options) => {
                        VlessSecurity::Reality(reality_options(options, &base.endpoint)?)
                    }
                    SecurityKind::ShadowTls(options) => {
                        if !matches!(base.transport, TransportKind::Tcp) {
                            return Err(OutboundError::Unsupported(format!(
                                "shadowtls transport {:?}",
                                transport_name(&base.transport)
                            )));
                        }
                        VlessSecurity::ShadowTls(shadowtls_options(options, &base.endpoint)?)
                    }
                };
                let mut outbound = VlessOutbound::new_with_endpoint_security(
                    base.endpoint.clone(),
                    *uuid,
                    *flow,
                    security,
                    self.protector.clone(),
                )
                .with_transport(base.transport.clone())
                .with_finalmask(base.finalmask.clone())
                .with_domain_strategy(DialStrategy::from_config(
                    base.sockopt.domain_strategy.as_deref(),
                ))
                .with_happy_eyeballs(HappyEyeballs::from_config(
                    base.sockopt.happy_eyeballs.as_deref(),
                ))
                .with_dial_timeout(
                    base.sockopt
                        .dial_timeout
                        .unwrap_or(crate::outbound::DEFAULT_DIAL_TIMEOUT),
                );
                if let Some(encryption) = encryption {
                    outbound =
                        outbound.with_encryption(build_encryption(encryption, &base.endpoint)?);
                }
                // Preconnect is for plain TCP streams only; with mux on,
                // carriers and UDP use their own pools. Default mode is
                // `auto` (T211): the pool exists but only refills after a
                // successful connection and pauses while UDP is active.
                // Building a new outbound (server/network/settings change)
                // drops the old pool with its sockets.
                let mode = self.preconnect_mode(base.preconnect.mode);
                if mode.is_enabled()
                    && !base.mux.enabled
                    && matches!(base.transport, TransportKind::Tcp | TransportKind::Grpc(_))
                {
                    let connections = base
                        .preconnect
                        .connections
                        .map_or(DEFAULT_CONNECTIONS, usize::from);
                    let ttl = base
                        .preconnect
                        .ttl_seconds
                        .map_or(DEFAULT_TTL, |seconds| Duration::from_secs(seconds.into()));
                    let options = if mode == PreconnectMode::Auto {
                        PreconnectOptions::auto(connections, ttl)
                    } else {
                        PreconnectOptions::new(connections, ttl)
                    };
                    outbound = outbound.with_preconnect(options);
                }
                if base.mux.enabled {
                    let options = MuxOptions::from_config(&base.mux);
                    let outbound = std::sync::Arc::new(outbound);
                    let mut mux = MuxOutbound::new(outbound.clone(), options);
                    // Vision's mux server allows only UDP: TCP `New` frames
                    // are rejected, so TCP keeps its direct path while UDP
                    // still multiplexes (XUDP is the only UDP on Vision).
                    if matches!(flow, Some(Flow::XtlsRprxVision)) {
                        log::info!(
                            "mux: XTLS Vision allows only UDP inside Mux; TCP uses direct connections"
                        );
                        mux = mux.with_tcp_fallback(outbound);
                    }
                    Ok(BuiltOutbound::Mux(std::sync::Arc::new(mux)))
                } else {
                    Ok(BuiltOutbound::Vless(outbound))
                }
            }
            OutboundConfig::Vmess {
                base,
                uuid,
                alter_id,
                cipher,
            } => {
                if !matches!(base.transport, TransportKind::Tcp) {
                    return Err(OutboundError::Unsupported(format!(
                        "vmess transport {:?}",
                        transport_name(&base.transport)
                    )));
                }
                // A non-zero `alterId` (legacy authentication) is accepted so
                // the profile loads; the outbound rejects it with a typed
                // error when connecting.
                let tls = match &base.security {
                    SecurityKind::None => None,
                    SecurityKind::Tls(options) => Some(tls_options(options, &base.endpoint)),
                    SecurityKind::Reality(_) => {
                        return Err(OutboundError::Unsupported(
                            "vmess security reality".to_string(),
                        ));
                    }
                    SecurityKind::ShadowTls(_) => {
                        return Err(OutboundError::Unsupported(
                            "vmess security shadowtls".to_string(),
                        ));
                    }
                };
                let outbound = VmessOutbound::new_with_endpoint(
                    base.endpoint.clone(),
                    *uuid,
                    *cipher,
                    tls,
                    self.protector.clone(),
                )?
                .with_domain_strategy(DialStrategy::from_config(
                    base.sockopt.domain_strategy.as_deref(),
                ))
                .with_happy_eyeballs(HappyEyeballs::from_config(
                    base.sockopt.happy_eyeballs.as_deref(),
                ))
                .with_dial_timeout(
                    base.sockopt
                        .dial_timeout
                        .unwrap_or(crate::outbound::DEFAULT_DIAL_TIMEOUT),
                )
                .with_alter_id(*alter_id);
                if base.mux.enabled {
                    let options = MuxOptions::from_config(&base.mux);
                    Ok(BuiltOutbound::Mux(std::sync::Arc::new(MuxOutbound::new(
                        std::sync::Arc::new(outbound),
                        options,
                    ))))
                } else {
                    Ok(BuiltOutbound::Vmess(outbound))
                }
            }
            OutboundConfig::AnyTls { base, password } => {
                if !matches!(base.transport, TransportKind::Tcp) {
                    return Err(OutboundError::Unsupported(format!(
                        "anytls transport {:?}",
                        transport_name(&base.transport)
                    )));
                }
                let SecurityKind::Tls(options) = &base.security else {
                    return Err(OutboundError::Unsupported("anytls without TLS".to_string()));
                };
                Ok(BuiltOutbound::AnyTls(
                    AnyTlsOutbound::new(
                        base.endpoint.clone(),
                        password.clone(),
                        tls_options(options, &base.endpoint),
                        self.protector.clone(),
                    )
                    .with_domain_strategy(DialStrategy::from_config(
                        base.sockopt.domain_strategy.as_deref(),
                    ))
                    .with_happy_eyeballs(HappyEyeballs::from_config(
                        base.sockopt.happy_eyeballs.as_deref(),
                    ))
                    .with_dial_timeout(
                        base.sockopt
                            .dial_timeout
                            .unwrap_or(crate::outbound::DEFAULT_DIAL_TIMEOUT),
                    ),
                ))
            }
            OutboundConfig::Naive {
                base,
                username,
                password,
            } => {
                if !matches!(base.transport, TransportKind::Tcp) {
                    return Err(OutboundError::Unsupported(format!(
                        "naive transport {:?}",
                        transport_name(&base.transport)
                    )));
                }
                let SecurityKind::Tls(options) = &base.security else {
                    return Err(OutboundError::Unsupported("naive without TLS".to_string()));
                };
                if !options.alpn.is_empty() && !options.alpn.iter().any(|id| id == b"h2") {
                    return Err(OutboundError::Unsupported(
                        "naive requires ALPN h2".to_string(),
                    ));
                }
                Ok(BuiltOutbound::Naive(
                    NaiveOutbound::new(
                        base.endpoint.clone(),
                        username.clone(),
                        password.clone(),
                        tls_options(options, &base.endpoint),
                        self.protector.clone(),
                    )
                    .with_domain_strategy(DialStrategy::from_config(
                        base.sockopt.domain_strategy.as_deref(),
                    ))
                    .with_happy_eyeballs(HappyEyeballs::from_config(
                        base.sockopt.happy_eyeballs.as_deref(),
                    ))
                    .with_dial_timeout(
                        base.sockopt
                            .dial_timeout
                            .unwrap_or(crate::outbound::DEFAULT_DIAL_TIMEOUT),
                    ),
                ))
            }
            OutboundConfig::Tuic {
                tag: _,
                endpoint,
                uuid,
                password,
                congestion,
                udp_relay_mode,
                tls,
            } => Ok(BuiltOutbound::Tuic(
                TuicOutbound::from_config(
                    TuicConfig {
                        endpoint: endpoint.clone(),
                        uuid: *uuid,
                        password: password.clone(),
                        congestion: *congestion,
                        udp_relay_mode: *udp_relay_mode,
                        tls: tls_options(tls, endpoint),
                    },
                    self.protector.clone(),
                )
                .with_bbr_lite(self.pacing != PacingMode::Off),
            )),
            OutboundConfig::Direct => Ok(BuiltOutbound::Direct(DirectOutbound::new(
                self.protector.clone(),
            ))),
            OutboundConfig::Block => Ok(BuiltOutbound::Block),
            OutboundConfig::Shadowsocks {
                endpoint,
                method,
                password,
                plugin,
                udp,
                mux,
                tag: _,
            } => {
                if plugin.is_some() {
                    return Err(OutboundError::Unsupported(
                        "shadowsocks SIP003 plugin".to_string(),
                    ));
                }
                // UDP is always available on this outbound; `udp` only
                // mirrors Xray's legacy `uot` flag of the configuration.
                let _ = udp;
                let outbound = ShadowsocksOutbound::from_config(
                    endpoint.clone(),
                    *method,
                    password.clone(),
                    self.protector.clone(),
                )?;
                if mux.enabled {
                    let options = MuxOptions::from_config(mux);
                    Ok(BuiltOutbound::Mux(std::sync::Arc::new(MuxOutbound::new(
                        std::sync::Arc::new(outbound),
                        options,
                    ))))
                } else {
                    Ok(BuiltOutbound::Shadowsocks(outbound))
                }
            }
            OutboundConfig::Trojan { base, password } => {
                if !matches!(base.transport, TransportKind::Tcp) {
                    return Err(OutboundError::Unsupported(format!(
                        "trojan transport {:?}",
                        transport_name(&base.transport)
                    )));
                }
                // Trojan runs inside TLS by default, but Xray also allows it
                // over plain TCP (`security: none`) for local or plaintext
                // servers.
                let outbound = match &base.security {
                    SecurityKind::None => TrojanOutbound::new_plain(
                        base.endpoint.clone(),
                        password.clone(),
                        self.protector.clone(),
                    ),
                    SecurityKind::Tls(options) => TrojanOutbound::new(
                        base.endpoint.clone(),
                        password.clone(),
                        tls_options(options, &base.endpoint),
                        self.protector.clone(),
                    ),
                    SecurityKind::Reality(_) | SecurityKind::ShadowTls(_) => {
                        return Err(OutboundError::Unsupported(
                            "trojan security reality/shadowtls".to_string(),
                        ));
                    }
                }
                .with_domain_strategy(DialStrategy::from_config(
                    base.sockopt.domain_strategy.as_deref(),
                ))
                .with_happy_eyeballs(HappyEyeballs::from_config(
                    base.sockopt.happy_eyeballs.as_deref(),
                ))
                .with_dial_timeout(
                    base.sockopt
                        .dial_timeout
                        .unwrap_or(crate::outbound::DEFAULT_DIAL_TIMEOUT),
                );
                if base.mux.enabled {
                    let options = MuxOptions::from_config(&base.mux);
                    Ok(BuiltOutbound::Mux(std::sync::Arc::new(MuxOutbound::new(
                        std::sync::Arc::new(outbound),
                        options,
                    ))))
                } else {
                    Ok(BuiltOutbound::Trojan(outbound))
                }
            }
            other => Err(OutboundError::Unsupported(format!(
                "outbound protocol {:?}",
                protocol_name(other)
            ))),
        }
    }

    /// Builds a Hysteria2 outbound.
    ///
    /// `svwin-proto` does not model `OutboundConfig::Hysteria2` yet (the
    /// design reserves it in §2.3), so [`Self::build`] cannot construct this
    /// variant from configuration. The constructor is kept next to the other
    /// outbounds so wiring it into `build` is a one-line match arm once the
    /// config variant lands.
    pub fn build_hysteria2(&self, config: Hysteria2Config) -> BuiltOutbound {
        BuiltOutbound::Hysteria2(
            Hysteria2Outbound::from_config(config, self.protector.clone())
                .with_bbr_lite(self.pacing != PacingMode::Off),
        )
    }
}

/// A ready-to-use outbound.
///
/// The VLESS variant is the hot path and stays inline: the enum is built once
/// per outbound (not per connection), so its size is a one-time concern and
/// boxing would add an indirection to every VLESS dial.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum BuiltOutbound {
    /// VLESS over TCP, optionally wrapped in TLS.
    Vless(VlessOutbound),
    /// VMess AEAD over TCP, optionally wrapped in TLS.
    Vmess(VmessOutbound),
    /// Shadowsocks over TCP (legacy AEAD or AEAD-2022).
    Shadowsocks(ShadowsocksOutbound),
    /// Trojan over TLS.
    Trojan(TrojanOutbound),
    /// AnyTLS over TLS.
    AnyTls(AnyTlsOutbound),
    /// naive: HTTP/2 CONNECT over TLS.
    Naive(NaiveOutbound),
    /// Hysteria2 over QUIC.
    Hysteria2(Hysteria2Outbound),
    /// TUIC v5 over QUIC.
    Tuic(TuicOutbound),
    /// Mux.Cool streams over shared physical connections.
    Mux(std::sync::Arc<MuxOutbound>),
    /// Direct TCP connection to the target.
    Direct(DirectOutbound),
    /// Rejects every connection.
    Block,
}

impl Outbound for BuiltOutbound {
    fn connect<'a>(
        &'a self,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            match self {
                Self::Vless(outbound) => outbound.connect(target).await,
                Self::Vmess(outbound) => outbound.connect(target).await,
                Self::Shadowsocks(outbound) => outbound.connect(target).await,
                Self::Trojan(outbound) => outbound.connect(target).await,
                Self::AnyTls(outbound) => outbound.connect(target).await,
                Self::Naive(outbound) => outbound.connect(target).await,
                Self::Hysteria2(outbound) => outbound.connect(target).await,
                Self::Tuic(outbound) => outbound.connect(target).await,
                Self::Mux(outbound) => outbound.connect(target).await,
                Self::Direct(outbound) => outbound.connect(target).await,
                Self::Block => Err(OutboundError::Blocked),
            }
        })
    }

    /// Early dial (T219) forwards to the plain VLESS outbound; every other
    /// variant keeps the trait default (`Unsupported`, no tunnel made), so
    /// callers fall back to a sequential [`Self::connect`].
    fn preconnect<'a>(
        &'a self,
    ) -> Pin<
        Box<dyn Future<Output = Result<super::preconnect::ReadyTunnel, OutboundError>> + Send + 'a>,
    > {
        match self {
            Self::Vless(outbound) => outbound.preconnect(),
            _ => Box::pin(async { Err(OutboundError::Unsupported("preconnect".to_string())) }),
        }
    }

    fn connect_preconnected<'a>(
        &'a self,
        tunnel: super::preconnect::ReadyTunnel,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        match self {
            Self::Vless(outbound) => outbound.connect_preconnected(tunnel, target),
            _ => Box::pin(async move {
                drop(tunnel);
                Err(OutboundError::Unsupported(
                    "connect_preconnected".to_string(),
                ))
            }),
        }
    }

    fn open_udp<'a>(&'a self, target: Target) -> OpenUdpFuture<'a> {
        match self {
            Self::Vless(outbound) => outbound.open_udp(target),
            Self::Vmess(outbound) => outbound.open_udp(target),
            Self::Shadowsocks(outbound) => outbound.open_udp(target),
            Self::Trojan(outbound) => outbound.open_udp(target),
            Self::Direct(outbound) => outbound.open_udp(target),
            Self::Tuic(outbound) => outbound.open_udp(target),
            Self::Hysteria2(outbound) => outbound.open_udp(target),
            Self::Mux(outbound) => outbound.open_udp(target),
            Self::Block => Box::pin(async { Err(OutboundError::Blocked) }),
            Self::AnyTls(_) | Self::Naive(_) => {
                Box::pin(async { Err(OutboundError::Unsupported("udp".to_string())) })
            }
        }
    }

    fn udp_endpoint_independent(&self) -> bool {
        match self {
            Self::Shadowsocks(outbound) => outbound.udp_endpoint_independent(),
            Self::Tuic(outbound) => outbound.udp_endpoint_independent(),
            Self::Hysteria2(outbound) => outbound.udp_endpoint_independent(),
            _ => false,
        }
    }

    fn rebind(&self) -> super::RebindStats {
        match self {
            Self::Vless(outbound) => outbound.rebind(),
            Self::Hysteria2(outbound) => outbound.rebind(),
            Self::Tuic(outbound) => outbound.rebind(),
            Self::Mux(outbound) => outbound.rebind(),
            _ => super::RebindStats::default(),
        }
    }
}

/// Maps the configuration TLS model onto transport client options.
///
/// `allow_insecure` and `fingerprint` are not applied: certificate
/// verification stays on in this build (the parser already warns about
/// `allowInsecure`), and uTLS fingerprints need the ClientHello layer.
fn tls_options(options: &TlsOptions, endpoint: &Endpoint) -> TlsClientOptions {
    let configured = options
        .server_name
        .clone()
        .filter(|name| !name.trim().is_empty());
    let server_name = configured.or_else(|| {
        // The endpoint host names the certificate: a domain directly, an IP
        // through its IP SAN (rustls sends no SNI for an IP). Never invent a
        // different domain for an IP endpoint.
        if endpoint.host.parse::<IpAddr>().is_ok() {
            log::warn!(
                "TLS to IP {} without serverName: the IP is used as the certificate name and no SNI is sent",
                endpoint.host
            );
        }
        Some(endpoint.host.clone())
    });
    TlsClientOptions {
        server_name,
        alpn: options.alpn.clone(),
        min_version: match options.min_version {
            ConfigTlsVersion::Tls12 => TlsVersion::Tls12,
            ConfigTlsVersion::Tls13 => TlsVersion::Tls13,
        },
        ..TlsClientOptions::default()
    }
}

/// Maps the configuration REALITY model onto transport client options.
///
/// `serverName` is what the REALITY server authenticates in the ClientHello
/// SNI. Xray falls back to the endpoint address when the field is absent, and
/// so do we: an endpoint host name is used directly, and an IP endpoint is
/// passed as-is (rustls sends no SNI for an IP, which is exactly what Go/Xray
/// does too).
fn reality_options(
    options: &RealityOptions,
    endpoint: &Endpoint,
) -> Result<RealityClientOptions, OutboundError> {
    let server_name = options
        .server_name
        .clone()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| endpoint.host.clone());
    Ok(RealityClientOptions {
        server_name,
        public_key: options.public_key,
        short_id: options.short_id.clone(),
        fingerprint: options.fingerprint.clone(),
        spider_x: options.spider_x.clone(),
        mldsa65_verify: options.mldsa65_verify.clone(),
        max_time: None,
        reality_timeout: options.reality_timeout,
    })
}

/// Maps the configuration ShadowTLS model onto the core options.
///
/// The camouflage SNI is required: an IP endpoint cannot be used as a TLS
/// server name.
fn shadowtls_options(
    options: &svwin_proto::config::ShadowTlsOptions,
    endpoint: &Endpoint,
) -> Result<ShadowTlsOptions, OutboundError> {
    let sni = options
        .server_name
        .clone()
        .filter(|name| !name.is_empty())
        .or_else(|| {
            endpoint
                .host
                .parse::<IpAddr>()
                .is_err()
                .then(|| endpoint.host.clone())
        })
        .ok_or_else(|| {
            OutboundError::Unsupported(
                "shadowtls requires shadowtlsSettings.serverName".to_string(),
            )
        })?;
    if options.version != 3 {
        return Err(OutboundError::Unsupported(format!(
            "shadowtls version {}",
            options.version
        )));
    }
    Ok(ShadowTlsOptions {
        sni,
        password: options.password.clone(),
        version: options.version,
    })
}

/// Builds the shared VLESS Encryption instance from the parsed T150 config.
///
/// One instance per outbound: it owns the 0-RTT ticket cache, so every
/// connection of this server must reuse it. The instance is persistent
/// (T192): its ticket is kept in the user ticket store, bound to these
/// encryption keys and to the endpoint host, so the first dial after a
/// restart replays 0-RTT instead of paying a full 1-RTT handshake.
fn build_encryption(
    encryption: &svwin_proto::config::VlessEncryption,
    endpoint: &svwin_proto::config::Endpoint,
) -> Result<std::sync::Arc<ClientInstance>, OutboundError> {
    let config = EncryptionConfig::from_proto(encryption)?;
    Ok(std::sync::Arc::new(
        ClientInstance::new_persistent_for_server(config, Some(endpoint.host.as_str()))?,
    ))
}

fn transport_name(kind: &TransportKind) -> &'static str {
    match kind {
        TransportKind::Tcp => "tcp",
        TransportKind::Ws(_) => "ws",
        TransportKind::Grpc(_) => "grpc",
        TransportKind::HttpUpgrade(_) => "http",
        TransportKind::Xhttp(_) => "xhttp",
        TransportKind::Mkcp(_) => "mkcp",
    }
}

fn protocol_name(config: &OutboundConfig) -> &'static str {
    match config {
        OutboundConfig::Vless { .. } => "vless",
        OutboundConfig::Vmess { .. } => "vmess",
        OutboundConfig::Shadowsocks { .. } => "shadowsocks",
        OutboundConfig::Trojan { .. } => "trojan",
        OutboundConfig::AnyTls { .. } => "anytls",
        OutboundConfig::Naive { .. } => "naive",
        OutboundConfig::Tuic { .. } => "tuic",
        OutboundConfig::WireGuard { .. } => "wireguard",
        OutboundConfig::Direct => "direct",
        OutboundConfig::Block => "block",
    }
}

#[cfg(test)]
mod tests;
