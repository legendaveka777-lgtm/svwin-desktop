//! Outbound registry and flow router (design §6.1).
//!
//! [`OutboundSet`] builds every configured outbound once and indexes it by its
//! routing tag. [`Router`] pairs that set with a [`RoutingTable`] compiled from
//! `routing.rules`, so a session can turn a [`FlowMeta`] into the outbound that
//! should carry the connection.
//!
//! The default route is the first outbound of the config that builds: it is
//! used when no rule matches. Outbounds the factory refuses are skipped with a
//! warning; a rule that named a skipped tag is rewritten to `direct`, while a
//! rule naming a tag that never existed is still rejected at build time.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;

use ipnet::IpNet;
use svwin_proto::config::{OutboundConfig, PreconnectMode, RoutingConfig, RoutingRuleConfig};
use svwin_transport::pacing::PacingMode;
use thiserror::Error;

use crate::outbound::{
    BuiltOutbound, DirectOutbound, Outbound, OutboundError, OutboundFactory, SharedProtector,
};
use crate::routing::{
    DomainRule, DomainStrategy, FlowMeta, GeoData, GeoError, GeoPreloadHandle, GeoStats, IpRule,
    Network, RegexRule, RoutingTable, Rule, protocol_name_matches,
};

/// Protocol names the sniffers of this build can report. Used only for the
/// compile-time warning; matching itself is done by [`protocol_name_matches`].
const SNIFFED_PROTOCOL_NAMES: [&str; 6] =
    ["http1", "http2", "tls", "quic", "bittorrent", "fakedns"];

/// Errors raised while building an [`OutboundSet`].
#[derive(Debug, Error)]
pub enum OutboundSetError {
    /// The config lists no outbound, so no flow can be routed.
    #[error("config has no outbounds")]
    Empty,
    /// Every configured outbound was skipped while building.
    #[error("no working servers in the configuration ({skipped} skipped): first reason: {first}")]
    NoWorkingOutbounds {
        /// Number of outbounds that were skipped.
        skipped: usize,
        /// Tag and reason of the first skipped outbound.
        first: String,
    },
    /// Two outbounds resolve to the same routing tag.
    #[error("duplicate outbound tag {0:?}")]
    DuplicateTag(String),
    /// The outbound kind is known but cannot be built yet.
    #[error("outbound {tag:?}: {source}")]
    Outbound {
        /// Tag the failing outbound was registered under.
        tag: String,
        /// Underlying factory error.
        #[source]
        source: OutboundError,
    },
}

/// Errors raised while building a [`Router`].
#[derive(Debug, Error)]
pub enum RouterError {
    /// The outbound registry is invalid.
    #[error(transparent)]
    Outbounds(#[from] OutboundSetError),
    /// A routing rule uses a matcher the MVP does not understand.
    #[error("routing.rules[{rule}]: {message}")]
    Rule {
        /// Index of the rule in `routing.rules`.
        rule: usize,
        /// What is wrong with it.
        message: String,
    },
    /// A routing rule points at a tag no outbound defines.
    #[error("routing.rules[{rule}]: outbound tag {tag:?} is not defined")]
    UnknownOutbound {
        /// Index of the rule in `routing.rules`.
        rule: usize,
        /// The dangling tag.
        tag: String,
    },
    /// The geo data files could not be loaded or a category is missing.
    #[error("geo data: {0}")]
    Geo(#[from] GeoError),
}

/// One configured outbound the factory refused while assembling a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedOutbound {
    /// Routing tag the outbound would have been registered under.
    pub tag: String,
    /// Why the outbound could not be built.
    pub reason: String,
}

impl fmt::Display for SkippedOutbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.tag, self.reason)
    }
}

/// Result of the tolerant assembly: the usable outbounds and the skipped ones.
#[derive(Debug)]
pub struct OutboundSetBuild {
    /// Outbounds that were built successfully.
    pub set: OutboundSet,
    /// Outbounds that were skipped, in configuration order.
    pub skipped: Vec<SkippedOutbound>,
}

/// Routing tag an outbound is registered under: its own, or a stable
/// positional name when it has none.
fn outbound_tag(config: &OutboundConfig, index: usize) -> String {
    match config.tag() {
        "" => format!("outbound-{index}"),
        tag => tag.to_string(),
    }
}

/// Outbounds indexed by routing tag, with the default route.
///
/// The default tag is the first outbound inserted; configs are inserted in
/// declaration order, so it is the first configured outbound that builds.
#[derive(Default)]
pub struct OutboundSet {
    entries: HashMap<String, Arc<dyn Outbound>>,
    default_tag: String,
}

impl fmt::Debug for OutboundSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundSet")
            .field("default_tag", &self.default_tag)
            .field("tags", &self.entries.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl OutboundSet {
    /// Builds every outbound of `configs`, protecting their sockets with
    /// `protector`.
    ///
    /// Tags come from [`OutboundConfig::tag`]; an outbound without a tag is
    /// registered as `outbound-{index}`. Duplicate tags are errors instead of
    /// silently merging routes.
    ///
    /// This is the tolerant assembly: an outbound the factory refuses (an
    /// unsupported protocol, an impossible transport, ...) is logged and
    /// skipped so one broken subscription entry cannot hide the
    /// rest. [`Self::from_configs_strict`] keeps the fail-fast behaviour.
    ///
    /// # Errors
    ///
    /// [`OutboundSetError::Empty`] for an empty list,
    /// [`OutboundSetError::NoWorkingOutbounds`] when every entry was skipped,
    /// [`OutboundSetError::DuplicateTag`] when two outbounds share a tag.
    pub fn from_configs(
        configs: &[OutboundConfig],
        protector: SharedProtector,
    ) -> Result<Self, OutboundSetError> {
        Self::from_configs_with_report(configs, protector).map(|build| build.set)
    }

    /// Builds `configs` and returns both the usable outbounds and the skipped
    /// ones with their reasons.
    ///
    /// # Errors
    ///
    /// The same as [`Self::from_configs`].
    pub fn from_configs_with_report(
        configs: &[OutboundConfig],
        protector: SharedProtector,
    ) -> Result<OutboundSetBuild, OutboundSetError> {
        Self::from_configs_with_pacing_report(configs, protector, PacingMode::Auto)
    }

    /// Like [`Self::from_configs_with_report`], with an explicit pacing policy.
    ///
    /// # Errors
    ///
    /// The same as [`Self::from_configs`].
    pub fn from_configs_with_pacing_report(
        configs: &[OutboundConfig],
        protector: SharedProtector,
        pacing: PacingMode,
    ) -> Result<OutboundSetBuild, OutboundSetError> {
        Self::from_configs_with_pacing_preconnect_report(
            configs,
            protector,
            pacing,
            PreconnectMode::Auto,
        )
    }

    /// Like [`Self::from_configs_with_pacing_report`], with a global
    /// preconnect override for the built outbounds (T211).
    ///
    /// # Errors
    ///
    /// The same as [`Self::from_configs`].
    pub fn from_configs_with_pacing_preconnect_report(
        configs: &[OutboundConfig],
        protector: SharedProtector,
        pacing: PacingMode,
        preconnect: PreconnectMode,
    ) -> Result<OutboundSetBuild, OutboundSetError> {
        let factory = OutboundFactory::new(protector)
            .with_pacing(pacing)
            .with_preconnect_mode(preconnect);
        let mut set = Self::default();
        let mut skipped = Vec::new();
        for (index, config) in configs.iter().enumerate() {
            let tag = outbound_tag(config, index);
            match factory.build(config) {
                Ok(outbound) => set.insert(tag, Arc::new(outbound))?,
                Err(source) => {
                    log::warn!("outbound {tag:?} skipped: {source}");
                    skipped.push(SkippedOutbound {
                        tag,
                        reason: source.to_string(),
                    });
                }
            }
        }
        if set.entries.is_empty() {
            return match skipped.first() {
                Some(first) => Err(OutboundSetError::NoWorkingOutbounds {
                    skipped: skipped.len(),
                    first: first.to_string(),
                }),
                None => Err(OutboundSetError::Empty),
            };
        }
        if skipped.is_empty() {
            log::info!("outbounds: {} ready", set.entries.len());
        } else {
            log::warn!(
                "outbounds: {} ready, {} skipped",
                set.entries.len(),
                skipped.len()
            );
        }
        Ok(OutboundSetBuild { set, skipped })
    }

    /// Builds every outbound of `configs`, failing on the first one the
    /// factory refuses.
    ///
    /// # Errors
    ///
    /// [`OutboundSetError::Empty`] for an empty list,
    /// [`OutboundSetError::DuplicateTag`] when two outbounds share a tag and
    /// [`OutboundSetError::Outbound`] when a connector cannot be built.
    pub fn from_configs_strict(
        configs: &[OutboundConfig],
        protector: SharedProtector,
    ) -> Result<Self, OutboundSetError> {
        Self::from_configs_with_pacing(configs, protector, PacingMode::Auto)
    }

    /// Like [`Self::from_configs_strict`], with an explicit pacing policy.
    ///
    /// # Errors
    ///
    /// The same as [`Self::from_configs_strict`].
    pub fn from_configs_with_pacing_strict(
        configs: &[OutboundConfig],
        protector: SharedProtector,
        pacing: PacingMode,
    ) -> Result<Self, OutboundSetError> {
        Self::from_configs_with_pacing_preconnect_strict(
            configs,
            protector,
            pacing,
            PreconnectMode::Auto,
        )
    }

    /// Like [`Self::from_configs_with_pacing_strict`], with a global
    /// preconnect override for the built outbounds (T211).
    ///
    /// # Errors
    ///
    /// The same as [`Self::from_configs_strict`].
    pub fn from_configs_with_pacing_preconnect_strict(
        configs: &[OutboundConfig],
        protector: SharedProtector,
        pacing: PacingMode,
        preconnect: PreconnectMode,
    ) -> Result<Self, OutboundSetError> {
        let factory = OutboundFactory::new(protector)
            .with_pacing(pacing)
            .with_preconnect_mode(preconnect);
        let mut set = Self::default();
        for (index, config) in configs.iter().enumerate() {
            let tag = outbound_tag(config, index);
            let outbound = factory
                .build(config)
                .map_err(|source| OutboundSetError::Outbound {
                    tag: tag.clone(),
                    source,
                })?;
            set.insert(tag, Arc::new(outbound))?;
        }
        if set.entries.is_empty() {
            return Err(OutboundSetError::Empty);
        }
        Ok(set)
    }

    /// Like [`Self::from_configs`], with an explicit pacing policy for the
    /// send paths of the built outbounds.
    pub fn from_configs_with_pacing(
        configs: &[OutboundConfig],
        protector: SharedProtector,
        pacing: PacingMode,
    ) -> Result<Self, OutboundSetError> {
        Self::from_configs_with_pacing_preconnect_strict(
            configs,
            protector,
            pacing,
            PreconnectMode::Auto,
        )
    }

    /// Like [`Self::from_configs_with_pacing`], with a global preconnect
    /// override for the built outbounds (T211).
    ///
    /// # Errors
    ///
    /// The same as [`Self::from_configs_strict`].
    pub fn from_configs_with_pacing_preconnect(
        configs: &[OutboundConfig],
        protector: SharedProtector,
        pacing: PacingMode,
        preconnect: PreconnectMode,
    ) -> Result<Self, OutboundSetError> {
        let factory = OutboundFactory::new(protector)
            .with_pacing(pacing)
            .with_preconnect_mode(preconnect);
        let mut set = Self::default();
        for (index, config) in configs.iter().enumerate() {
            let tag = outbound_tag(config, index);
            let outbound = factory
                .build(config)
                .map_err(|source| OutboundSetError::Outbound {
                    tag: tag.clone(),
                    source,
                })?;
            set.insert(tag, Arc::new(outbound))?;
        }
        if set.entries.is_empty() {
            return Err(OutboundSetError::Empty);
        }
        Ok(set)
    }

    /// Registers `outbound` under `tag`.
    ///
    /// The first successful insert defines the default route.
    ///
    /// # Errors
    ///
    /// Returns [`OutboundSetError::DuplicateTag`] when the tag is taken.
    pub fn insert(
        &mut self,
        tag: impl Into<String>,
        outbound: Arc<dyn Outbound>,
    ) -> Result<(), OutboundSetError> {
        let tag = tag.into();
        if self.entries.contains_key(&tag) {
            return Err(OutboundSetError::DuplicateTag(tag));
        }
        if self.entries.is_empty() {
            self.default_tag.clone_from(&tag);
        }
        self.entries.insert(tag, outbound);
        Ok(())
    }

    /// Tag of the default route.
    pub fn default_tag(&self) -> &str {
        &self.default_tag
    }

    /// Outbound registered under `tag`.
    pub fn get(&self, tag: &str) -> Option<Arc<dyn Outbound>> {
        self.entries.get(tag).cloned()
    }

    /// Replaces the outbound registered under `tag`.
    ///
    /// Returns the previous outbound, or `None` (and changes nothing) when the
    /// tag is unknown. Lets an embedder put a wrapper (health tracking,
    /// metrics) in front of an outbound without rebuilding the routing table.
    pub fn replace(&mut self, tag: &str, outbound: Arc<dyn Outbound>) -> Option<Arc<dyn Outbound>> {
        if !self.entries.contains_key(tag) {
            return None;
        }
        self.entries.insert(tag.to_owned(), outbound)
    }

    /// The default outbound, or a blocking one when the set is empty.
    ///
    /// An empty set is only reachable through [`OutboundSet::default`]: every
    /// built set has at least one entry, so this is a defensive fail-closed
    /// branch, not a normal path.
    fn default_outbound(&self) -> Arc<dyn Outbound> {
        self.entries
            .get(&self.default_tag)
            .or_else(|| self.entries.values().next())
            .cloned()
            .unwrap_or_else(|| Arc::new(crate::outbound::BuiltOutbound::Block))
    }
}

/// How [`Router::build`] treats unbuildable outbounds and geo data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuildKind {
    /// Skip outbounds that cannot be built; geo preload is eager.
    Tolerant,
    /// Fail on the first outbound that cannot be built.
    Strict,
    /// Tolerant, with the geo preload deferred to a background thread (T228).
    DeferredGeo,
}

/// Selects an outbound for every flow of a session.
pub struct Router {
    outbounds: OutboundSet,
    table: RoutingTable,
    strategy: DomainStrategy,
}

impl fmt::Debug for Router {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Router")
            .field("outbounds", &self.outbounds)
            .field("table", &self.table)
            .finish()
    }
}

impl Router {
    /// Builds the outbound set and compiles `routing.rules` into a table.
    ///
    /// Outbounds that cannot be built are skipped (see
    /// [`OutboundSet::from_configs`]); a rule that named a skipped tag is
    /// rewritten to `direct` with a warning.
    ///
    /// # Errors
    ///
    /// Returns [`RouterError::Outbounds`] for an invalid outbound list,
    /// [`RouterError::Rule`] for an unsupported matcher and
    /// [`RouterError::UnknownOutbound`] when a rule references a tag that was
    /// never defined.
    pub fn new(
        configs: &[OutboundConfig],
        routing: &RoutingConfig,
        protector: SharedProtector,
    ) -> Result<Self, RouterError> {
        Self::new_with_geo(configs, routing, protector, None)
    }

    /// Like [`Router::new`], but fails on the first outbound that cannot be
    /// built instead of skipping it.
    ///
    /// # Errors
    ///
    /// The same as [`Router::new`], with [`RouterError::Outbounds`] carrying
    /// the first build error.
    pub fn new_strict(
        configs: &[OutboundConfig],
        routing: &RoutingConfig,
        protector: SharedProtector,
    ) -> Result<Self, RouterError> {
        Self::build(
            configs,
            routing,
            protector,
            None,
            PacingMode::Auto,
            PreconnectMode::Auto,
            BuildKind::Strict,
        )
        .map(|(router, _)| router)
    }

    /// Like [`Router::new_strict`], with a global preconnect override for
    /// the built outbounds (T211).
    ///
    /// # Errors
    ///
    /// The same as [`Router::new_strict`].
    pub fn new_strict_with_preconnect(
        configs: &[OutboundConfig],
        routing: &RoutingConfig,
        protector: SharedProtector,
        preconnect: PreconnectMode,
    ) -> Result<Self, RouterError> {
        Self::build(
            configs,
            routing,
            protector,
            None,
            PacingMode::Auto,
            preconnect,
            BuildKind::Strict,
        )
        .map(|(router, _)| router)
    }

    /// Like [`Router::new`], with GeoIP/GeoSite data for `geoip:`/`geosite:`
    /// matchers.
    pub fn new_with_geo(
        configs: &[OutboundConfig],
        routing: &RoutingConfig,
        protector: SharedProtector,
        geo: Option<GeoData>,
    ) -> Result<Self, RouterError> {
        Self::build(
            configs,
            routing,
            protector,
            geo,
            PacingMode::Auto,
            PreconnectMode::Auto,
            BuildKind::Tolerant,
        )
        .map(|(router, _)| router)
    }

    /// Like [`Router::new_with_geo`], with an explicit pacing policy for the
    /// send paths of the outbounds.
    pub fn new_with_pacing(
        configs: &[OutboundConfig],
        routing: &RoutingConfig,
        protector: SharedProtector,
        geo: Option<GeoData>,
        pacing: PacingMode,
    ) -> Result<Self, RouterError> {
        Self::build(
            configs,
            routing,
            protector,
            geo,
            pacing,
            PreconnectMode::Auto,
            BuildKind::Tolerant,
        )
        .map(|(router, _)| router)
    }

    /// Like [`Router::new_with_pacing`], with a global preconnect override
    /// for the built outbounds (T211).
    ///
    /// # Errors
    ///
    /// The same as [`Router::new_with_pacing`].
    pub fn new_with_pacing_and_preconnect(
        configs: &[OutboundConfig],
        routing: &RoutingConfig,
        protector: SharedProtector,
        geo: Option<GeoData>,
        pacing: PacingMode,
        preconnect: PreconnectMode,
    ) -> Result<Self, RouterError> {
        Self::build(
            configs,
            routing,
            protector,
            geo,
            pacing,
            preconnect,
            BuildKind::Tolerant,
        )
        .map(|(router, _)| router)
    }

    /// Like [`Router::new_with_pacing_and_preconnect`], but the geo categories
    /// the rules name preload on a background thread instead of blocking the
    /// build (T228): the returned [`GeoPreloadHandle`] is `Some` when geo data
    /// was given, `None` otherwise.
    ///
    /// While the preload runs, a lookup for a category that has not landed
    /// decodes it on demand; a category whose body fails to decode is
    /// reported through the handle's outcome (and logged) instead of
    /// failing the build.
    ///
    /// # Errors
    ///
    /// The same as [`Router::new_with_pacing_and_preconnect`], including geo
    /// validation: a missing file or an unknown category still fails the
    /// build (checked against the file index, without decoding).
    pub fn new_with_pacing_and_preconnect_deferred_geo(
        configs: &[OutboundConfig],
        routing: &RoutingConfig,
        protector: SharedProtector,
        geo: Option<GeoData>,
        pacing: PacingMode,
        preconnect: PreconnectMode,
    ) -> Result<(Self, Option<GeoPreloadHandle>), RouterError> {
        Self::build(
            configs,
            routing,
            protector,
            geo,
            pacing,
            preconnect,
            BuildKind::DeferredGeo,
        )
    }

    /// Like [`Router::new_with_geo`], but fails on the first outbound that
    /// cannot be built.
    pub fn new_with_geo_strict(
        configs: &[OutboundConfig],
        routing: &RoutingConfig,
        protector: SharedProtector,
        geo: Option<GeoData>,
    ) -> Result<Self, RouterError> {
        Self::build(
            configs,
            routing,
            protector,
            geo,
            PacingMode::Auto,
            PreconnectMode::Auto,
            BuildKind::Strict,
        )
        .map(|(router, _)| router)
    }

    fn build(
        configs: &[OutboundConfig],
        routing: &RoutingConfig,
        protector: SharedProtector,
        geo: Option<GeoData>,
        pacing: PacingMode,
        preconnect: PreconnectMode,
        kind: BuildKind,
    ) -> Result<(Self, Option<GeoPreloadHandle>), RouterError> {
        let direct_protector = protector.clone();
        let (mut outbounds, skipped) = if kind == BuildKind::Strict {
            (
                OutboundSet::from_configs_with_pacing_preconnect_strict(
                    configs, protector, pacing, preconnect,
                )?,
                Vec::new(),
            )
        } else {
            let build = OutboundSet::from_configs_with_pacing_preconnect_report(
                configs, protector, pacing, preconnect,
            )?;
            (build.set, build.skipped)
        };
        let mut rules = Vec::new();
        for (index, config) in routing.rules.iter().enumerate() {
            let mut config = config.clone();
            if outbounds.get(&config.outbound_tag).is_none() {
                let Some(skipped) = skipped
                    .iter()
                    .find(|skipped| skipped.tag == config.outbound_tag)
                else {
                    return Err(RouterError::UnknownOutbound {
                        rule: index,
                        tag: config.outbound_tag.clone(),
                    });
                };
                log::warn!(
                    "routing.rules[{index}]: outbound {:?} was skipped ({}); rule rewritten to \"direct\"",
                    config.outbound_tag,
                    skipped.reason
                );
                if outbounds.get("direct").is_none() {
                    outbounds
                        .insert(
                            "direct",
                            Arc::new(BuiltOutbound::Direct(DirectOutbound::new(
                                direct_protector.clone(),
                            ))),
                        )
                        .expect("a missing \"direct\" tag cannot collide");
                }
                config.outbound_tag = "direct".to_string();
            }
            rules.extend(compile_rule(index, &config)?);
        }
        let geo_codes = |rules: &[Rule]| {
            let collect = |pick: &dyn Fn(&Rule) -> &Vec<String>| {
                let mut codes: Vec<String> = Vec::new();
                for rule in rules {
                    for code in pick(rule) {
                        if !codes.contains(code) {
                            codes.push(code.clone());
                        }
                    }
                }
                codes
            };
            (
                collect(&|rule: &Rule| &rule.geo_ip),
                collect(&|rule: &Rule| &rule.geo_domain),
            )
        };
        let mut geo_handle = None;
        match &geo {
            Some(geo) if kind == BuildKind::DeferredGeo => {
                // T228: validate synchronously against the file index (a
                // typo or a missing file still fails the build, exactly as
                // the eager preload did), then decode the named categories
                // on a background thread so session start does not wait for
                // them. A lookup for a category that has not landed yet
                // decodes it on demand; a category whose *body* does not
                // decode lands in the failed cache instead of failing the
                // build (see `GeoData::preload_deferred`).
                let (ip, site) = geo_codes(&rules);
                geo.validate_categories(&ip, &site)?;
                geo_handle = Some(geo.preload_deferred(ip, site));
            }
            Some(geo) => {
                // Only the categories the rules name are decoded, so a typo
                // or a broken file fails the start instead of silently
                // disabling the rule on the first flow.
                geo.preload(
                    rules
                        .iter()
                        .flat_map(|rule| rule.geo_ip.iter().map(String::as_str)),
                    rules
                        .iter()
                        .flat_map(|rule| rule.geo_domain.iter().map(String::as_str)),
                )?;
            }
            None => {
                if rules
                    .iter()
                    .any(|rule| !rule.geo_ip.is_empty() || !rule.geo_domain.is_empty())
                {
                    log::warn!(
                        "routing uses geoip/geosite rules but no geo data files are configured"
                    );
                }
            }
        }
        let table = RoutingTable::new(rules, outbounds.default_tag(), geo);
        let strategy = DomainStrategy::from_config(routing.domain_strategy.as_deref());
        Ok((
            Self {
                outbounds,
                table,
                strategy,
            },
            geo_handle,
        ))
    }

    /// Pairs an already built outbound set with a routing table (`AsIs`).
    pub fn from_parts(outbounds: OutboundSet, table: RoutingTable) -> Self {
        Self::from_parts_with_strategy(outbounds, table, DomainStrategy::AsIs)
    }

    /// Pairs an outbound set and a table with an explicit domain strategy.
    pub fn from_parts_with_strategy(
        outbounds: OutboundSet,
        table: RoutingTable,
        strategy: DomainStrategy,
    ) -> Self {
        Self {
            outbounds,
            table,
            strategy,
        }
    }

    /// Strategy applied by [`Router::select`].
    pub fn domain_strategy(&self) -> DomainStrategy {
        self.strategy
    }

    /// Tag of the default route.
    pub fn default_tag(&self) -> &str {
        self.outbounds.default_tag()
    }

    /// Category counters of the loaded geo data, `None` without geo data.
    pub fn geo_stats(&self) -> Option<GeoStats> {
        self.table.geo_stats()
    }

    /// Network-change fast path (T225): forwards the rebind to every
    /// distinct outbound of the set and aggregates the counters. The
    /// same `Arc` registered under several tags (or reachable through
    /// the desktop failover wrapper) is rebound exactly once.
    pub fn rebind(&self) -> crate::outbound::RebindStats {
        let mut stats = crate::outbound::RebindStats::default();
        let mut seen = std::collections::HashSet::new();
        for outbound in self.outbounds.entries.values() {
            if seen.insert(Arc::as_ptr(outbound) as *const () as usize) {
                stats.absorb(outbound.rebind());
            }
        }
        stats
    }

    /// Outbound registered under `tag`.
    pub fn outbound(&self, tag: &str) -> Option<Arc<dyn Outbound>> {
        self.outbounds.get(tag)
    }

    /// Replaces the outbound registered under `tag`; `false` when unknown.
    ///
    /// The routing table is untouched: rules that name `tag` keep working and
    /// now reach the replacement.
    pub fn replace_outbound(&mut self, tag: &str, outbound: Arc<dyn Outbound>) -> bool {
        self.outbounds.replace(tag, outbound).is_some()
    }

    /// Picks the outbound for `flow`.
    ///
    /// The first matching rule wins; with no match the default outbound is
    /// returned. A dangling tag can only come from a manually built table, so
    /// it falls back to the default route instead of dropping the flow.
    pub fn select(&self, flow: &FlowMeta) -> Arc<dyn Outbound> {
        self.select_with_ip(flow, flow.dst_ip)
    }

    /// Like [`Router::select`], with `resolved_ip` standing in for a domain
    /// address resolved by the caller when the flow carries none (fake-IP).
    ///
    /// `IpIfNonMatch` first matches with the domain only and retries with an
    /// address; `IpOnDemand` uses the address in the first pass; `AsIs` keeps
    /// the flow as it is.
    pub fn select_with_ip(
        &self,
        flow: &FlowMeta,
        resolved_ip: Option<IpAddr>,
    ) -> Arc<dyn Outbound> {
        // Borrowed parts only: matching through `match_parts` avoids cloning
        // the flow (and its domain String) on every connection.
        let tag = match self.strategy {
            // After a destination override the address is no longer the
            // target: Xray matches IP rules only after resolving the domain
            // (IPIfNonMatch/IPOnDemand), never in AsIs.
            DomainStrategy::AsIs => match flow.domain.as_deref() {
                Some(_) => self
                    .table
                    .match_parts(
                        flow.domain.as_deref(),
                        None,
                        flow.dst_port,
                        flow.network,
                        flow.app_uid,
                        flow.protocol.as_deref(),
                    )
                    .unwrap_or(&self.table.default_tag),
                None => self.table.match_flow(flow),
            },
            DomainStrategy::IpIfNonMatch | DomainStrategy::IpOnDemand => {
                if flow.domain.is_none() {
                    self.table.match_flow(flow)
                } else {
                    let first_ip = if self.strategy == DomainStrategy::IpOnDemand {
                        resolved_ip.or(flow.dst_ip)
                    } else {
                        None
                    };
                    match self.table.match_parts(
                        flow.domain.as_deref(),
                        first_ip,
                        flow.dst_port,
                        flow.network,
                        flow.app_uid,
                        flow.protocol.as_deref(),
                    ) {
                        Some(tag) => tag,
                        None => self
                            .table
                            .match_parts(
                                flow.domain.as_deref(),
                                resolved_ip.or(flow.dst_ip),
                                flow.dst_port,
                                flow.network,
                                flow.app_uid,
                                flow.protocol.as_deref(),
                            )
                            .unwrap_or(&self.table.default_tag),
                    }
                }
            }
        };
        self.outbounds
            .get(tag)
            .unwrap_or_else(|| self.outbounds.default_outbound())
    }

    /// Whether any rule matches on the sniffed application protocol.
    ///
    /// An inbound that has not sniffed yet must do so before routing when
    /// this is true, or a `protocol` rule can never match.
    pub fn uses_protocol(&self) -> bool {
        self.table
            .rules
            .iter()
            .any(|rule| !rule.protocol.is_empty())
    }

    /// Whether resolving `flow`'s domain could change the selected route.
    ///
    /// True only when the strategy needs an address, the flow has a domain but
    /// no address, and no rule matched without one: the caller can then resolve
    /// the name and call [`Router::select_with_ip`].
    pub fn needs_resolution(&self, flow: &FlowMeta) -> bool {
        if flow.domain.is_none() || flow.dst_ip.is_some() {
            return false;
        }
        match self.strategy {
            DomainStrategy::AsIs => false,
            DomainStrategy::IpIfNonMatch | DomainStrategy::IpOnDemand => {
                self.table.match_flow_opt(flow).is_none()
            }
        }
    }
}

/// Expands one config rule into table rules.
///
/// A rule with several port ranges becomes one rule per range: the table's
/// port matcher is a single range, and cloning keeps the declaration order.
fn compile_rule(index: usize, config: &RoutingRuleConfig) -> Result<Vec<Rule>, RouterError> {
    // Xray matches `protocol` against the sniffed application protocol. The
    // rule is kept: a protocol-only rule is a candidate for every flow but
    // `Rule::matches` rejects flows without a protocol, so it can never
    // become a catch-all. Entries the sniffer cannot produce are reported
    // (the rule stays active for the entries it can match).
    let protocol: Vec<String> = config
        .protocol
        .iter()
        .map(|entry| entry.trim().to_ascii_lowercase())
        .filter(|entry| !entry.is_empty())
        .collect();
    for entry in &protocol {
        if !SNIFFED_PROTOCOL_NAMES
            .iter()
            .any(|name| protocol_name_matches(entry, name))
        {
            log::warn!(
                "routing.rules[{index}]: protocol {entry:?} is not detected by this build's sniffer \
                 (known: {SNIFFED_PROTOCOL_NAMES:?}); the rule stays active but cannot match it"
            );
        }
    }
    let mut domain = Vec::new();
    let mut geo_domain = Vec::new();
    for value in &config.domain {
        if let Some(code) = geo_code(value, "geosite") {
            geo_domain.push(code.to_string());
        } else if let Some(rule) = compile_domain(index, value)? {
            domain.push(rule);
        }
    }
    let mut ip = Vec::new();
    let mut geo_ip = Vec::new();
    for value in &config.ip {
        if let Some(code) = geo_code(value, "geoip") {
            geo_ip.push(code.to_string());
        } else if let Some(rule) = compile_ip(index, value)? {
            ip.push(rule);
        }
    }
    let network = compile_network(index, config.network.as_deref())?;
    let ports = compile_ports(index, config.port.as_deref())?;
    let rule = Rule {
        domain,
        ip,
        geo_domain,
        geo_ip,
        protocol,
        port: None,
        network,
        app_uid: None,
        outbound_tag: config.outbound_tag.clone(),
    };
    if ports.is_empty() {
        return Ok(vec![rule]);
    }
    Ok(ports
        .into_iter()
        .map(|port| Rule {
            port: Some(port),
            ..rule.clone()
        })
        .collect())
}

/// `example.com`/`domain:example.com` are suffixes, `full:` is exact,
/// `keyword:` is a substring.
fn compile_domain(index: usize, value: &str) -> Result<Option<DomainRule>, RouterError> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let (kind, pattern) = match value.split_once(':') {
        Some((kind, rest)) if is_domain_prefix(kind) => (Some(kind), rest),
        _ => (None, value),
    };
    if pattern.is_empty() {
        return Ok(None);
    }
    let rule = match kind {
        None | Some("domain") => DomainRule::Suffix(pattern.to_string()),
        Some("full") => DomainRule::Exact(pattern.to_string()),
        Some("keyword") => DomainRule::Keyword(pattern.to_string()),
        Some("regexp") => {
            DomainRule::Regex(RegexRule::new(pattern).map_err(|error| RouterError::Rule {
                rule: index,
                message: format!("invalid regexp matcher {pattern:?}: {error}"),
            })?)
        }
        Some(other) => {
            return Err(RouterError::Rule {
                rule: index,
                message: format!("unsupported domain matcher {other:?}"),
            });
        }
    };
    Ok(Some(rule))
}

/// `prefix:code` when `value` starts with `prefix:`, otherwise `None`.
fn geo_code<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let value = value.trim();
    let (kind, code) = value.split_once(':')?;
    if !kind.eq_ignore_ascii_case(prefix) || code.is_empty() {
        return None;
    }
    Some(code)
}

fn is_domain_prefix(kind: &str) -> bool {
    matches!(
        kind,
        "domain" | "full" | "keyword" | "regexp" | "geosite" | "dotless" | "ext"
    )
}

/// CIDR or a plain address; `geoip:`/`ext:` need data files the MVP has not.
fn compile_ip(index: usize, value: &str) -> Result<Option<IpRule>, RouterError> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if let Ok(cidr) = value.parse::<IpNet>() {
        return Ok(Some(IpRule { cidr, port: None }));
    }
    if let Ok(address) = value.parse::<IpAddr>() {
        let prefix = if address.is_ipv4() { 32 } else { 128 };
        let cidr = IpNet::new(address, prefix).map_err(|error| RouterError::Rule {
            rule: index,
            message: format!("invalid IP matcher {value:?}: {error}"),
        })?;
        return Ok(Some(IpRule { cidr, port: None }));
    }
    Err(RouterError::Rule {
        rule: index,
        message: format!("unsupported IP matcher {value:?}"),
    })
}

/// `tcp`, `udp` or `tcp,udp` (both means no network matcher).
fn compile_network(index: usize, value: Option<&str>) -> Result<Option<Network>, RouterError> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let mut tcp = false;
    let mut udp = false;
    for part in value.split(',') {
        match part.trim() {
            "tcp" => tcp = true,
            "udp" => udp = true,
            other => {
                return Err(RouterError::Rule {
                    rule: index,
                    message: format!("unsupported network {other:?}"),
                });
            }
        }
    }
    Ok(match (tcp, udp) {
        (true, false) => Some(Network::Tcp),
        (false, true) => Some(Network::Udp),
        _ => None,
    })
}

/// Parses `80`, `80,443` and `1000-2000` into inclusive ranges.
fn compile_ports(
    index: usize,
    value: Option<&str>,
) -> Result<Vec<RangeInclusive<u16>>, RouterError> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut ranges = Vec::new();
    for part in value.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let range = match part.split_once('-') {
            Some((start, end)) => compile_port(index, start)?..=compile_port(index, end)?,
            None => {
                let port = compile_port(index, part)?;
                port..=port
            }
        };
        if range.start() > range.end() {
            return Err(RouterError::Rule {
                rule: index,
                message: format!("empty port range {part:?}"),
            });
        }
        ranges.push(range);
    }
    Ok(ranges)
}

fn compile_port(index: usize, value: &str) -> Result<u16, RouterError> {
    value.trim().parse().map_err(|_| RouterError::Rule {
        rule: index,
        message: format!("invalid port {value:?}"),
    })
}

#[cfg(test)]
mod tests;
