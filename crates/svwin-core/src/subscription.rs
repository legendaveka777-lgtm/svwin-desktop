//! Subscription → core configuration pipeline.
//!
//! [`load_subscription`] turns a downloaded subscription body into
//! [`LoadedSubscription`]: typed outbounds with unique tags, the meta
//! parameters from the response headers, and the resolved HWID.
//!
//! Tag policy (design `docs/design/identity-subscriptions.md` §5.8 and
//! `docs/design/protocols.md` §2.4 V2):
//!
//! - an empty tag becomes a stable `sub-<n>` name, where `n` is the 1-based
//!   position of the entry in the subscription;
//! - a duplicate tag is renamed (`tag-2`, `tag-3`, …) and reported in
//!   [`LoadedSubscription::warnings`] instead of failing the whole
//!   subscription: duplicate remarks are provider data, and §5.8 expects the
//!   subscription to import and show its server count. A hard
//!   `ConfigError::DuplicateTag` stays the rule for an explicit `config-v1`
//!   document.
//! - an entry that cannot be converted (a protocol the core does not model
//!   yet, a broken share link) is skipped with a warning; the remaining
//!   servers still load.
//! - warnings produced while parsing the body (Clash entries dropped, …) are
//!   carried into [`LoadedSubscription::warnings`] unchanged.
//!
//! Known limitation: `svwin_proto::config::parse_outbound_value` drops the
//! non-fatal diagnostics it produces (unknown fields, `allowInsecure`), so
//! those never reach [`LoadedSubscription::warnings`]. Capturing them needs a
//! `svwin-proto` API change.

use std::collections::{HashMap, HashSet};

use svwin_identity::{Hwid, IdentityConfig, IdentityError};
use svwin_proto::config::OutboundConfig;
use svwin_subscription::{
    ConvertError, MetaParams, SubscriptionError, item_to_outbound, parse_subscription,
    provider_stub_message,
};

/// One outbound together with the provider's display name.
///
/// The name travels with the outbound instead of being looked up by position:
/// entries that fail to convert are skipped, so an outbound's index in
/// [`LoadedSubscription::outbounds`] is not the index of its source entry.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedOutbound {
    /// The converted outbound.
    pub outbound: OutboundConfig,
    /// Display name of the source entry (`remarks`/`tag`/`name` or the share
    /// link fragment), when it had one.
    pub name: Option<String>,
    /// 0-based position of the source entry; skipped entries leave gaps.
    pub source_index: usize,
}

/// A subscription loaded into the shapes the core needs.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedSubscription {
    /// Outbounds in subscription order. Every proxy outbound has a unique,
    /// non-empty tag; `Direct`/`Block` carry no tag in the model.
    pub outbounds: Vec<LoadedOutbound>,
    /// Meta parameters from the response headers.
    pub meta: MetaParams,
    /// First document of an Xray playlist payload (a JSON array of config
    /// documents), when the subscription had that shape. Its `dns` and
    /// `routing` sections belong to the default profile.
    pub profile: Option<serde_json::Value>,
    /// Resolved HWID for `X-HWID` headers and JWT claims.
    pub identity: Hwid,
    /// Non-fatal diagnostics collected while loading.
    pub warnings: Vec<String>,
}

/// Errors of the subscription → configuration pipeline.
#[derive(Debug, thiserror::Error)]
pub enum PipelineError {
    /// The body is not a supported subscription payload.
    #[error("subscription: {0}")]
    Subscription(#[source] SubscriptionError),
    /// One entry could not be converted into an outbound.
    ///
    /// [`load_subscription`] does not produce this: unconvertible entries are
    /// skipped with a warning. It stays for callers that convert entries
    /// themselves.
    #[error("outbound conversion: {0}")]
    Convert(#[source] ConvertError),
    /// HWID resolution failed.
    #[error("identity: {0}")]
    Identity(#[source] IdentityError),
    /// The subscription is empty or contains no items.
    #[error("subscription is empty")]
    Empty,
    /// The provider returned a stub entry instead of usable servers
    /// (for example a single entry named «Устройство не поддерживается»
    /// with a non-UUID userinfo). The string carries the stub's own text.
    #[error("{0}")]
    ProviderStub(String),
}

/// Parses a subscription and resolves everything the core needs from it.
///
/// The body may be JSON (raw or base64-wrapped) or a share-link list; headers
/// feed [`MetaParams`]; `identity_config` plus `android_id` resolve the HWID.
///
/// # Errors
///
/// - [`PipelineError::Empty`] for an empty body or a payload with no items;
/// - [`PipelineError::ProviderStub`] for a provider stub payload (no usable
///   servers, only a placeholder entry);
/// - [`PipelineError::Subscription`] for an unrecognized body;
/// - [`PipelineError::Identity`] when the HWID cannot be resolved.
///
/// An entry that cannot be converted is not an error: it is skipped and its
/// reason lands in [`LoadedSubscription::warnings`].
pub fn load_subscription(
    body: &[u8],
    headers: &[(String, String)],
    identity_config: &IdentityConfig,
    android_id: Option<&str>,
) -> Result<LoadedSubscription, PipelineError> {
    let mut subscription = parse_subscription(body, headers).map_err(|error| match error {
        SubscriptionError::Empty | SubscriptionError::NoItems => PipelineError::Empty,
        SubscriptionError::ProviderStub(message) => PipelineError::ProviderStub(message),
        other => PipelineError::Subscription(other),
    })?;
    let identity =
        svwin_identity::resolve(identity_config, android_id).map_err(PipelineError::Identity)?;

    let mut warnings = std::mem::take(&mut subscription.warnings);
    // Convert first, then name: the canonical `direct`/`block` tags belong to
    // the router's control routes, so no proxy may take them - a routing
    // rule for `direct` would otherwise be hijacked by a provider server
    // with that name, and `OutboundSet` would reject the whole subscription
    // when both exist.
    let converted: Vec<_> = subscription.items.iter().map(item_to_outbound).collect();
    let used_tags: HashSet<String> = ["direct", "block"].into_iter().map(str::to_owned).collect();
    let mut deduper = TagDeduper::new(used_tags);
    let mut seen_control = [false; 2];
    let mut outbounds = Vec::with_capacity(subscription.items.len());
    for (index, (item, converted)) in subscription.items.iter().zip(converted).enumerate() {
        match converted {
            // `freedom`/`blackhole` are plumbing, not servers: one of each is
            // enough for a router, and a repeated one would be a duplicate
            // tag. The first occurrence keeps its position.
            Ok(outbound @ (OutboundConfig::Direct | OutboundConfig::Block)) => {
                let slot = usize::from(matches!(&outbound, OutboundConfig::Block));
                let name = if slot == 0 { "direct" } else { "block" };
                if std::mem::replace(&mut seen_control[slot], true) {
                    warnings.push(format!(
                        "outbound {} skipped: duplicate {name} outbound",
                        index + 1
                    ));
                    continue;
                }
                outbounds.push(LoadedOutbound {
                    outbound,
                    name: item.name.clone(),
                    source_index: index,
                });
            }
            Ok(mut outbound) => {
                deduper.assign(
                    &mut outbound,
                    index + 1,
                    item.name.as_deref(),
                    &mut warnings,
                );
                outbounds.push(LoadedOutbound {
                    outbound,
                    name: item.name.clone(),
                    source_index: index,
                });
            }
            // A protocol we do not model yet (or one bad entry) must not hide
            // the rest of the subscription; the reason stays visible.
            Err(error) => warnings.push(format!("outbound {} skipped: {error}", index + 1)),
        }
    }

    // Defense in depth: `parse_subscription` already rejects stub-only
    // payloads, but if every entry failed to convert and all of them are
    // provider stubs, the stub text is the useful error — not an empty
    // outbound list downstream.
    if outbounds.is_empty()
        && let Some(message) = provider_stub_message(&subscription.items)
    {
        return Err(PipelineError::ProviderStub(message));
    }

    Ok(LoadedSubscription {
        outbounds,
        meta: subscription.meta,
        profile: subscription.profile,
        identity,
        warnings,
    })
}

/// Gives every proxy outbound a unique, non-empty tag.
///
/// The provider's display name (share-link fragment or JSON `remarks`/`tag`)
/// is the preferred tag base, so the server list shows `🇩🇪 Германия` instead
/// of `sub-1`. Unnamed entries keep the outbound tag or get `sub-<n>`.
/// `Direct`/`Block` have no tag field in the model and are left alone; they
/// cannot be routed to by tag anyway.
///
/// Duplicates are renamed `base-2`, `base-3`, … Each base remembers the last
/// suffix it tried: every candidate below it was taken when it was stored and
/// names are never freed, so the remembered point is exact and a hostile list
/// of `n` duplicates costs `O(n)` probes instead of the quadratic rescan the
/// naive retry does.
struct TagDeduper {
    used: HashSet<String>,
    next_suffix: HashMap<String, usize>,
}

impl TagDeduper {
    fn new(used: HashSet<String>) -> Self {
        Self {
            used,
            next_suffix: HashMap::new(),
        }
    }

    fn assign(
        &mut self,
        outbound: &mut OutboundConfig,
        position: usize,
        display_name: Option<&str>,
        warnings: &mut Vec<String>,
    ) {
        let Some(original) = outbound_tag(outbound).map(str::to_owned) else {
            return;
        };
        let display = display_name.map(str::trim).filter(|name| !name.is_empty());
        let base = match display {
            Some(name) => name.to_owned(),
            None if original.trim().is_empty() => format!("sub-{position}"),
            None => original.clone(),
        };

        let candidate = self.claim(&base);

        if candidate != base {
            warnings.push(format!("duplicate tag {base:?} renamed to {candidate:?}"));
        }
        if candidate != original {
            set_outbound_tag(outbound, candidate);
        }
    }

    /// First free name of the `base`, `base-2`, `base-3`, … family.
    fn claim(&mut self, base: &str) -> String {
        let mut suffix = self.next_suffix.get(base).copied().unwrap_or(1);
        loop {
            probe_tag();
            let candidate = if suffix <= 1 {
                base.to_owned()
            } else {
                format!("{base}-{suffix}")
            };
            if self.used.insert(candidate.clone()) {
                // Remember the point only once a collision happened: a list
                // of distinct names then costs no extra memory.
                if suffix > 1 {
                    self.next_suffix.insert(base.to_owned(), suffix + 1);
                }
                return candidate;
            }
            suffix += 1;
        }
    }
}

// Counts tag-dedup probes on this thread (tests only), so the linear bound of
// `TagDeduper` is checkable without timing.
#[cfg(test)]
thread_local! {
    static TAG_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(not(test))]
fn probe_tag() {}

#[cfg(test)]
fn probe_tag() {
    TAG_PROBES.with(|probes| probes.set(probes.get() + 1));
}

fn outbound_tag(outbound: &OutboundConfig) -> Option<&str> {
    match outbound {
        OutboundConfig::Vless { base, .. }
        | OutboundConfig::Vmess { base, .. }
        | OutboundConfig::Trojan { base, .. }
        | OutboundConfig::AnyTls { base, .. }
        | OutboundConfig::Naive { base, .. } => Some(&base.tag),
        OutboundConfig::Shadowsocks { tag, .. }
        | OutboundConfig::WireGuard { tag, .. }
        | OutboundConfig::Tuic { tag, .. } => Some(tag),
        OutboundConfig::Direct | OutboundConfig::Block => None,
    }
}

fn set_outbound_tag(outbound: &mut OutboundConfig, tag: String) {
    match outbound {
        OutboundConfig::Vless { base, .. }
        | OutboundConfig::Vmess { base, .. }
        | OutboundConfig::Trojan { base, .. }
        | OutboundConfig::AnyTls { base, .. }
        | OutboundConfig::Naive { base, .. } => base.tag = tag,
        OutboundConfig::Shadowsocks {
            tag: outbound_tag, ..
        }
        | OutboundConfig::WireGuard {
            tag: outbound_tag, ..
        }
        | OutboundConfig::Tuic {
            tag: outbound_tag, ..
        } => *outbound_tag = tag,
        OutboundConfig::Direct | OutboundConfig::Block => {}
    }
}

#[cfg(test)]
mod tests;
