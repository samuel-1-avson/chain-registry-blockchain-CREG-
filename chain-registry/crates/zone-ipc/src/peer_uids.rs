//! Peer-UID policies for zone IPC.
//!
//! Compose gives every zone the same `CREG_ZONE_IPC_TOKEN`, so any zone can
//! derive every HKDF link key. The kernel-attested peer UID (`SO_PEERCRED`)
//! is therefore the real boundary between zones, and these policies make that
//! boundary explicit.
//!
//! - [`PeerUidPolicy`] is read by a server from `CREG_ZONE_IPC_PEER_UIDS`.
//!   It lists, per permitted caller zone, the UIDs that caller may connect
//!   from, and binds the frame's declared sender to the connecting UID before
//!   the HMAC is verified.
//! - [`ServerUidPolicy`] is read by a client from `CREG_ZONE_IPC_SERVER_UIDS`.
//!   It lists, per outbound target zone, the UIDs that may own the listening
//!   socket; the client checks it after `connect` and before writing a frame.
//!
//! Both variables use the same comma-separated format:
//!
//! ```text
//! <zone>=<uid>[|<uid>...][,<zone>=<uid>[|<uid>...]]
//! ```
//!
//! Whitespace around zone names and UIDs is ignored. For example, sandboxd
//! accepts consensusd and the agent runner with
//!
//! ```text
//! CREG_ZONE_IPC_PEER_UIDS=consensus=10002,agent_runner=10004
//! ```
//!
//! and consensusd pins the sandbox server to the documented rollback UIDs
//! with
//!
//! ```text
//! CREG_ZONE_IPC_SERVER_UIDS=sandbox=200000|10003
//! ```
//!
//! An unset or blank variable disables the check (legacy behaviour). A
//! malformed value, a zone outside the compile-time link matrix, UID 0, an
//! empty UID list, a duplicate zone or a UID listed under two zones is a fatal
//! startup error. A UID shared by two zones could declare either zone as its
//! sender, which would undo the sender-to-UID binding between them.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, bail, Context, Result};

use crate::{allowed_inbound_callers, allowed_outbound_targets, ZoneId};

/// Server-side, per-link peer-UID allowlist variable.
///
/// Value format: `<caller_zone>=<uid>[|<uid>...][,...]`, where caller zones
/// come from [`allowed_inbound_callers`]. For example,
/// `consensus=10002,agent_runner=10004`. Unset or blank disables the policy.
pub const ZONE_IPC_PEER_UIDS_ENV: &str = "CREG_ZONE_IPC_PEER_UIDS";

/// Client-side expected server-UID policy variable.
///
/// Value format: `<target_zone>=<uid>[|<uid>...][,...]`, where target zones
/// come from [`allowed_outbound_targets`]. For example,
/// `sandbox=200000|10003`. Unset or blank disables the check.
pub const ZONE_IPC_SERVER_UIDS_ENV: &str = "CREG_ZONE_IPC_SERVER_UIDS";

fn parse_zone(raw: &str) -> Result<ZoneId> {
    match raw {
        "gateway" => Ok(ZoneId::Gateway),
        "consensus" => Ok(ZoneId::Consensus),
        "sandbox" => Ok(ZoneId::Sandbox),
        "agent_runner" => Ok(ZoneId::AgentRunner),
        "operator" => Ok(ZoneId::Operator),
        other => bail!("unknown zone name '{other}' in peer-UID policy"),
    }
}

fn parse_uids(raw: &str, zone: ZoneId) -> Result<BTreeSet<u32>> {
    let mut uids = BTreeSet::new();
    for part in raw.split('|') {
        let part = part.trim();
        if part.is_empty() {
            bail!("empty UID in the peer-UID list for zone '{zone}'");
        }
        let uid: u32 = part
            .parse()
            .with_context(|| format!("invalid UID '{part}' for zone '{zone}'"))?;
        if uid == 0 {
            bail!("UID 0 is not allowed in a peer-UID policy (zone '{zone}')");
        }
        uids.insert(uid);
    }
    if uids.is_empty() {
        bail!("empty UID list for zone '{zone}'");
    }
    Ok(uids)
}

fn parse_entries(
    local_zone: ZoneId,
    raw: &str,
    permitted: &'static [ZoneId],
    relationship: &str,
) -> Result<BTreeMap<ZoneId, BTreeSet<u32>>> {
    let mut entries = BTreeMap::new();
    let mut zone_of_uid: BTreeMap<u32, ZoneId> = BTreeMap::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            bail!("empty entry in the peer-UID policy for zone '{local_zone}'");
        }
        let (zone_raw, uids_raw) = entry
            .split_once('=')
            .ok_or_else(|| anyhow!("missing '=' in peer-UID entry '{entry}'"))?;
        let zone = parse_zone(zone_raw.trim())?;
        if !permitted.contains(&zone) {
            bail!(
                "zone '{zone}' is not a permitted {relationship} for '{local_zone}' in the zone-ipc link matrix"
            );
        }
        if entries.contains_key(&zone) {
            bail!("zone '{zone}' is listed twice in the peer-UID policy");
        }
        let uids = parse_uids(uids_raw, zone)?;
        for uid in &uids {
            // Zones are unique by now, so a previous owner is always another zone.
            if let Some(other) = zone_of_uid.insert(*uid, zone) {
                bail!(
                    "UID {uid} is listed for both '{other}' and '{zone}' in the peer-UID policy \
                     for '{local_zone}'; each {relationship} zone needs its own UID"
                );
            }
        }
        entries.insert(zone, uids);
    }
    if entries.is_empty() {
        bail!("empty peer-UID policy for zone '{local_zone}'");
    }
    Ok(entries)
}

/// Server-side, per-link peer-UID allowlist.
///
/// Maps each caller zone that [`allowed_inbound_callers`] permits to the exact
/// UIDs that caller may connect from. The server also uses it to bind the
/// frame's declared `sender` to the `SO_PEERCRED` UID before MAC verification,
/// so a link key stolen from another zone cannot be used to impersonate it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerUidPolicy {
    local_zone: ZoneId,
    by_caller: BTreeMap<ZoneId, BTreeSet<u32>>,
}

impl PeerUidPolicy {
    /// Parse a [`ZONE_IPC_PEER_UIDS_ENV`] value for `local_zone`.
    ///
    /// Rejects unknown zone names, callers outside
    /// [`allowed_inbound_callers`], UID 0, malformed or empty UID lists,
    /// duplicate caller zones, and a UID listed for more than one caller zone
    /// (that UID could declare either zone as its sender).
    pub fn parse(local_zone: ZoneId, raw: &str) -> Result<Self> {
        Ok(Self {
            local_zone,
            by_caller: parse_entries(
                local_zone,
                raw,
                allowed_inbound_callers(local_zone),
                "caller",
            )?,
        })
    }

    /// Pure constructor from an optional environment value.
    ///
    /// `None` and blank values return `None` (no policy); any other value is
    /// parsed with [`Self::parse`].
    pub fn from_env_value(local_zone: ZoneId, raw: Option<&str>) -> Result<Option<Self>> {
        let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
            return Ok(None);
        };
        Self::parse(local_zone, raw).map(Some)
    }

    /// Read [`ZONE_IPC_PEER_UIDS_ENV`] from the process environment.
    ///
    /// A value that is not valid UTF-8 is a fatal startup error rather than a
    /// silently disabled check.
    pub fn from_env(local_zone: ZoneId) -> Result<Option<Self>> {
        let raw = match std::env::var(ZONE_IPC_PEER_UIDS_ENV) {
            Ok(raw) => Some(raw),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("{ZONE_IPC_PEER_UIDS_ENV} is not valid UTF-8")
            }
        };
        let policy = Self::from_env_value(local_zone, raw.as_deref())?;
        if policy.is_none() {
            // An unset or blank value is a supported, documented mode, but a
            // typo in the variable name would silently land here too. Say so
            // once at startup instead of leaving the boundary invisible.
            tracing::info!(
                zone = %local_zone,
                env = ZONE_IPC_PEER_UIDS_ENV,
                "zone IPC peer-UID allowlist is unset or blank; any declared sender is accepted"
            );
        }
        Ok(policy)
    }

    /// The server zone this policy was parsed for.
    pub fn local_zone(&self) -> ZoneId {
        self.local_zone
    }

    /// Whether any caller zone may connect from `uid`.
    pub fn admits_uid(&self, uid: u32) -> bool {
        self.by_caller.values().any(|uids| uids.contains(&uid))
    }

    /// Whether `sender` is allowed to connect from `uid`.
    pub fn sender_bound_to(&self, sender: ZoneId, uid: u32) -> bool {
        self.by_caller
            .get(&sender)
            .is_some_and(|uids| uids.contains(&uid))
    }

    /// Whether the policy admits any UID other than `own_euid`.
    ///
    /// Only such a policy needs the group-readable `0660` socket mode; a
    /// policy limited to the server's own UID keeps `0600`.
    pub fn admits_foreign_uid(&self, own_euid: u32) -> bool {
        self.by_caller
            .values()
            .any(|uids| uids.iter().any(|uid| *uid != own_euid))
    }
}

/// Client-side expected server-UID policy.
///
/// Maps each outbound target zone that [`allowed_outbound_targets`] permits to
/// the UIDs that may own the target's listening socket. A client checks the
/// connected socket's `SO_PEERCRED` UID against the set before writing any
/// frame, which refuses a socket bound at another zone's path by a compromised
/// zone that holds the shared master token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerUidPolicy {
    local_zone: ZoneId,
    by_target: BTreeMap<ZoneId, BTreeSet<u32>>,
}

impl ServerUidPolicy {
    /// Parse a [`ZONE_IPC_SERVER_UIDS_ENV`] value for the client's own zone.
    ///
    /// Rejects unknown zone names, targets outside
    /// [`allowed_outbound_targets`], UID 0, malformed or empty UID lists,
    /// duplicate target zones, and a UID listed for more than one target zone
    /// (either server could then bind the other's socket and pass the check).
    pub fn parse(local_zone: ZoneId, raw: &str) -> Result<Self> {
        Ok(Self {
            local_zone,
            by_target: parse_entries(
                local_zone,
                raw,
                allowed_outbound_targets(local_zone),
                "target",
            )?,
        })
    }

    /// Pure constructor from an optional environment value.
    ///
    /// `None` and blank values return `None` (no check); any other value is
    /// parsed with [`Self::parse`].
    pub fn from_env_value(local_zone: ZoneId, raw: Option<&str>) -> Result<Option<Self>> {
        let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
            return Ok(None);
        };
        Self::parse(local_zone, raw).map(Some)
    }

    /// Read [`ZONE_IPC_SERVER_UIDS_ENV`] from the process environment.
    ///
    /// A value that is not valid UTF-8 is a fatal startup error rather than a
    /// silently disabled check.
    pub fn from_env(local_zone: ZoneId) -> Result<Option<Self>> {
        let raw = match std::env::var(ZONE_IPC_SERVER_UIDS_ENV) {
            Ok(raw) => Some(raw),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("{ZONE_IPC_SERVER_UIDS_ENV} is not valid UTF-8")
            }
        };
        let policy = Self::from_env_value(local_zone, raw.as_deref())?;
        if policy.is_none() {
            // Unset means "do not pin the server UID" (the single-UID and v1
            // deployments), including when the variable name was mistyped.
            tracing::info!(
                zone = %local_zone,
                env = ZONE_IPC_SERVER_UIDS_ENV,
                "zone IPC server-UID pinning is unset or blank; the listening socket's UID is not checked"
            );
        }
        Ok(policy)
    }

    /// The client zone this policy was parsed for.
    pub fn local_zone(&self) -> ZoneId {
        self.local_zone
    }

    /// Expected server UIDs for `target`, if the policy lists that target.
    pub fn uids_for(&self, target: ZoneId) -> Option<&BTreeSet<u32>> {
        self.by_target.get(&target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_server_and_client_policies() {
        let server =
            PeerUidPolicy::parse(ZoneId::Sandbox, "consensus=10002,agent_runner=10004").unwrap();
        assert!(server.sender_bound_to(ZoneId::Consensus, 10002));
        assert!(server.sender_bound_to(ZoneId::AgentRunner, 10004));
        assert!(!server.sender_bound_to(ZoneId::Consensus, 10004));
        assert!(server.admits_uid(10002));
        assert!(!server.admits_uid(10004 + 1));

        // Tolerate whitespace around zone names, '=' and UID separators.
        let padded = PeerUidPolicy::parse(
            ZoneId::Sandbox,
            " consensus = 10002 , agent_runner = 10004 ",
        )
        .unwrap();
        assert_eq!(padded, server);

        let client = ServerUidPolicy::parse(ZoneId::Consensus, "sandbox=200000|10003").unwrap();
        assert_eq!(
            client.uids_for(ZoneId::Sandbox).unwrap(),
            &BTreeSet::from([200_000, 10_003])
        );
        assert!(client.uids_for(ZoneId::AgentRunner).is_none());
    }

    #[test]
    fn server_policy_rejects_invalid_values() {
        for raw in [
            "gateway=10001",                   // gateway is not an inbound caller of sandbox
            "bogus=10001",                     // unknown zone
            "consensus=0",                     // UID 0
            "consensus=abc",                   // non-numeric
            "consensus=",                      // empty list
            "consensus=10002,consensus=10003", // duplicate zone
            "consensus",                       // missing '='
            "consensus=4294967296",            // out of u32 range
            "consensus=10002,",                // empty entry
        ] {
            assert!(
                PeerUidPolicy::parse(ZoneId::Sandbox, raw).is_err(),
                "{raw} must be rejected"
            );
        }
    }

    #[test]
    fn client_policy_rejects_targets_outside_the_link_matrix() {
        assert!(ServerUidPolicy::parse(ZoneId::Gateway, "sandbox=200000").is_err());
        assert!(ServerUidPolicy::parse(ZoneId::Gateway, "consensus=0").is_err());
        assert!(ServerUidPolicy::parse(ZoneId::Sandbox, "gateway=10001").is_err());
    }

    #[test]
    fn a_uid_listed_under_two_zones_is_rejected() {
        // A UID admitted for two callers could declare either one as its
        // sender, e.g. the agent runner claiming `consensus` to reach a
        // consensus-only sandbox request.
        for raw in [
            "consensus=10002,agent_runner=10002",
            "consensus=10002|10004,agent_runner=10004",
        ] {
            let err = PeerUidPolicy::parse(ZoneId::Sandbox, raw)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("UID") && err.contains("'consensus' and 'agent_runner'"),
                "{raw}: {err}"
            );
        }
        // The same rule protects the client's server pins: one UID for two
        // servers lets either bind the other's socket and pass the check.
        assert!(
            ServerUidPolicy::parse(ZoneId::Consensus, "sandbox=10004,agent_runner=10004").is_err()
        );

        // The shipped v2 compose values, including the documented
        // CREG_SANDBOX_UID=10003 rollback, keep every zone on its own UID.
        PeerUidPolicy::parse(ZoneId::Sandbox, "consensus=10002,agent_runner=10004").unwrap();
        PeerUidPolicy::parse(ZoneId::Consensus, "gateway=10001").unwrap();
        PeerUidPolicy::parse(ZoneId::AgentRunner, "consensus=10002").unwrap();
        ServerUidPolicy::parse(ZoneId::Gateway, "consensus=10002").unwrap();
        for sandbox_uid in ["200000", "10003"] {
            ServerUidPolicy::parse(
                ZoneId::Consensus,
                &format!("sandbox={sandbox_uid},agent_runner=10004"),
            )
            .unwrap();
            ServerUidPolicy::parse(ZoneId::AgentRunner, &format!("sandbox={sandbox_uid}")).unwrap();
        }
    }

    #[test]
    fn unset_and_blank_values_disable_the_checks() {
        assert_eq!(
            PeerUidPolicy::from_env_value(ZoneId::Sandbox, None).unwrap(),
            None
        );
        assert_eq!(
            PeerUidPolicy::from_env_value(ZoneId::Sandbox, Some("   ")).unwrap(),
            None
        );
        assert_eq!(
            ServerUidPolicy::from_env_value(ZoneId::Consensus, None).unwrap(),
            None
        );
        assert_eq!(
            ServerUidPolicy::from_env_value(ZoneId::Consensus, Some("\t\n")).unwrap(),
            None
        );
    }

    #[test]
    fn foreign_uid_detection_drives_the_socket_mode() {
        let own = PeerUidPolicy::parse(ZoneId::Sandbox, "consensus=10002").unwrap();
        assert!(!own.admits_foreign_uid(10002));
        assert!(own.admits_foreign_uid(200_000));
    }
}
