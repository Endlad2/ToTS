//! Shared worker-to-allocation policy for TURN relays.
//!
//! A TURN credential is a *relay-side* resource: the allocation limit lives on
//! the relay, not on the client. Every worker must still own an independent
//! allocation, socket and ToTS session, but a credential (or the provider
//! assignment that produced it) is shared by a bounded cohort of workers.
//!
//! The cohort size is not a global constant. A self-hosted coturn documents 27
//! simultaneous allocations per user, while a provider-issued assignment was
//! measured at 20 (the relay answers `486 Allocation Quota Reached` beyond
//! that). The limit therefore travels with the bootstrap in
//! [`ProviderBootstrap::workers_per_credential`], so the same worker layout
//! serves every TURN source without hard-coding one provider's quota.

use crate::{
    providers::{ProviderBootstrap, DEFAULT_WORKERS_PER_CREDENTIAL},
    transport::turn::{TurnCredentials, TurnUdpPath},
    Error, Result,
};
use std::net::SocketAddr;

/// Workers that may share one credential for a bootstrap that does not publish
/// its own quota.
pub const WORKERS_PER_CREDENTIAL: usize = DEFAULT_WORKERS_PER_CREDENTIAL;

/// Worker slots a credential set can serve.
pub fn capacity(credentials: usize, per_credential: usize) -> usize {
    credentials.saturating_mul(per_credential.max(1))
}

/// Worker slots the bootstrap's credential set can serve.
pub fn capacity_of(bootstrap: &ProviderBootstrap) -> usize {
    capacity(bootstrap.turn.len(), bootstrap.workers_per_credential)
}

/// Credential that owns `worker`'s cohort.
pub fn credential_for_worker(
    bootstrap: &ProviderBootstrap,
    worker: usize,
) -> Result<&TurnCredentials> {
    let per_credential = bootstrap.workers_per_credential.max(1);
    bootstrap
        .turn
        .get(worker / per_credential)
        .ok_or_else(|| {
            Error::Config(format!(
                "worker {worker} exceeds the provisioned TURN capacity of {} credentials ({per_credential} workers each)",
                bootstrap.turn.len()
            ))
        })
}

/// Open `worker`'s own allocation through the credential that owns its cohort.
///
/// The scheme comes from the credential: provider assignments are usually plain
/// `turn:`, a private relay is `turns:`.
pub async fn connect_worker(
    bootstrap: &ProviderBootstrap,
    worker: usize,
    peer: SocketAddr,
) -> Result<TurnUdpPath> {
    TurnUdpPath::connect_issued(credential_for_worker(bootstrap, worker)?, peer).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bootstrap(credentials: usize, per_credential: usize) -> ProviderBootstrap {
        ProviderBootstrap {
            turn: (0..credentials)
                .map(|index| TurnCredentials {
                    urls: vec![format!("turns:relay-{index}.example.test:5349?transport=udp")],
                    username: format!("slot-{index}"),
                    password: "fixture-only".into(),
                    ca_pem: None,
                })
                .collect(),
            workers_per_credential: per_credential,
            ..ProviderBootstrap::default()
        }
    }

    #[test]
    fn two_credentials_cover_exactly_two_cohorts() {
        let bootstrap = bootstrap(2, 27);
        assert_eq!(capacity_of(&bootstrap), 54);
        for index in 0..27 {
            assert_eq!(
                credential_for_worker(&bootstrap, index).unwrap().username,
                "slot-0"
            );
        }
        for index in 27..54 {
            assert_eq!(
                credential_for_worker(&bootstrap, index).unwrap().username,
                "slot-1"
            );
        }
        assert!(credential_for_worker(&bootstrap, 54).is_err());
    }

    #[test]
    fn the_cohort_size_comes_from_the_bootstrap() {
        // A provider-issued assignment was measured at 20 allocations per
        // credential; the same credential set must not advertise 27.
        let bootstrap = bootstrap(1, 20);
        assert_eq!(capacity_of(&bootstrap), 20);
        assert!(credential_for_worker(&bootstrap, 19).is_ok());
        assert!(credential_for_worker(&bootstrap, 20).is_err());
    }

    #[test]
    fn empty_credential_sets_have_no_capacity() {
        assert_eq!(capacity(0, 27), 0);
        assert_eq!(capacity_of(&ProviderBootstrap::default()), 0);
        assert!(credential_for_worker(&ProviderBootstrap::default(), 0).is_err());
    }
}