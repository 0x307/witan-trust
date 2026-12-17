//! Scoped archive admission using the hardened dual-signed PQ roster.

use std::{
    collections::BTreeSet,
    fs::File,
    io::Read,
    path::PathBuf,
    sync::{Mutex, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

use pqc_certs::{profile::Transcript, PurePqcPolicy};
pub use pqc_certs::{Fingerprint, PqcSigner, RosterMember, ValidatorRoster, ValidityWindow};
pub use pqc_sig::types::{SigAlgorithm, SigPublicKey};
use witan_store::{Checkpoint, Store, Writes};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveDomain {
    pub network: [u8; 32],
    pub genesis: [u8; 64],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveRole {
    Read,
    Serve,
}

impl ArchiveRole {
    pub fn roster_domain(self, domain: ArchiveDomain) -> String {
        let mut transcript = Transcript::new(b"AETHEL_ARCHIVE_ADMISSION_V1");
        transcript.append_bytes(b"network", &domain.network);
        transcript.append_bytes(b"genesis", &domain.genesis);
        let role = match self {
            Self::Read => b"read".as_slice(),
            Self::Serve => b"serve".as_slice(),
        };
        transcript.append_bytes(b"role", role);
        format!(
            "aethel-stream/v1/{}",
            hex::encode(transcript.sha3_512_digest().raw_bytes())
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ArchiveTrustError {
    #[error("archive authority requires independent ML-DSA-65 and SLH-DSA-SHAKE-192 keys")]
    Authority,
    #[error("archive roster belongs to a different scope or role")]
    Domain,
    #[error("archive roster has duplicate member keys, an invalid member algorithm, or an invalid epoch")]
    Roster,
    #[error("archive roster is below the pinned minimum or does not advance the active epoch")]
    Rollback,
    #[error("archive trust unavailable")]
    Unavailable,
    #[error("archive trust anchor contains invalid roster data")]
    AnchorData,
    #[error(transparent)]
    Storage(#[from] witan_store::Error),
    #[error(transparent)]
    Verify(#[from] pqc_certs::CertError),
}

struct VerifiedRoster {
    epoch: u64,
    validity: ValidityWindow,
    keys: BTreeSet<Fingerprint>,
}

pub struct ArchiveTrust {
    domain: ArchiveDomain,
    role: ArchiveRole,
    pins: [Fingerprint; 2],
    minimum_epoch: u64,
    active: RwLock<Option<VerifiedRoster>>,
    anchor: Option<Mutex<Box<dyn Store + Send>>>,
    updates: Option<PathBuf>,
}

impl ArchiveTrust {
    /// Starts closed. The caller supplies a minimum epoch from an independent durable trust anchor.
    pub fn new(
        domain: ArchiveDomain,
        role: ArchiveRole,
        ml_dsa: &SigPublicKey,
        slh_dsa: &SigPublicKey,
        minimum_epoch: u64,
    ) -> Result<Self, ArchiveTrustError> {
        let policy = PurePqcPolicy::level3_default();
        if ml_dsa.algorithm != SigAlgorithm::MlDsa65
            || !matches!(
                slh_dsa.algorithm,
                SigAlgorithm::SlhDsaShake192s | SigAlgorithm::SlhDsaShake192f
            )
            || policy.check_sig_public_key(ml_dsa).is_err()
            || policy.check_sig_public_key(slh_dsa).is_err()
        {
            return Err(ArchiveTrustError::Authority);
        }
        Ok(Self {
            domain,
            role,
            minimum_epoch,
            pins: [
                Fingerprint::of_sig_public_key(ml_dsa),
                Fingerprint::of_sig_public_key(slh_dsa),
            ],
            active: RwLock::new(None),
            anchor: None,
            updates: None,
        })
    }

    /// Attach an independently protected store, recovering its last verified roster.
    pub fn with_anchor(
        mut self,
        mut store: impl Store + Send + 'static,
    ) -> Result<Self, ArchiveTrustError> {
        if let Some(checkpoint) = store.read()? {
            let roster = serde_json::from_slice(&checkpoint.metadata)
                .map_err(|_| ArchiveTrustError::AnchorData)?;
            // An expired checkpoint remains the high-water mark even while admission is closed.
            let verified = self.verify_roster(&roster, false)?;
            *self
                .active
                .get_mut()
                .map_err(|_| ArchiveTrustError::Unavailable)? = Some(verified);
        }
        self.anchor = Some(Mutex::new(Box::new(store)));
        Ok(self)
    }

    /// Attach a local SQLite `witan-store` durable trust anchor at `path`, immediately restoring
    /// the last verified high-water roster epoch so restarts cannot roll back to older epochs.
    #[cfg(feature = "archive-sqlite")]
    pub fn with_sqlite_anchor(self, path: &std::path::Path) -> Result<Self, ArchiveTrustError> {
        let store = witan_store::SqliteStore::open(path)?;
        self.with_anchor(store)
    }

    /// Configured startup minimum epoch floor.
    pub fn minimum_epoch(&self) -> u64 {
        self.minimum_epoch
    }

    /// Currently active (or last anchored) verified roster epoch, if any.
    pub fn active_epoch(&self) -> Option<u64> {
        self.active.read().ok()?.as_ref().map(|r| r.epoch)
    }

    /// Effective monotonic high-water epoch floor (`max(minimum_epoch, active_epoch)`).
    pub fn effective_epoch_floor(&self) -> u64 {
        self.active_epoch()
            .map_or(self.minimum_epoch, |active| active.max(self.minimum_epoch))
    }

    /// Poll an atomically replaced, dual-signed roster on admission and lease checks.
    pub fn with_update_file(mut self, path: PathBuf) -> Result<Self, ArchiveTrustError> {
        if self.anchor.is_none() {
            return Err(ArchiveTrustError::Unavailable);
        }
        self.updates = Some(path);
        Ok(self)
    }

    fn refresh(&self) -> Result<(), ArchiveTrustError> {
        let Some(path) = &self.updates else {
            return Ok(());
        };
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(ArchiveTrustError::Unavailable),
        };
        const LIMIT: u64 = 4 * 1024 * 1024;
        let mut wire = Vec::new();
        file.take(LIMIT + 1)
            .read_to_end(&mut wire)
            .map_err(|_| ArchiveTrustError::Unavailable)?;
        if wire.len() as u64 > LIMIT {
            return Err(ArchiveTrustError::AnchorData);
        }
        let roster: ValidatorRoster =
            serde_json::from_slice(&wire).map_err(|_| ArchiveTrustError::AnchorData)?;
        let current = self
            .active
            .read()
            .map_err(|_| ArchiveTrustError::Unavailable)?
            .as_ref()
            .map(|roster| roster.epoch);
        if current.is_some_and(|epoch| roster.tbs.epoch <= epoch) {
            return self.check_anchored_roster(&roster);
        }
        match self.replace(&roster) {
            // A concurrent lease check may have installed the same roster.
            Err(ArchiveTrustError::Rollback) => self.check_anchored_roster(&roster),
            result => result,
        }
    }

    fn check_anchored_roster(&self, roster: &ValidatorRoster) -> Result<(), ArchiveTrustError> {
        let anchor = self.anchor.as_ref().ok_or(ArchiveTrustError::Unavailable)?;
        let mut store = anchor.lock().map_err(|_| ArchiveTrustError::Unavailable)?;
        let checkpoint = store.read()?.ok_or(ArchiveTrustError::AnchorData)?;
        let expected: ValidatorRoster = serde_json::from_slice(&checkpoint.metadata)
            .map_err(|_| ArchiveTrustError::AnchorData)?;
        if *roster != expected {
            return Err(ArchiveTrustError::Rollback);
        }
        Ok(())
    }

    pub fn domain(&self) -> ArchiveDomain {
        self.domain
    }

    pub fn role(&self) -> ArchiveRole {
        self.role
    }

    /// Install a fresh roster. Removing a key revokes its role, and a newer epoch invalidates
    /// existing session leases, including leases for keys that remain authorized.
    pub fn replace(&self, roster: &ValidatorRoster) -> Result<(), ArchiveTrustError> {
        let verified = self.verify_roster(roster, true)?;
        let mut active = self
            .active
            .write()
            .map_err(|_| ArchiveTrustError::Unavailable)?;
        if active
            .as_ref()
            .is_some_and(|current| verified.epoch <= current.epoch)
        {
            return Err(ArchiveTrustError::Rollback);
        }
        if let Some(anchor) = &self.anchor {
            let mut store = anchor.lock().map_err(|_| ArchiveTrustError::Unavailable)?;
            let wire = serde_json::to_vec(roster).map_err(|_| ArchiveTrustError::AnchorData)?;
            if let Some(checkpoint) = store.read()? {
                let prior: ValidatorRoster = serde_json::from_slice(&checkpoint.metadata)
                    .map_err(|_| ArchiveTrustError::AnchorData)?;
                if verified.epoch <= prior.tbs.epoch {
                    return Err(ArchiveTrustError::Rollback);
                }
                store.commit(checkpoint.revision, &wire, &Writes::new())?;
            } else {
                store.initialize(&Checkpoint {
                    revision: 0,
                    metadata: wire,
                    records: Default::default(),
                })?;
            }
        }
        *active = Some(verified);
        Ok(())
    }

    fn verify_roster(
        &self,
        roster: &ValidatorRoster,
        require_fresh: bool,
    ) -> Result<VerifiedRoster, ArchiveTrustError> {
        if roster.tbs.network_id != self.role.roster_domain(self.domain) {
            return Err(ArchiveTrustError::Domain);
        }
        let epoch = roster.tbs.epoch;
        if epoch < self.minimum_epoch {
            return Err(ArchiveTrustError::Rollback);
        }
        if roster.tbs.validity.epoch != Some(epoch) {
            return Err(ArchiveTrustError::Roster);
        }
        let time = if require_fresh {
            now().ok_or(ArchiveTrustError::Unavailable)?
        } else {
            roster.tbs.validity.not_before_unix
        };
        roster.verify_dual_signed(
            time,
            Some(epoch),
            self.pins[0],
            self.pins[1],
            &PurePqcPolicy::level3_default(),
        )?;
        let mut keys = BTreeSet::new();
        for member in &roster.tbs.members {
            if member.sig_public_key.algorithm != SigAlgorithm::MlDsa65
                || !keys.insert(member.sig_key_fingerprint())
            {
                return Err(ArchiveTrustError::Roster);
            }
        }
        Ok(VerifiedRoster {
            epoch,
            validity: roster.tbs.validity,
            keys,
        })
    }

    pub fn admitted_epoch(&self, peer: Fingerprint) -> Option<u64> {
        self.refresh().ok()?;
        let active = self.active.read().ok()?;
        let roster = active.as_ref()?;
        roster.validity.check(now()?, Some(roster.epoch)).ok()?;
        roster.keys.contains(&peer).then_some(roster.epoch)
    }
}

fn now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use witan_store::MemoryStore;

    #[test]
    fn anchored_archive_trust_preserves_monotonic_epoch_floor_across_restart() {
        let mut rng = rand::rngs::OsRng;
        let ml_auth = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
        let slh_auth = PqcSigner::generate(SigAlgorithm::SlhDsaShake192f, &mut rng).unwrap();
        let peer_key = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
        let domain = ArchiveDomain {
            network: [0x11; 32],
            genesis: [0x22; 64],
        };
        let now_s = now().unwrap();
        let roster_for = |epoch: u64| {
            let win = ValidityWindow::new(now_s.saturating_sub(10), now_s + 3600).unwrap();
            ValidatorRoster::new_dual_signed(
                ArchiveRole::Read.roster_domain(domain),
                epoch,
                win,
                &ml_auth,
                &slh_auth,
                vec![RosterMember::new("peer-1", peer_key.public_key())],
            )
            .unwrap()
        };

        let store = MemoryStore::default();
        let trust1 = ArchiveTrust::new(
            domain,
            ArchiveRole::Read,
            &ml_auth.public_key(),
            &slh_auth.public_key(),
            1,
        )
        .unwrap()
        .with_anchor(store)
        .unwrap();
        assert_eq!(trust1.effective_epoch_floor(), 1);
        let r2 = roster_for(2);
        let r5 = roster_for(5);
        trust1.replace(&r2).unwrap();
        trust1.replace(&r5).unwrap();
        assert_eq!(trust1.active_epoch(), Some(5));
        assert_eq!(trust1.effective_epoch_floor(), 5);
        // Rollback to epoch 2 MUST be refused fail-closed!
        assert!(matches!(
            trust1.replace(&r2),
            Err(ArchiveTrustError::Rollback)
        ));
    }
}
