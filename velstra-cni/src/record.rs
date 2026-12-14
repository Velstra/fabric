//! Controller-mode port records: what DEL needs to release the controller port
//! of an attachment, persisted under the state root.
//!
//! A record is written *before* `CreatePort` is sent, as [`PortRecord::Pending`]
//! (the port id is not known yet), and replaced by [`PortRecord::Port`] once
//! the controller answers. A pending record that survives means a create whose
//! outcome is unknown: DEL then reclaims the port through the controller rather
//! than assuming nothing was created.

use std::{
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow};
use log::warn;

use crate::controller::{Outcome, RpcFailure};

/// First line of a pending record. Port ids never contain a newline, so a
/// plain port id (the only format older versions wrote) never reads as one.
const PENDING: &str = "pending";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortRecord {
    /// The controller port backing the attachment.
    Port(String),
    /// A `CreatePort` for `(host, tap)` was sent, or is about to be, and no
    /// port id is known.
    Pending { host: String, tap: String },
}

impl PortRecord {
    fn encode(&self) -> String {
        match self {
            Self::Port(id) => id.clone(),
            Self::Pending { host, tap } => format!("{PENDING}\n{host}\n{tap}\n"),
        }
    }

    /// `None` for an empty record (nothing usable was ever written).
    fn decode(text: &str) -> Result<Option<Self>> {
        let mut lines = text.lines();
        match lines.next().map(str::trim) {
            None | Some("") => Ok(None),
            Some(PENDING) => match (lines.next(), lines.next()) {
                (Some(host), Some(tap)) if !host.is_empty() && !tap.is_empty() => {
                    Ok(Some(Self::Pending {
                        host: host.to_string(),
                        tap: tap.to_string(),
                    }))
                }
                _ => Err(anyhow!("malformed pending port record {text:?}")),
            },
            Some(id) => Ok(Some(Self::Port(id.to_string()))),
        }
    }
}

/// Path of the record for `container_id`.
pub fn path(state_root: &Path, container_id: &str) -> PathBuf {
    state_root.join("ports").join(container_id)
}

/// Persist `record`, replacing any earlier one atomically: a crash or a full
/// disk leaves either the old record or the new one, never a truncated file.
pub fn write(state_root: &Path, container_id: &str, record: &PortRecord) -> Result<()> {
    let path = path(state_root, container_id);
    let dir = path
        .parent()
        .ok_or_else(|| anyhow!("port record {} has no parent", path.display()))?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let temporary = dir.join(format!(".{container_id}.{}.tmp", std::process::id()));
    let written = (|| {
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(record.encode().as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, &path)?;
        std::fs::File::open(dir)?.sync_all()
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written.with_context(|| format!("writing port record {}", path.display()))
}

/// The record for `container_id`, `None` if there is none. A record that
/// exists but cannot be read is an error, not an absence: treating it as absent
/// would let DEL report success while the port it names leaks.
pub fn read(state_root: &Path, container_id: &str) -> Result<Option<PortRecord>> {
    let path = path(state_root, container_id);
    match std::fs::read_to_string(&path) {
        Ok(text) => PortRecord::decode(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading port record {}", path.display())),
    }
}

/// Delete the record for `container_id`; an absent record is success.
pub fn forget(state_root: &Path, container_id: &str) -> Result<()> {
    let path = path(state_root, container_id);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing port record {}", path.display())),
    }
}

/// DEL: release whatever the record names, then the record. A failure leaves
/// the record in place so the next DEL retries the same port. `remove` deletes
/// a known port id; `reclaim(host, tap)` settles a pending create.
pub fn release(
    state_root: &Path,
    container_id: &str,
    remove: impl FnOnce(&str) -> Result<()>,
    reclaim: impl FnOnce(&str, &str) -> Result<()>,
) -> Result<Option<PortRecord>> {
    let Some(record) = read(state_root, container_id)? else {
        return Ok(None);
    };
    match &record {
        PortRecord::Port(id) => remove(id)?,
        PortRecord::Pending { host, tap } => reclaim(host, tap)?,
    }
    forget(state_root, container_id)?;
    Ok(Some(record))
}

/// ADD: settle a `CreatePort` that failed on every endpoint, returning the
/// error ADD reports. If no port can have been created the pending record is
/// dropped. If one may have been, `reclaim` removes it now; should that fail
/// as well, the pending record stays so the runtime's DEL reclaims it later.
pub fn settle_failed_create(
    state_root: &Path,
    container_id: &str,
    failure: RpcFailure,
    reclaim: impl FnOnce() -> Result<(), RpcFailure>,
) -> anyhow::Error {
    let error = anyhow!("creating the controller port: {failure}");
    if failure.outcome == Outcome::Unknown
        && let Err(reclaim_failure) = reclaim()
    {
        return anyhow!(
            "{error:#}; it may have been committed, and removing it failed too \
             ({reclaim_failure}); the pending port record is kept so DEL can reclaim it"
        );
    }
    if let Err(e) = forget(state_root, container_id) {
        // Harmless if it lingers: DEL reclaims a pending record, and finds
        // nothing to remove.
        warn!("{e:#}");
    }
    error
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use anyhow::bail;

    use super::*;

    fn root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "velstra-cni-record-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    fn pending() -> PortRecord {
        PortRecord::Pending {
            host: "node-a".into(),
            tap: "vel0123abcd".into(),
        }
    }

    fn failure(outcome: Outcome) -> RpcFailure {
        RpcFailure {
            outcome,
            error: anyhow!("ctl-1: no answer within 10s"),
        }
    }

    #[test]
    fn records_roundtrip_and_read_older_plain_ids() {
        let root = root("roundtrip");
        for record in [PortRecord::Port("port-5000-10.0.0.5".into()), pending()] {
            write(&root, "c1", &record).unwrap();
            assert_eq!(read(&root, "c1").unwrap(), Some(record));
        }
        // What versions before pending records wrote: a bare id, maybe with a
        // trailing newline.
        std::fs::write(path(&root, "old"), "port-5000-10.0.0.9\n").unwrap();
        assert_eq!(
            read(&root, "old").unwrap(),
            Some(PortRecord::Port("port-5000-10.0.0.9".into()))
        );
        std::fs::write(path(&root, "empty"), "").unwrap();
        assert_eq!(read(&root, "empty").unwrap(), None);
        std::fs::write(path(&root, "torn"), "pending\nnode-a").unwrap();
        assert!(read(&root, "torn").is_err());
        assert_eq!(read(&root, "never").unwrap(), None);
        // No temporary files are left behind.
        assert!(
            std::fs::read_dir(root.join("ports")).unwrap().all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.'))
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// If this fails, a DEL that could not read the record reports success and
    /// the port it names leaks.
    #[test]
    fn an_unreadable_record_is_an_error_not_an_absence() {
        let root = root("unreadable");
        std::fs::create_dir_all(path(&root, "c1")).unwrap();
        assert!(read(&root, "c1").is_err());
        assert!(release(&root, "c1", |_| Ok(()), |_, _| Ok(())).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn release_removes_the_port_and_keeps_the_record_on_failure() {
        let root = root("release");
        write(&root, "c1", &PortRecord::Port("port-5001".into())).unwrap();
        assert!(
            release(
                &root,
                "c1",
                |_| bail!("controller unavailable"),
                |_, _| { bail!("must not be called") }
            )
            .is_err()
        );
        assert_eq!(
            read(&root, "c1").unwrap(),
            Some(PortRecord::Port("port-5001".into()))
        );
        let removed = RefCell::new(None);
        release(
            &root,
            "c1",
            |id| {
                *removed.borrow_mut() = Some(id.to_string());
                Ok(())
            },
            |_, _| bail!("must not be called"),
        )
        .unwrap();
        assert_eq!(removed.into_inner().as_deref(), Some("port-5001"));
        assert_eq!(read(&root, "c1").unwrap(), None);
        // A repeated DEL finds nothing and calls nothing.
        assert_eq!(
            release(&root, "c1", |_| bail!("no"), |_, _| bail!("no")).unwrap(),
            None
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// If this fails, DEL after an ADD whose `CreatePort` timed out forgets a
    /// port the controller may have committed.
    #[test]
    fn release_reclaims_a_pending_create() {
        let root = root("pending");
        write(&root, "c1", &pending()).unwrap();
        assert!(
            release(
                &root,
                "c1",
                |_| bail!("no id is known"),
                |_, _| bail!("down")
            )
            .is_err()
        );
        assert_eq!(read(&root, "c1").unwrap(), Some(pending()));
        let reclaimed = RefCell::new(None);
        release(
            &root,
            "c1",
            |_| bail!("no id is known"),
            |host, tap| {
                *reclaimed.borrow_mut() = Some((host.to_string(), tap.to_string()));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            reclaimed.into_inner(),
            Some(("node-a".to_string(), "vel0123abcd".to_string()))
        );
        assert_eq!(read(&root, "c1").unwrap(), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_create_that_cannot_have_committed_drops_the_pending_record() {
        let root = root("settle-definite");
        for outcome in [Outcome::NotApplied, Outcome::Rejected] {
            write(&root, "c1", &pending()).unwrap();
            let err = settle_failed_create(&root, "c1", failure(outcome), || {
                panic!("nothing to reclaim")
            });
            assert!(err.to_string().contains("creating the controller port"));
            assert_eq!(read(&root, "c1").unwrap(), None);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// If this fails, a `CreatePort` that timed out after the leader
    /// committed it leaks the port: nothing removes it now, and nothing tells
    /// DEL it exists.
    #[test]
    fn an_ambiguous_create_is_reclaimed_or_left_for_del() {
        let root = root("settle-unknown");
        write(&root, "c1", &pending()).unwrap();
        let err = settle_failed_create(&root, "c1", failure(Outcome::Unknown), || Ok(()));
        assert!(err.to_string().contains("creating the controller port"));
        assert_eq!(read(&root, "c1").unwrap(), None);

        write(&root, "c1", &pending()).unwrap();
        let err = settle_failed_create(&root, "c1", failure(Outcome::Unknown), || {
            Err(failure(Outcome::Unknown))
        });
        let text = format!("{err:#}");
        assert!(text.contains("pending port record is kept"), "{text}");
        assert!(text.contains("creating the controller port"), "{text}");
        assert_eq!(read(&root, "c1").unwrap(), Some(pending()));
        let _ = std::fs::remove_dir_all(&root);
    }
}
