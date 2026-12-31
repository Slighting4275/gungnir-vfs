//! Trash discovery owns the mount table, eligible roots and the bounded scan cache.
use super::{MountTable, SvcConfig};
use crate::{
    btrfs,
    ops::Ops,
    trash::{self, Availability, Dirs, TrashDir},
};
use std::{
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};

const SUBVOLS_TTL: Duration = Duration::from_secs(5);
/// How long a request waits for a subvolume search before answering without it.
const SUBVOLS_WAIT: Duration = Duration::from_secs(2);
/// The subvolume search, shared with its thread: the lock is never held across it.
#[derive(Default)]
struct Subvols {
    done: Option<SubvolumeScan>,
    started: Option<Instant>,
}

struct SubvolumeScan {
    roots: Vec<PathBuf>,
    finished: Instant,
    found: Vec<PathBuf>,
    complete: bool,
}

impl Subvols {
    fn matching_scan(&self, roots: &[PathBuf]) -> Option<&SubvolumeScan> {
        self.done.as_ref().filter(|scan| scan.roots == roots)
    }

    // Listings can show partial results. Empty Trash must never delete from an old scan.
    fn fallback(&self, roots: &[PathBuf], fresh: bool) -> (Vec<PathBuf>, bool) {
        let found = if fresh {
            Vec::new()
        } else {
            self.matching_scan(roots)
                .map_or_else(Vec::new, |scan| scan.found.clone())
        };
        (found, false)
    }
}

#[derive(Clone, Copy)]
pub(super) enum ScanKind {
    Listing,
    Empty,
}

pub(super) enum Directory<'a> {
    Ready(&'a TrashDir),
    Unavailable,
}

pub(super) struct Scan {
    dirs: Vec<TrashDir>,
    uid: u32,
    pub(super) skipped: Vec<PathBuf>,
    pub(super) complete: bool,
}

impl Scan {
    /// Check each directory when reached, so a capped listing never probes later volumes.
    pub(super) fn directories(&self) -> impl Iterator<Item = Directory<'_>> {
        self.dirs
            .iter()
            .filter_map(|d| match trash::availability(d, self.uid) {
                Availability::Ready => Some(Directory::Ready(d)),
                Availability::Missing => None,
                Availability::Unavailable => Some(Directory::Unavailable),
            })
    }
}

pub(super) struct Discovery {
    pub(super) ops: Arc<Ops>,
    pub(super) home: Option<TrashDir>,
    pub(super) uid: u32,
    /// `$HOME`, whose subvolumes hold trash as well.
    home_root: Option<PathBuf>,
    subvols: Arc<(Mutex<Subvols>, Condvar)>,
    /// Search the host's btrfs mounts; test daemons keep to their own volume.
    host_subvols: bool,
    /// Volumes beyond the mount table (the test hook).
    extra_tops: Vec<PathBuf>,
    mounts: Box<dyn MountTable>,
}

impl Discovery {
    pub(super) fn new(ops: Arc<Ops>, home: Option<TrashDir>, cfg: SvcConfig) -> Self {
        Self {
            ops,
            home,
            home_root: cfg.dirs.home.map(PathBuf::from),
            subvols: Arc::default(),
            host_subvols: cfg.host_subvols,
            uid: cfg.uid,
            extra_tops: cfg.extra_tops,
            mounts: cfg.mounts,
        }
    }

    pub(super) fn blocked(&self, p: &Path) -> bool {
        self.ops.blocked(p.as_os_str().as_bytes()).is_some()
    }

    /// The subvolumes below `roots`, and whether that is all of them. Every item query
    /// lists, and a machine can have hundreds: remembered briefly, except for an empty,
    /// which has to answer for what is there now. The search runs on its own thread, one
    /// at a time, with no lock held: a mount that hangs under it costs that thread, and
    /// everyone else answers without it, saying the answer is not complete.
    fn subvolumes(&self, roots: Vec<PathBuf>, kind: ScanKind) -> (Vec<PathBuf>, bool) {
        let fresh = matches!(kind, ScanKind::Empty);
        let (lock, cv) = &*self.subvols;
        let mut g = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if roots.is_empty() {
            return (Vec::new(), true);
        }
        if !fresh
            && let Some(scan) = g.matching_scan(&roots)
            && scan.finished.elapsed() < SUBVOLS_TTL
        {
            return (scan.found.clone(), scan.complete);
        }
        // An in-flight scan predates this empty request. Let the caller retry
        // instead of deleting from it or starting a second worker.
        if fresh && g.started.is_some() {
            return (Vec::new(), false);
        }
        if g.started.is_none() {
            let scan_roots = roots.clone();
            let shared = Arc::clone(&self.subvols);
            let ops = Arc::clone(&self.ops);
            let spawned = thread::Builder::new()
                .name("gungnir-subvols".into())
                .spawn(move || {
                    let skip = |p: &Path| ops.blocked(p.as_os_str().as_bytes()).is_some();
                    let (mut found, mut complete) = (Vec::new(), true);
                    for root in &scan_roots {
                        // A hung root is named as skipped: that says more than "incomplete".
                        if skip(root) {
                            continue;
                        }
                        let (more, whole) = btrfs::subvolumes(root, btrfs::SUBVOLS_MAX, &skip);
                        complete &= whole;
                        found.extend(
                            more.into_iter()
                                .filter(|p| !found.contains(p))
                                .collect::<Vec<_>>(),
                        );
                    }
                    let (lock, cv) = &*shared;
                    let mut g = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    g.done = Some(SubvolumeScan {
                        roots: scan_roots,
                        finished: Instant::now(),
                        found,
                        complete,
                    });
                    g.started = None;
                    cv.notify_all();
                });
            if spawned.is_err() {
                return g.fallback(&roots, fresh);
            }
            g.started = Some(Instant::now());
        }
        while let Some(t) = g.started {
            let Some(left) = SUBVOLS_WAIT.checked_sub(t.elapsed()) else {
                return g.fallback(&roots, fresh);
            };
            g = cv
                .wait_timeout(g, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        g.matching_scan(&roots).map_or((Vec::new(), false), |scan| {
            (scan.found.clone(), scan.complete)
        })
    }

    /// [`trash::discover`] over the mount table as it is now. A table that cannot be read
    /// hides every volume: the listing then says it may not be all, never that the
    /// volumes have no trash.
    pub(super) fn dirs(&self, kind: ScanKind) -> Dirs {
        let (table, readable) = match self.mounts.read() {
            Ok(t) => (t, true),
            Err(_) => (Vec::new(), false),
        };
        let mut found = trash::discover(&trash::Volumes {
            table: &table,
            home: self.home.as_ref(),
            home_root: self.home_root.as_deref(),
            uid: self.uid,
            extra_tops: &self.extra_tops,
            host_subvols: self.host_subvols,
            blocked: &|p| self.blocked(p),
            fuse_gone: &|p| self.ops.gone(p.as_os_str().as_bytes()),
            is_snapshot: &btrfs::is_snapshot,
            subvolumes: &|roots| self.subvolumes(roots, kind),
        });
        found.complete &= readable;
        found
    }

    /// Use the same ownership and absence checks for listing and emptying.
    pub(super) fn scan(&self, kind: ScanKind) -> Scan {
        let found = self.dirs(kind);
        Scan {
            dirs: found.dirs,
            uid: self.uid,
            skipped: found.skipped,
            complete: found.complete,
        }
    }
}

#[cfg(test)]
impl Discovery {
    pub(super) fn seed_stalled_scan(&mut self, root: PathBuf, child: PathBuf) {
        self.extra_tops.push(root.clone());
        let mut scan = self.subvols.0.lock().unwrap();
        scan.done = Some(SubvolumeScan {
            roots: vec![root],
            finished: Instant::now(),
            found: vec![child],
            complete: true,
        });
        scan.started = Some(Instant::now() - SUBVOLS_WAIT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Discovery {
        let ops = Ops::start(
            crate::ops::OpsConfig::default(),
            crate::ops::io::EngineKind::Threads,
            Arc::new(crate::ops::NoGate),
            Arc::new(crate::ops::NoMeta),
        )
        .unwrap();
        Discovery::new(
            Arc::new(ops),
            None,
            SvcConfig {
                dirs: Default::default(),
                uid: 0,
                extra_tops: Vec::new(),
                host_subvols: false,
                mounts: Box::new(super::super::ProcMounts),
            },
        )
    }
    #[test]
    fn changed_roots_cannot_reuse_excluded_subvolumes() {
        let svc = fixture();
        let roots = vec![PathBuf::from("/proc")];
        let excluded = PathBuf::from("/volume");
        let found = vec![excluded.join("child")];
        let mut g = svc.subvols.0.lock().unwrap();
        g.done = Some(SubvolumeScan {
            roots: vec![roots[0].clone(), excluded],
            finished: Instant::now(),
            found,
            complete: true,
        });
        drop(g);
        assert_eq!(
            svc.subvolumes(Vec::new(), ScanKind::Listing),
            (Vec::new(), true)
        );
        assert_eq!(
            svc.subvolumes(roots.clone(), ScanKind::Listing),
            (Vec::new(), true)
        );
        let mut g = svc.subvols.0.lock().unwrap();
        g.done.as_mut().unwrap().roots.push(PathBuf::from("/other"));
        g.done
            .as_mut()
            .unwrap()
            .found
            .push(PathBuf::from("/other/child"));
        g.started = Some(Instant::now() - SUBVOLS_WAIT);
        drop(g);
        assert_eq!(svc.subvolumes(roots, ScanKind::Empty), (Vec::new(), false));
    }

    /// A search stuck under a hung mount holds nobody up, and says it is not complete.
    #[test]
    fn a_stuck_subvolume_search_costs_only_itself() {
        let svc = fixture();
        {
            let mut g = svc.subvols.0.lock().unwrap();
            g.done = Some(SubvolumeScan {
                roots: vec![PathBuf::from("/")],
                finished: Instant::now() - SUBVOLS_TTL,
                found: vec![PathBuf::from("/old")],
                complete: true,
            });
            g.started = Some(Instant::now());
        }
        let t0 = Instant::now();
        let (found, complete) = svc.subvolumes(vec![PathBuf::from("/")], ScanKind::Listing);
        assert!(t0.elapsed() < SUBVOLS_WAIT * 2);
        assert_eq!(found, vec![PathBuf::from("/old")]);
        assert!(!complete);
        // The lock was free all along, and an old search is not waited for at all.
        svc.subvols.0.lock().unwrap().started = Some(Instant::now() - SUBVOLS_WAIT);
        let t0 = Instant::now();
        assert_eq!(
            svc.subvolumes(vec![PathBuf::from("/")], ScanKind::Empty),
            (Vec::new(), false)
        );
        assert!(t0.elapsed() < Duration::from_millis(500));
    }
}
