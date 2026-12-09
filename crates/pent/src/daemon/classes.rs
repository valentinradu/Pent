//! The classes of the user in pentd, also for another name of the same
//! file.
//!
//! The classifier of `pent-rules` compares paths as text. A path can have
//! more than one name: `/home` can be a link to `/var/home` (Silverblue),
//! and `/var/run` is a link to `/run`. Thus pentd classifies each access in
//! two forms, the path as the session sent it and the path with its links
//! resolved, with the home directory and the directories of pent in both
//! forms too. The strictest class wins (pent, then sensitive, then normal),
//! and a normal access gets the shortest menu of the forms of the home
//! directory, so no form offers a subtree that another form refuses.

use std::num::NonZeroU16;
use std::path::{Path, PathBuf};

use pent_rules::{exact_target, Class, Classifier, FileKind, Request, RulePath, Target};

/// The classes of the user, in each form of the home directory.
#[derive(Debug, Clone)]
pub(crate) struct Classes {
    views: Vec<Classifier>,
    /// The home directories of the views, each in the form that it has.
    homes: Vec<PathBuf>,
    /// The directories of pent in both forms, for the views of another
    /// home ([`Classes::with_home`]).
    dirs: Vec<PathBuf>,
    /// The ports of the pent class.
    ports: Vec<NonZeroU16>,
}

impl Classes {
    /// The classes for the home directory `home` and the directories of
    /// pent `pent_dirs`, each also with its links resolved.
    pub(crate) fn new(home: &Path, pent_dirs: &[PathBuf]) -> Self {
        let mut dirs = pent_dirs.to_vec();
        for dir in pent_dirs {
            let real = resolve(dir);
            if !dirs.contains(&real) {
                dirs.push(real);
            }
        }
        let mut classes = Self {
            views: Vec::new(),
            homes: Vec::new(),
            dirs,
            ports: Vec::new(),
        };
        classes.add_home(home);
        classes
    }

    /// The same classes, with the views of the home directory `home` too,
    /// in both forms. The strictest class of all views wins, so another
    /// home can only make a class stricter. `pent run --env HOME=...` and
    /// its session in pentd use this: the FUSE area of that home and the
    /// real home both keep their guards. A relative `home` adds nothing.
    pub(crate) fn with_home(mut self, home: &Path) -> Self {
        if home.is_absolute() {
            self.add_home(home);
        }
        self
    }

    /// Add the views of `home` and of its resolved form, each one time.
    fn add_home(&mut self, home: &Path) {
        for form in [home.to_path_buf(), resolve(home)] {
            if !self.homes.contains(&form) {
                self.views
                    .push(Classifier::new(&form, &self.dirs).with_pent_ports(&self.ports));
                self.homes.push(form);
            }
        }
    }

    /// The classes of the user for pentd and `pent run`: the directories
    /// of pent ([`super::server::pent_dirs`]), and from the settings of the
    /// advisor:
    ///
    /// - the port of the server and the ports of `[advisor] ports`;
    /// - the file of the API key, also before it exists. A key path that is
    ///   a directory or relative adds nothing (pentd refuses a relative key
    ///   path, [`crate::advisor::server::ApiKey::read`]);
    /// - the paths of `[advisor] protect`, a file or a directory, with `~` as
    ///   `home`. A relative path adds nothing, and neither does a path that
    ///   [`hides_home`] names: `/`, the home directory or a parent of it.
    ///
    /// Each path is also in the class with its links resolved (see
    /// [`Classes::new`]). No setting can hide a whole tree, and pentd and
    /// `pent run` (in other directories) see the same class. The sandbox
    /// thus never reaches the server of the advisor or reads its key.
    pub(crate) fn of_user(home: &Path, advisor: &pent_settings::AdvisorSettings) -> Self {
        let mut dirs = super::server::pent_dirs();
        dirs.extend(
            advisor
                .api_key_path()
                .filter(|p| p.is_absolute() && !p.is_dir()),
        );
        // The files of the server and of its models: also a directory, which
        // the user named for this.
        dirs.extend(
            advisor
                .protect_paths(Some(home))
                .into_iter()
                .filter(|p| p.is_absolute() && !hides_home(p, home)),
        );
        let mut ports: Vec<NonZeroU16> = advisor
            .server
            .iter()
            .filter_map(|s| NonZeroU16::new(s.port()))
            .collect();
        ports.extend(advisor.ports.iter().copied());
        Self::new(home, &dirs).with_pent_ports(&ports)
    }

    /// The same classes, with `ports` on localhost in the pent class.
    pub(crate) fn with_pent_ports(mut self, ports: &[NonZeroU16]) -> Self {
        self.ports.extend_from_slice(ports);
        self.views = self
            .views
            .into_iter()
            .map(|view| view.with_pent_ports(ports))
            .collect();
        self
    }

    /// The class and the menu of `request`.
    pub(crate) fn decide(&self, request: &Request) -> (Class, Vec<Target>) {
        let resolved = resolved_request(request);
        let forms: Vec<&Request> = std::iter::once(request).chain(resolved.as_ref()).collect();
        let class = self
            .views
            .iter()
            .flat_map(|view| forms.iter().map(|r| view.classify(&r.as_access())))
            .max_by_key(strictness)
            .unwrap_or(Class::Normal);
        let access = request.as_access();
        let menu = match class {
            Class::Pent => Vec::new(),
            Class::Sensitive(_) => vec![exact_target(&access)],
            Class::Normal => self
                .views
                .iter()
                .map(|view| view.widths(&access))
                .min_by_key(Vec::len)
                .unwrap_or_else(|| vec![exact_target(&access)]),
        };
        (class, menu)
    }
}

impl Classes {
    /// The class of `request` for its own path alone, in each form: for a
    /// write of a directory, without the locations of the guard list below
    /// it (`Classifier::classify_alone`). The strictest class wins.
    pub(crate) fn decide_alone(&self, request: &Request) -> Class {
        let resolved = resolved_request(request);
        let forms: Vec<&Request> = std::iter::once(request).chain(resolved.as_ref()).collect();
        self.views
            .iter()
            .flat_map(|view| forms.iter().map(|r| view.classify_alone(&r.as_access())))
            .max_by_key(strictness)
            .unwrap_or(Class::Normal)
    }

    /// Return true if a directory that moves from `from` to `to` can carry
    /// a name of the guard list with no check of it, in one form of the
    /// home directory, as given or with their links resolved: the two
    /// places have other name areas (`Classifier::name_areas`), or one of
    /// them holds a directory of pent (`Classifier::holds_pent_dir`), which
    /// would move the files of pent, or put a tree in their place.
    pub(crate) fn moves_name(&self, from: &Path, to: &Path) -> bool {
        let (real_from, real_to) = (resolve(from), resolve(to));
        self.views.iter().any(|view| {
            view.name_areas(from) != view.name_areas(to)
                || view.name_areas(&real_from) != view.name_areas(&real_to)
                || [from, to, &real_from, &real_to]
                    .iter()
                    .any(|p| view.holds_pent_dir(p))
        })
    }

    /// Return true if the access `request` is in the pent class, for a
    /// path with no link in it: the path of a FUSE request is made of real
    /// names below a canonical area. The views already hold the home and
    /// the directories of pent in both forms, so no link is resolved and no
    /// menu is made; the FUSE server asks this for each request.
    pub(crate) fn is_pent_unlinked(&self, request: &Request) -> bool {
        let Request::File { path, .. } = request else {
            return false;
        };
        self.views
            .iter()
            .any(|view| view.in_pent_class(path.as_path()))
    }

    /// The holes of a graft of `dir` for an access of the kind `kind`: the
    /// places of the guard list below it that FUSE keeps serving, so that
    /// each access there still asks. A spot that exists (a directory or a
    /// file) is its own hole. A missing spot gets a hole at its nearest
    /// existing directory below `dir`, so that a new file there still asks.
    /// `None` when no graft is safe: a missing spot directly in `dir` (a
    /// file could appear there in the graft with no question), a directory
    /// or a file of pent (its FUSE node is hidden), or `dir` inside a
    /// spot.
    pub(crate) fn graft_holes(&self, dir: &Path, kind: FileKind) -> Option<Vec<PathBuf>> {
        let mut holes: Vec<PathBuf> = Vec::new();
        for view in &self.views {
            // A mask of pent would show an empty directory in the graft,
            // where FUSE gives `ENOENT`.
            if view.holds_pent_dir(dir) {
                return None;
            }
            for spot in view.guard_spots_in(dir, kind) {
                if spot.class == Class::Pent || spot.path == dir {
                    return None;
                }
                holes.push(hole_of(spot.path, dir)?);
            }
        }
        holes.sort();
        holes.dedup();
        // A hole inside another hole is in it already.
        let outer: Vec<PathBuf> = holes
            .iter()
            .filter(|h| !holes.iter().any(|o| o != *h && h.starts_with(o)))
            .cloned()
            .collect();
        Some(outer)
    }

    /// Return true if a subtree rule of the kind `kind` on `dir`, or on
    /// `dir` with its links resolved, covers a location of the guard list
    /// that makes such an access sensitive, in one form of the home
    /// directory.
    pub(crate) fn subtree_holds_guard(&self, dir: &Path, kind: FileKind) -> bool {
        let real = resolve(dir);
        self.views.iter().any(|view| {
            view.subtree_holds_guard_for(dir, kind) || view.subtree_holds_guard_for(&real, kind)
        })
    }
}

/// The hole of the guard spot `spot` in a graft of `dir`: the spot when it
/// exists, else its nearest existing directory strictly below `dir`.
fn hole_of(spot: &Path, dir: &Path) -> Option<PathBuf> {
    if std::fs::symlink_metadata(spot).is_ok() {
        return Some(spot.to_path_buf());
    }
    spot.ancestors()
        .skip(1)
        .take_while(|a| a.starts_with(dir) && *a != dir)
        .find(|a| std::fs::symlink_metadata(a).is_ok_and(|m| m.is_dir()))
        .map(Path::to_path_buf)
}

/// How strict a class is: the pent class, then a sensitive class, then the
/// normal class.
fn strictness(class: &Class) -> u8 {
    match class {
        Class::Normal => 0,
        Class::Sensitive(_) => 1,
        Class::Pent => 2,
    }
}

/// Return true if `path` is `/`, the home directory `home` or a parent of
/// it, in the form as written or with the links resolved: a protected path
/// there would hide the whole home directory from each sandbox.
pub(crate) fn hides_home(path: &Path, home: &Path) -> bool {
    let (path_real, home_real) = (resolve(path), resolve(home));
    [path, path_real.as_path()]
        .iter()
        .any(|p| home.starts_with(p) || home_real.starts_with(p))
}

/// `path` with the links of its longest existing ancestor resolved, and the
/// rest as it is. A path with no existing ancestor stays as it is.
///
/// This is not [`pent_rules::PathForms`]: a protected path need not
/// exist, and its ancestor can still be a link to the home directory.
fn resolve(path: &Path) -> PathBuf {
    for ancestor in path.ancestors() {
        if let Ok(real) = std::fs::canonicalize(ancestor) {
            return match path.strip_prefix(ancestor) {
                Ok(rest) if rest.as_os_str().is_empty() => real,
                Ok(rest) => real.join(rest),
                Err(_) => path.to_path_buf(),
            };
        }
    }
    path.to_path_buf()
}

/// `request` with its path resolved, or `None` when the path is the same or
/// the request has no path.
fn resolved_request(request: &Request) -> Option<Request> {
    let real = |p: &RulePath| -> Option<RulePath> {
        let resolved = resolve(p.as_path());
        (resolved != p.as_path())
            .then(|| RulePath::new(resolved).ok())
            .flatten()
    };
    match request {
        Request::File { kind, path } => real(path).map(|path| Request::File { kind: *kind, path }),
        Request::UnixSocket(path) => real(path).map(Request::UnixSocket),
        Request::Domain(_) | Request::Localhost(_) => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
