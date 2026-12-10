//! The shared helpers of the tests of the classes: a classifier, a path,
//! the class of a file and the text of a menu.

use super::*;
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};

use crate::localhost::CONTROL_PORTS;
use crate::rule::{Access, DomainName, FileKind, PathWidth, RulePath, Target};

mod classes;
mod guard_spots;
mod menus;

const HOME: &str = "/home/u";

fn classifier() -> Classifier {
    Classifier::new(
        Path::new(HOME),
        &[
            PathBuf::from("/xdg/config/pent"),
            PathBuf::from("/run/user/1000/pent"),
        ],
    )
}

fn path(p: &str) -> RulePath {
    RulePath::new(p).unwrap_or_else(|e| panic!("{e}"))
}

fn file_class(kind: FileKind, p: &str) -> Class {
    classifier().classify(&Access::File {
        kind,
        path: &path(p),
    })
}

fn socket_class(p: &str) -> Class {
    classifier().classify(&Access::UnixSocket(&path(p)))
}

fn port(n: u16) -> NonZeroU16 {
    NonZeroU16::new(n).unwrap_or_else(|| panic!("port 0"))
}

fn domain(s: &str) -> DomainName {
    s.parse().unwrap_or_else(|e| panic!("{e}"))
}

/// The menu as text: `read =/a`, `read /a/**`, `*.x.com`.
fn menu(access: &Access<'_>) -> Vec<String> {
    classifier()
        .widths(access)
        .iter()
        .map(|t| match t {
            Target::File { kind, width } => match width {
                PathWidth::Exact(p) => format!("{kind:?} ={}", p.as_path().display()),
                PathWidth::Subtree(p) => format!("{kind:?} {}/**", p.as_path().display()),
            },
            Target::Domain(width) => width.to_string(),
            Target::UnixSocket(p) => format!("unix {}", p.as_path().display()),
            Target::Localhost(port) => format!("localhost:{port}"),
        })
        .collect()
}
