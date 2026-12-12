//! The layers of a run and the effective verdict of an access.
//!
//! The user's layers come first, in order: the flags of `pent run`, then
//! the global layer (the global policy and the remembered answers). The
//! first of them with an opinion gives the verdict of the user. A project
//! layer can only narrow: it has deny rules, `only` lists and defaults of
//! `ask` or `deny`. The effective verdict is the strictest verdict of the
//! user and of each project layer: `Allow` < `Ask` < `Deny`. On a tie, the
//! earlier layer names the source.

use std::path::PathBuf;

pub mod explain;

use crate::rule::{
    Access, Decision, Found, PolicyVerdict, Rule, RuleSet, Sensitivity, Target, Why,
};

/// Where the rules of a layer come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayerSource {
    /// The flags of `pent run`: the answers in advance for this run.
    Flags,
    /// The global policy and the remembered answers of the key.
    Global,
    /// The project policy in this folder.
    Project(PathBuf),
}

/// One layer: its source and its rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layer {
    /// Where the rules come from.
    pub source: LayerSource,
    /// The rules, the defaults and the `only` lists of the layer.
    pub set: RuleSet,
}

/// The effective verdict of an access, and the layer that gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Effective<'a> {
    /// The verdict.
    pub verdict: PolicyVerdict,
    /// The layer that gives the verdict.
    pub layer: &'a Layer,
    /// Why the layer gives it.
    pub why: Why,
}

impl Effective<'_> {
    /// The rule of the layer that gives the verdict, if a rule gives it.
    #[must_use]
    pub fn rule(&self) -> Option<&Rule> {
        match self.why {
            Why::Rule(i) => self.layer.set.rules.get(i),
            Why::Only(_) | Why::Default(_) => None,
        }
    }
}

/// Who gives an allow rule that a static layer would hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grantor {
    /// The user layer at this index.
    User(usize),
    /// An answer of this run. It applies only when the layers say `ask` or
    /// nothing.
    Answer,
}

/// The defaults of a project layer that narrow a grant: a default of `ask`
/// narrows a rule, but not an answer of this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Narrowing {
    /// Only a deny rule or a default of `deny` narrows.
    DenyOnly,
    /// A default of `ask` narrows too.
    DenyOrAsk,
}

/// The layers of a run.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// The user's layers, in order: the first with an opinion decides.
    pub user: Vec<Layer>,
    /// The project layers: each can only narrow.
    pub narrow: Vec<Layer>,
}

impl Policy {
    /// The effective verdict of `access`, or `None` when no layer has an
    /// opinion. For a sensitive access, only an exact allow rule allows
    /// (see [`RuleSet::verdict`]).
    #[must_use]
    pub fn verdict(&self, access: &Access<'_>, sensitivity: Sensitivity) -> Option<Effective<'_>> {
        let of = |layer| effective(layer, access, sensitivity);
        let user = self.user.iter().find_map(of);
        user.into_iter()
            .chain(self.narrow.iter().filter_map(of))
            .reduce(|best, next| {
                if next.verdict > best.verdict {
                    next
                } else {
                    best
                }
            })
    }

    /// Return true if the allow rule `rule` of `grantor` holds on its whole
    /// width against each layer, so a static layer (Landlock, a graft, the
    /// list of the proxy) can hold it.
    ///
    /// A user layer before the grantor, and each project layer, must
    /// refuse nothing inside the width and have no default of `deny` for
    /// the area. For a rule of a user layer, a default of `ask` also
    /// counts: the rule alone does not answer an `ask`. An answer of this
    /// run does.
    #[must_use]
    pub fn is_whole(&self, rule: &Rule, grantor: Grantor) -> bool {
        if rule.decision != Decision::Allow {
            return false;
        }
        let by = match grantor {
            Grantor::User(_) => Narrowing::DenyOrAsk,
            Grantor::Answer => Narrowing::DenyOnly,
        };
        let users_ok = self
            .user
            .iter()
            .enumerate()
            .all(|(i, layer)| match grantor {
                Grantor::User(own) if i == own => layer.set.is_whole(rule),
                Grantor::User(own) if i > own => true,
                Grantor::User(_) | Grantor::Answer => quiet(layer, &rule.target, by),
            });
        users_ok && !self.narrowed(&rule.target, by)
    }

    /// Return true if a project layer refuses an access inside the width
    /// of `target`, or has a default of `deny` for its area, or of `ask`
    /// when `by` is [`Narrowing::DenyOrAsk`].
    #[must_use]
    pub fn narrowed(&self, target: &Target, by: Narrowing) -> bool {
        !self.narrow.iter().all(|layer| quiet(layer, target, by))
    }
}

/// The verdict of one layer for `access`. A flag allows a sensitive access
/// too: the user named the path for this run.
fn effective<'a>(
    layer: &'a Layer,
    access: &Access<'_>,
    sensitivity: Sensitivity,
) -> Option<Effective<'a>> {
    let sensitivity = if layer.source == LayerSource::Flags {
        Sensitivity::Normal
    } else {
        sensitivity
    };
    layer
        .set
        .verdict(access, sensitivity)
        .map(|f: Found| Effective {
            verdict: f.verdict,
            layer,
            why: f.why,
        })
}

/// Return true if `layer` refuses nothing inside the width of `target` and
/// has no default of `deny` for its area, nor of `ask` when `by` is
/// [`Narrowing::DenyOrAsk`].
fn quiet(layer: &Layer, target: &Target, by: Narrowing) -> bool {
    let default_ok = match layer.set.defaults.get(target.area()) {
        Some(PolicyVerdict::Deny) => false,
        Some(PolicyVerdict::Ask) => by == Narrowing::DenyOnly,
        Some(PolicyVerdict::Allow) | None => true,
    };
    default_ok && layer.set.narrows_nothing_of(target)
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
