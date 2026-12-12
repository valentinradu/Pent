//! The rule set of one root program: the match of a rule, its rank, and the
//! decision of the most specific rule.

use super::{
    Access, Decision, Defaults, DomainName, DomainWidth, FileKind, PathWidth, Rule, RuleKey, Target,
};

/// How specific a match is. A larger value wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    /// 1 for an exact match, 0 for a subtree or a wildcard.
    exact: u8,
    /// The depth of the subtree, or the number of labels of the wildcard.
    depth: usize,
}

impl Rule {
    /// Return true if this rule covers `access`, at any rank.
    #[must_use]
    pub fn covers(&self, access: &Access<'_>) -> bool {
        self.matches(access).is_some()
    }

    /// Return the rank of the match if this rule covers `access`.
    fn matches(&self, access: &Access<'_>) -> Option<Rank> {
        match (&self.target, access) {
            (Target::File { kind, width }, Access::File { kind: want, path }) => {
                // An allow of a kind permits the narrower kinds too: a
                // write includes a read. A deny of a kind refuses the wider
                // kinds too: a write or an exec reads the file, so a deny
                // of the read refuses them. A deny of a write does not
                // refuse a read.
                let kind_fits = match self.decision {
                    Decision::Allow => kind.covers(*want),
                    Decision::Deny => want.covers(*kind),
                };
                if !kind_fits {
                    return None;
                }
                match width {
                    PathWidth::Exact(p) => (p == *path).then_some(Rank {
                        exact: 1,
                        depth: p.depth(),
                    }),
                    PathWidth::Subtree(base) => {
                        path.as_path().starts_with(base.as_path()).then(|| Rank {
                            exact: 0,
                            depth: base.depth(),
                        })
                    }
                }
            }
            (Target::Domain(width), Access::Domain(name)) => domain_rank(width, name),
            (Target::UnixSocket(p), Access::UnixSocket(want)) => (p == *want).then_some(Rank {
                exact: 1,
                depth: p.depth(),
            }),
            (Target::Localhost(port), Access::Localhost(want)) => {
                (port == want).then_some(Rank { exact: 1, depth: 0 })
            }
            _ => None,
        }
    }
}

/// Return the rank if the domain width covers `name`.
fn domain_rank(width: &DomainWidth, name: &DomainName) -> Option<Rank> {
    width.covers(name).then(|| match width {
        DomainWidth::Exact(d) => Rank {
            exact: 1,
            depth: d.labels(),
        },
        DomainWidth::OneLabel(base) | DomainWidth::AnyDepth(base) => Rank {
            exact: 0,
            depth: base.labels(),
        },
    })
}

/// The rules of one root program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    /// The key: the file name of the root program.
    pub key: RuleKey,
    /// The rules, in no particular order.
    pub rules: Vec<Rule>,
    /// The default verdict of each area, for an access that no rule names.
    pub defaults: Defaults,
}

impl RuleSet {
    /// An empty set for `key`.
    #[must_use]
    pub const fn new(key: RuleKey) -> Self {
        Self {
            key,
            rules: Vec::new(),
            defaults: Defaults::empty(),
        }
    }

    /// Return the decision of the most specific rule that covers `access`,
    /// or `None` when no rule covers it. On a tie, `Deny` wins.
    #[must_use]
    pub fn decide(&self, access: &Access<'_>) -> Option<Decision> {
        self.decide_where(access, |_| true)
    }

    /// Return the decision of the most specific rule that `keep` takes and
    /// that covers `access`, or `None` when no such rule covers it. On a
    /// tie, `Deny` wins.
    #[must_use]
    pub fn decide_where(
        &self,
        access: &Access<'_>,
        keep: impl Fn(&Rule) -> bool,
    ) -> Option<Decision> {
        self.rules
            .iter()
            .filter(|rule| keep(rule))
            .filter_map(|rule| rule.matches(access).map(|rank| (rank, rule.decision)))
            .max_by(|(ra, da), (rb, db)| {
                ra.cmp(rb)
                    .then_with(|| (*da == Decision::Deny).cmp(&(*db == Decision::Deny)))
            })
            .map(|(_, decision)| decision)
    }

    /// Return true if `rule` is an allow rule that holds on its whole width
    /// against the deny rules of the set. A static layer (Landlock, the
    /// list of the proxy) cannot make a hole in a grant, so a caller that
    /// gives the rules to such a layer gives only the whole rules, and the
    /// other allow rules wait for a question. `rule` need not be in the set: a
    /// caller can ask this of a rule of another kind on the same width.
    #[must_use]
    pub fn is_whole(&self, rule: &Rule) -> bool {
        rule.decision == Decision::Allow && !self.has_hole(rule)
    }

    /// Return true if a deny rule of the set wins over `allow` at a point
    /// inside the width of `allow`.
    ///
    /// The check takes one deny rule at a time, with `allow` alone: another
    /// allow rule can win at one point and not below it. The rank of a rule
    /// is the same at each point of its width. Thus a deny rule that wins
    /// somewhere inside the width wins at the top point of the overlap: the
    /// exact path, or the deeper of the two bases. For a domain wildcard,
    /// one name below the base stands for each name.
    fn has_hole(&self, allow: &Rule) -> bool {
        self.rules
            .iter()
            .filter(|rule| rule.decision == Decision::Deny)
            .any(|deny| {
                // A deny wins over the allow at a point when both cover it
                // and its rank is not lower: a deny wins a tie.
                let wins_at = |access: &Access<'_>| {
                    matches!(
                        (allow.matches(access), deny.matches(access)),
                        (Some(ra), Some(rd)) if rd >= ra
                    )
                };
                match (&allow.target, &deny.target) {
                    (Target::File { width: wa, .. }, Target::File { width: wd, .. }) => {
                        let (PathWidth::Exact(a) | PathWidth::Subtree(a)) = wa;
                        let (PathWidth::Exact(d) | PathWidth::Subtree(d)) = wd;
                        // The deeper of the two paths is the top of the overlap.
                        let point = if d.as_path().starts_with(a.as_path()) {
                            d
                        } else {
                            a
                        };
                        [
                            FileKind::List,
                            FileKind::Read,
                            FileKind::Write,
                            FileKind::Exec,
                        ]
                        .into_iter()
                        .any(|kind| wins_at(&Access::File { kind, path: point }))
                    }
                    (Target::Domain(wa), Target::Domain(wd)) => domain_points(wa)
                        .iter()
                        .chain(domain_points(wd).iter())
                        .any(|name| wins_at(&Access::Domain(name))),
                    (Target::UnixSocket(a), Target::UnixSocket(_)) => {
                        wins_at(&Access::UnixSocket(a))
                    }
                    (Target::Localhost(a), Target::Localhost(_)) => wins_at(&Access::Localhost(*a)),
                    _ => false,
                }
            })
    }
}

/// The names that stand for the width: the name itself, or one name of one
/// more label below the base of a wildcard. A name that is not valid gives
/// no point.
fn domain_points(width: &DomainWidth) -> Vec<DomainName> {
    match width {
        DomainWidth::Exact(name) => vec![name.clone()],
        DomainWidth::OneLabel(base) | DomainWidth::AnyDepth(base) => {
            format!("pent-point.{base}").parse().into_iter().collect()
        }
    }
}
