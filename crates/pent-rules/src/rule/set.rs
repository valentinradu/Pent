//! The rule set of one root program: the match of a rule, and the verdict
//! of a set. In a set, a deny always wins: an allow inside the width of a
//! deny does not apply.

use super::{
    Access, Area, Decision, Defaults, DomainName, DomainWidth, FileKind, OnlyLists, PathWidth,
    PolicyVerdict, Rule, RuleKey, Sensitivity, Target,
};

impl Rule {
    /// Return true if this rule covers `access`.
    #[must_use]
    pub fn covers(&self, access: &Access<'_>) -> bool {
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
                kind_fits
                    && match width {
                        PathWidth::Exact(p) => p == *path,
                        PathWidth::Subtree(base) => path.as_path().starts_with(base.as_path()),
                    }
            }
            _ => target_covers(&self.target, access),
        }
    }
}

/// Return true if the target `target` of a domain, a socket or a port
/// covers `access`. A file target covers nothing here: its kind depends on
/// the decision (see [`Rule::covers`]).
fn target_covers(target: &Target, access: &Access<'_>) -> bool {
    match (target, access) {
        (Target::Domain(width), Access::Domain(name)) => width.covers(name),
        (Target::UnixSocket(p), Access::UnixSocket(want)) => p == *want,
        (Target::Localhost(port), Access::Localhost(want)) => port == want,
        _ => false,
    }
}

/// Return true if each access that `inner` covers is also in `outer`. Only
/// the areas of the `only` lists have such a check.
fn target_within(inner: &Target, outer: &Target) -> bool {
    match (inner, outer) {
        (Target::Domain(a), Target::Domain(b)) => a.within(b),
        (Target::UnixSocket(a), Target::UnixSocket(b)) => a == b,
        (Target::Localhost(a), Target::Localhost(b)) => a == b,
        _ => false,
    }
}

/// Why a set gives its verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The rule at this index of the set.
    Rule(usize),
    /// The access is outside the `only` list of this area.
    Only(Area),
    /// No rule names the access, and the area has this default.
    Default(Area),
}

/// The verdict of a set for one access, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    /// The verdict.
    pub verdict: PolicyVerdict,
    /// Why.
    pub why: Why,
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
    /// The `only` lists: an access outside the list of its area is a deny.
    pub only: OnlyLists,
}

impl RuleSet {
    /// An empty set for `key`.
    #[must_use]
    pub const fn new(key: RuleKey) -> Self {
        Self {
            key,
            rules: Vec::new(),
            defaults: Defaults::empty(),
            only: OnlyLists::new(),
        }
    }

    /// Return the decision of the rules for `access`, or `None` when no
    /// rule covers it. A deny wins over an allow. The defaults and the
    /// `only` lists have no effect here (see [`RuleSet::verdict`]).
    #[must_use]
    pub fn decide(&self, access: &Access<'_>) -> Option<Decision> {
        self.decide_where(access, |_| true)
    }

    /// Return the decision of the rules that `keep` takes for `access`, or
    /// `None` when no such rule covers it. A deny wins over an allow.
    #[must_use]
    pub fn decide_where(
        &self,
        access: &Access<'_>,
        keep: impl Fn(&Rule) -> bool,
    ) -> Option<Decision> {
        self.rule_where(access, keep)
            .and_then(|i| self.rules.get(i))
            .map(|rule| rule.decision)
    }

    /// The index of the rule that decides `access` among the rules that
    /// `keep` takes: the first deny that covers it, else the first allow.
    fn rule_where(&self, access: &Access<'_>, keep: impl Fn(&Rule) -> bool) -> Option<usize> {
        let first = |decision| {
            self.rules
                .iter()
                .position(|r| r.decision == decision && keep(r) && r.covers(access))
        };
        first(Decision::Deny).or_else(|| first(Decision::Allow))
    }

    /// The verdict of the set for `access`, or `None` when the set has no
    /// opinion. The order: a deny rule, then the `only` list of the area,
    /// then an allow rule, then the default of the area.
    ///
    /// For a sensitive access (`sensitivity`), only an exact allow rule
    /// allows, and a default of `allow` has no effect: the access then has
    /// no verdict here, and a question decides it.
    #[must_use]
    pub fn verdict(&self, access: &Access<'_>, sensitivity: Sensitivity) -> Option<Found> {
        let sensitive = sensitivity.is_sensitive();
        let found = |verdict, why| Some(Found { verdict, why });
        if let Some(i) = self.rule_where(access, |r| r.decision == Decision::Deny) {
            return found(PolicyVerdict::Deny, Why::Rule(i));
        }
        let area = access.area();
        if let Some(list) = self.only.get(area) {
            if !list.iter().any(|t| target_covers(t, access)) {
                return found(PolicyVerdict::Deny, Why::Only(area));
            }
        }
        if let Some(i) = self.rule_where(access, |r| !sensitive || is_exact(&r.target)) {
            return found(PolicyVerdict::Allow, Why::Rule(i));
        }
        match self.defaults.get(area) {
            Some(PolicyVerdict::Allow) if sensitive => None,
            Some(verdict) => found(verdict, Why::Default(area)),
            None => None,
        }
    }

    /// Return true if `rule` is an allow rule that holds on its whole width
    /// against the deny rules of the set. A static layer (Landlock, the
    /// list of the proxy) cannot make a hole in a grant, so a caller that
    /// gives the rules to such a layer gives only the whole rules, and the
    /// other allow rules wait for a question. `rule` need not be in the set: a
    /// caller can ask this of a rule of another kind on the same width.
    #[must_use]
    pub fn is_whole(&self, rule: &Rule) -> bool {
        rule.decision == Decision::Allow && self.narrows_nothing_of(&rule.target)
    }

    /// Return true if no deny rule and no `only` list of the set refuses an
    /// access inside the width of `target`.
    #[must_use]
    pub fn narrows_nothing_of(&self, target: &Target) -> bool {
        let in_only = self
            .only
            .get(target.area())
            .is_none_or(|list| list.iter().any(|outer| target_within(target, outer)));
        in_only && !self.has_hole(target)
    }

    /// Return true if a deny rule of the set covers a point inside the
    /// width of `target`, for a kind that an allow of `target` covers.
    ///
    /// A deny rule that covers a point of the width covers the top point of
    /// the overlap: the exact path, or the deeper of the two bases. For a
    /// domain wildcard, one name below the base stands for each name.
    fn has_hole(&self, target: &Target) -> bool {
        let allow = Rule {
            target: target.clone(),
            decision: Decision::Allow,
            workspace: None,
        };
        self.rules
            .iter()
            .filter(|rule| rule.decision == Decision::Deny)
            .any(|deny| {
                let both = |access: &Access<'_>| allow.covers(access) && deny.covers(access);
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
                        .any(|kind| both(&Access::File { kind, path: point }))
                    }
                    (Target::Domain(wa), Target::Domain(wd)) => domain_points(wa)
                        .iter()
                        .chain(domain_points(wd).iter())
                        .any(|name| both(&Access::Domain(name))),
                    (Target::UnixSocket(a), Target::UnixSocket(_)) => both(&Access::UnixSocket(a)),
                    (Target::Localhost(a), Target::Localhost(_)) => both(&Access::Localhost(*a)),
                    _ => false,
                }
            })
    }
}

/// Return true if `target` names one path, one name, one socket or one
/// port.
#[must_use]
pub const fn is_exact(target: &Target) -> bool {
    match target {
        Target::File { width, .. } => matches!(width, PathWidth::Exact(_)),
        Target::Domain(width) => matches!(width, DomainWidth::Exact(_)),
        Target::UnixSocket(_) | Target::Localhost(_) => true,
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
