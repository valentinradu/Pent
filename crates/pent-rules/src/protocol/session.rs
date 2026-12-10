//! A session: the connection of a run that holds pentd, and the facts of a
//! session that pentd tells a watcher.

use serde::{Deserialize, Serialize};

use super::SessionId;
use crate::rule::{RuleKey, RulePath};

/// Who holds pentd with a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Hold {
    /// One run of `pent run`.
    Run {
        /// The key of the run: the file name of the root program.
        key: RuleKey,
        /// The command line, for the advisor and for `pent monitor`. The
        /// program chose it, so it is untrusted text.
        command: Vec<String>,
        /// The home directory of the run (`HOME` of its environment), when
        /// pent knows it. pentd classifies each question of the run with
        /// this home and with its own: the strictest class wins, so this
        /// field can only make a class stricter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        home: Option<RulePath>,
        /// The workspace of the run, for a rule of the scope `remember
        /// here`. `pent run` finds it outside the sandbox.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace: Option<RulePath>,
    },
}

/// A session, as pentd tells it to a watcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionInfo {
    /// The code of the session.
    pub id: SessionId,
    /// The key of the session.
    pub key: RuleKey,
    /// The command line of the run. The program chose it, so it is
    /// untrusted text.
    pub command: Vec<String>,
    /// True while the run lasts.
    pub live: bool,
    /// The workspace of the run, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<RulePath>,
}
