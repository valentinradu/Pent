//! A session: the connection of a run that holds pentd, and the facts of a
//! session that pentd tells a watcher.

use serde::{Deserialize, Serialize};

use super::{LayerName, SessionId};
use crate::rule::{Area, PolicyVerdict, RuleKey, RulePath, Target};

/// Who holds pentd with a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Hold {
    /// One run of `pent run`.
    Run {
        /// The key of the run: the file name of the root program.
        key: RuleKey,
        /// The command line, for `pent monitor`. The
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
    /// The layers of the policy of the run, when the run sent them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<LayerInfo>,
}

/// The signature of a project policy that a run uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBy {
    /// The names of the key in the allowed signers.
    pub signer: String,
    /// The time of the signature, in seconds since 1970.
    pub time: u64,
}

/// One layer of the policy of a run, as `pent monitor` names it: its
/// source, its signature, its defaults and its `only` lists. `pent run`
/// sends the layers with [`Message::Layers`](super::Message::Layers) after
/// it read them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerInfo {
    /// The layer.
    pub layer: LayerName,
    /// The signature of a project policy, or `None` for the global layer
    /// and for the last signed copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<SignedBy>,
    /// The defaults of the layer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defaults: Vec<(Area, PolicyVerdict)>,
    /// The `only` lists of the layer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub only: Vec<(Area, Vec<Target>)>,
}
