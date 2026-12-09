//! The `[notify]` section of `pent.toml`: the hook that pentd runs when
//! new questions come.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// TOML `[notify]` section: the hook that pentd runs when new questions
/// come.
///
/// Only the global `pent.toml` can set it: the hook runs outside the
/// sandbox, and pent has no settings file in a workspace.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifySettings {
    /// The program and its arguments. pentd runs it with no shell, and with
    /// the number of open questions in `PENT_PENDING`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<NotifyCommand>,
}

/// The command of the notification hook is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the notify command is empty; give the program as the first element")]
pub struct EmptyNotifyCommand;

/// A command for the notification hook: a program and its arguments, with
/// a program that is not empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub struct NotifyCommand(Vec<String>);

impl NotifyCommand {
    /// The program.
    #[must_use]
    pub fn program(&self) -> &str {
        self.0.first().map_or("", String::as_str)
    }

    /// The arguments after the program.
    #[must_use]
    pub fn args(&self) -> &[String] {
        self.0.get(1..).unwrap_or_default()
    }
}

impl TryFrom<Vec<String>> for NotifyCommand {
    type Error = EmptyNotifyCommand;

    fn try_from(parts: Vec<String>) -> Result<Self, Self::Error> {
        if parts.first().is_none_or(String::is_empty) {
            return Err(EmptyNotifyCommand);
        }
        Ok(Self(parts))
    }
}

impl From<NotifyCommand> for Vec<String> {
    fn from(command: NotifyCommand) -> Self {
        command.0
    }
}
