use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationBasis {
    Owned,
    WrittenPermission,
}

impl AuthorizationBasis {
    pub fn label(self) -> &'static str {
        match self {
            Self::Owned => "owned network",
            Self::WrittenPermission => "written permission",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorization {
    pub scope: String,
    pub basis: AuthorizationBasis,
    pub authorized: bool,
}

impl Authorization {
    pub fn new(scope: impl Into<String>, basis: AuthorizationBasis, authorized: bool) -> Self {
        Self {
            scope: scope.into(),
            basis,
            authorized,
        }
    }

    pub fn owned(scope: impl Into<String>) -> Self {
        Self::new(scope, AuthorizationBasis::Owned, true)
    }

    pub fn written_permission(scope: impl Into<String>) -> Self {
        Self::new(scope, AuthorizationBasis::WrittenPermission, true)
    }

    pub fn assert_authorized(&self) -> Result<(), AuthorizationError> {
        if !self.authorized {
            return Err(AuthorizationError::NotDeclared);
        }
        if self.scope.trim().is_empty() {
            return Err(AuthorizationError::MissingScope);
        }
        Ok(())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthorizationError {
    #[error("authorization not declared: pass --authorized for networks you own or may audit in writing")]
    NotDeclared,
    #[error(
        "authorization scope is empty: pass --scope \"my network\" or a written scope reference"
    )]
    MissingScope,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorized_owned_scope_passes() {
        let auth = Authorization::owned("Huerta lab");
        assert!(auth.assert_authorized().is_ok());
    }

    #[test]
    fn missing_flag_fails() {
        let auth = Authorization::new("Huerta lab", AuthorizationBasis::Owned, false);
        assert_eq!(
            auth.assert_authorized(),
            Err(AuthorizationError::NotDeclared)
        );
    }

    #[test]
    fn blank_scope_fails() {
        let auth = Authorization::written_permission("  ");
        assert_eq!(
            auth.assert_authorized(),
            Err(AuthorizationError::MissingScope)
        );
    }

    #[test]
    fn written_permission_and_labels() {
        let auth = Authorization::written_permission("Contract #42");
        assert_eq!(auth.basis, AuthorizationBasis::WrittenPermission);
        assert_eq!(auth.basis.label(), "written permission");
        assert!(auth.assert_authorized().is_ok());
        assert_eq!(AuthorizationBasis::Owned.label(), "owned network");
    }
}
