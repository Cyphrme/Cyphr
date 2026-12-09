//! Application error type with axum `IntoResponse` integration.
//!
//! Maps internal engine and configuration errors into structured
//! JSON error responses with appropriate HTTP status codes.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

/// Application-level error returned from route handlers.
#[derive(Debug)]
pub struct AppError {
    status: StatusCode,
    message: String,
    /// A stable, machine-readable refusal kind (snake_case) a client may
    /// match on instead of the message; `None` where the status says it all.
    kind: Option<&'static str>,
}

impl AppError {
    /// 500 Internal Server Error.
    pub fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: msg.into(),
            kind: None,
        }
    }

    /// 404 Not Found.
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: msg.into(),
            kind: None,
        }
    }

    /// 400 Bad Request.
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
            kind: None,
        }
    }

    /// 409 Conflict.
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: msg.into(),
            kind: None,
        }
    }

    /// 422 Unprocessable Entity: a well-formed request for what the log
    /// does not hold.
    pub fn unprocessable(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            message: msg.into(),
            kind: None,
        }
    }

    /// 401 Unauthorized.
    ///
    /// For failed authentication: a rejected login (bad signature,
    /// mismatched audience, inactive key, non-Active principal, replayed
    /// or stale request). Route-level 401 enforcement on existing
    /// endpoints is a later concern; this constructor gives the login
    /// handlers a single, correctly-shaped rejection.
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: msg.into(),
            kind: None,
        }
    }

    /// 403 Forbidden.
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: msg.into(),
            kind: None,
        }
    }

    /// 501 Not Implemented.
    ///
    /// For a capability the server genuinely does not offer under its
    /// current configuration (e.g. login/challenge on a server with no
    /// signing identity) -- distinct from 500, which implies a fault the
    /// server should not have hit. A declared capability absence must
    /// never read as a transient server fault.
    pub fn not_implemented(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_IMPLEMENTED,
            message: msg.into(),
            kind: None,
        }
    }

    /// The operator's ceiling on the naked-revoke death set refuses a new
    /// record: storage pressure relieved by refusal (507), logged as a
    /// warning, not a fault.
    pub fn death_set_full(ceiling: u64) -> Self {
        let message = format!("death set is full ({ceiling} keys)");
        tracing::warn!(error = %message, "naked revoke refused: death set at its ceiling");
        Self {
            status: StatusCode::INSUFFICIENT_STORAGE,
            message,
            kind: None,
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        // The client is told only the message; a server fault is otherwise
        // invisible to the operator.
        if self.status.is_server_error() {
            tracing::error!(status = %self.status, error = %self.message, "server error");
        }
        let now = crate::auth::server_now();
        let mut payload = serde_json::json!({
            "error": self.message,
            "now": now,
        });
        if let Some(kind) = self.kind {
            payload["kind"] = kind.into();
        }
        let body = crate::envelope::Envelope::unsigned(payload);
        (self.status, axum::Json(body)).into_response()
    }
}

/// Custom JSON extractor that maps JSON deserialization / body parsing errors into
/// `AppError::bad_request`.
#[derive(Debug, Clone, Copy, Default)]
pub struct AppJson<T>(pub T);

impl<S, T> axum::extract::FromRequest<S> for AppJson<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(req, state).await {
            Ok(value) => Ok(Self(value.0)),
            Err(rejection) => {
                let status = rejection.status();
                // axum's text for a body that parses but does not fit the type
                // quotes the offending value; only a fixed sentence goes back.
                let msg = match &rejection {
                    axum::extract::rejection::JsonRejection::JsonDataError(_)
                    | axum::extract::rejection::JsonRejection::JsonSyntaxError(_) => {
                        "request body is not valid JSON of the expected shape".to_string()
                    },
                    _ => rejection.body_text(),
                };
                if status == StatusCode::PAYLOAD_TOO_LARGE || msg.contains("length limit exceeded")
                {
                    Err(AppError {
                        status: StatusCode::PAYLOAD_TOO_LARGE,
                        message: msg,
                        kind: Some("too_large"),
                    })
                } else {
                    Err(AppError {
                        kind: Some("malformed_body"),
                        ..AppError::bad_request(msg)
                    })
                }
            },
        }
    }
}

/// A query-string extractor whose rejection is the envelope, as
/// [`AppJson`]'s is, not axum's plain text.
#[derive(Debug, Clone, Copy, Default)]
pub struct AppQuery<T>(pub T);

impl<S, T> axum::extract::FromRequestParts<S> for AppQuery<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        match axum::extract::Query::<T>::from_request_parts(parts, state).await {
            Ok(query) => Ok(Self(query.0)),
            // The rejection's text names the field and carries its own parse
            // message, which is how a bare id shows the labelled form.
            Err(rejection) => Err(AppError {
                kind: Some("malformed_query"),
                ..AppError::bad_request(rejection.body_text())
            }),
        }
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.status, self.message)
    }
}

impl std::error::Error for AppError {}

// ========================================================================
// EngineError → AppError mapping
// ========================================================================

impl AppError {
    /// Map a [`cyphr_storage::engine::EngineError`] to an HTTP response.
    ///
    /// Variant mapping:
    /// - `NotFound` → 404
    /// - `InvalidInput`, `MalformedBlob` → 400
    /// - `Ambiguous` → 409 Conflict (the key names several principals)
    /// - `Protocol(cyphr::Error::StateMismatch | cyphr::Error::CommitMismatch)` → 409 Conflict (the
    ///   submitted commit's claimed predecessor state no longer matches the principal's actual
    ///   current state — the signature that a concurrent writer already claimed this principal's
    ///   next write, not that this submission is itself malformed)
    /// - `Protocol(cyphr::Error::Storage(_))` → 500 (infrastructure failure that happened to
    ///   surface through the protocol layer, not a genuine protocol violation)
    /// - `Protocol` (any other wrapped [`cyphr::Error`]) → 422 Unprocessable Entity (valid JSON,
    ///   invalid protocol)
    /// - `Protocol(EmbedUnresolved)` → 503 Service Unavailable (an embedded principal was not
    ///   reached within the follow's budget; retry)
    /// - `InviteSpent` → 409 Conflict (the token was already spent)
    /// - `DataActionsOff` → 501 Not Implemented (the server is set to take only the chain)
    /// - `ActionTooLarge` → 413 Payload Too Large (a data action over the per-action limit)
    /// - `BranchLimit` → 409 Conflict (no branch slot is left for a rival signed by that key)
    /// - `GenesisMismatch` → 409 Conflict (the genesis offered is not the one the principal stands
    ///   on)
    /// - `DeathSetFull` → 507 Insufficient Storage (the naked-revoke death set is at its ceiling)
    /// - `StorageFull`, `FreeSpaceFloor` → 507 Insufficient Storage (the operator's stored-byte
    ///   ceiling or free-space floor refuses the write)
    /// - `DeadKey` → 401 Unauthorized (the signing key was revoked, SPEC 6.4)
    /// - `Errored` → 423 Locked (the principal is in Error, SPEC 15.5: nothing but a fork
    ///   resolution is processed until it is resolved)
    /// - `BlobStore`, `Indexer`, `Load`, `Storage` → 500
    pub fn engine(err: cyphr_storage::engine::EngineError) -> Self {
        use cyphr_storage::engine::EngineError;

        let kind = Self::engine_kind(&err);
        let mapped = match &err {
            EngineError::NotFound(_) => Self::not_found(err.to_string()),
            EngineError::Ambiguous(_) => Self::conflict(err.to_string()),
            EngineError::InvalidInput(_) | EngineError::MalformedBlob(_) => {
                Self::bad_request(err.to_string())
            },
            EngineError::Protocol(cyphr::Error::StateMismatch | cyphr::Error::CommitMismatch) => {
                Self::conflict(err.to_string())
            },
            EngineError::Protocol(cyphr::Error::Storage(_)) => {
                tracing::error!(error = %err, "internal engine error");
                Self::internal("internal storage error")
            },
            // A signer an embedded principal may hold that this node's budget
            // did not reach: no verdict on the commit, nothing recorded, so
            // the caller tries again (503).
            EngineError::Protocol(cyphr::Error::EmbedUnresolved) => Self {
                status: StatusCode::SERVICE_UNAVAILABLE,
                message: err.to_string(),
                kind: None,
            },
            EngineError::BranchLimit { .. } | EngineError::GenesisMismatch(_) => {
                Self::conflict(err.to_string())
            },
            // The operator's death-set ceiling: refusal, never pruning (507).
            EngineError::DeathSetFull { ceiling } => Self::death_set_full(*ceiling),
            // A token is good for one admission: presenting it again
            // conflicts with the spend already recorded.
            EngineError::InviteSpent => Self::conflict(err.to_string()),
            // A capability this server is configured not to offer.
            EngineError::DataActionsOff => Self::not_implemented(err.to_string()),
            EngineError::ActionTooLarge { .. } => Self {
                status: StatusCode::PAYLOAD_TOO_LARGE,
                message: err.to_string(),
                kind: None,
            },
            // The operator's storage ceiling: pressure relieved by refusal,
            // as the dead-key ceiling is (507).
            EngineError::StorageFull { .. } | EngineError::FreeSpaceFloor { .. } => {
                tracing::warn!(error = %err, "write refused: storage limit reached");
                Self {
                    status: StatusCode::INSUFFICIENT_STORAGE,
                    message: err.to_string(),
                    kind: None,
                }
            },
            // Key death at admission (SPEC 6.4) is an auth refusal, never a
            // stale-predecessor 409.
            EngineError::DeadKey { .. } => Self::unauthorized("push signing key was revoked"),
            EngineError::Errored { .. } => Self {
                status: StatusCode::LOCKED,
                message: err.to_string(),
                kind: None,
            },
            EngineError::Protocol(_) => Self {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                message: err.to_string(),
                kind: None,
            },
            // `BlobStore`, `Indexer`, `Load`, `Storage`, and any
            // variant added later (the enum is non-exhaustive): an unclassified
            // engine failure is the server's, never the caller's.
            _ => {
                tracing::error!(error = %err, "internal engine error");
                Self::internal("internal storage error")
            },
        };
        Self { kind, ..mapped }
    }

    /// The machine-readable kind of a refusal the caller can act on, so a
    /// client tells a state mismatch from a reused coz or a malformed one
    /// without reading the message. `None` for a server fault: its cause
    /// is the server's, not the caller's to branch on.
    fn engine_kind(err: &cyphr_storage::engine::EngineError) -> Option<&'static str> {
        use cyphr_storage::engine::EngineError;

        match err {
            EngineError::NotFound(_) => Some("not_found"),
            EngineError::Ambiguous(_) => Some("ambiguous"),
            EngineError::InvalidInput(_) => Some("invalid_input"),
            EngineError::MalformedBlob(_) => Some("malformed_blob"),
            EngineError::BranchLimit { .. } => Some("branch_limit"),
            EngineError::GenesisMismatch(_) => Some("genesis_mismatch"),
            EngineError::StorageFull { .. } => Some("storage_full"),
            EngineError::FreeSpaceFloor { .. } => Some("free_space_floor"),
            EngineError::InviteSpent => Some("invite_spent"),
            EngineError::DataActionsOff => Some("data_actions_off"),
            EngineError::ActionTooLarge { .. } => Some("action_too_large"),
            EngineError::Errored { .. } => Some("errored"),
            EngineError::Protocol(cyphr::Error::Storage(_) | cyphr::Error::EmbedUnresolved) => None,
            EngineError::Protocol(cyphr::Error::StateMismatch) => Some("state_mismatch"),
            EngineError::Protocol(cyphr::Error::CommitMismatch) => Some("commit_mismatch"),
            EngineError::Protocol(cyphr::Error::CozReuse) => Some("coz_reuse"),
            EngineError::Protocol(cyphr::Error::GenesisIncomplete) => Some("genesis_incomplete"),
            EngineError::Protocol(_) => Some("protocol"),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use cyphr_storage::engine::EngineError;

    use super::*;

    /// Backs: a spent invite presented again is a 409 of kind `invite_spent`,
    /// not the 500 catch-all.
    #[test]
    fn a_spent_invite_maps_to_conflict() {
        let mapped = AppError::engine(EngineError::InviteSpent);
        assert_eq!(mapped.status, StatusCode::CONFLICT);
        assert_eq!(mapped.kind, Some("invite_spent"));
    }

    /// Backs the retry contract: a signer an embedded principal the budget
    /// did not reach may hold is a 503 with no kind, never the 422 of an
    /// unknown key.
    #[test]
    fn an_unresolved_member_maps_to_service_unavailable() {
        let mapped = AppError::engine(EngineError::Protocol(cyphr::Error::EmbedUnresolved));
        assert_eq!(mapped.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(mapped.kind, None);
    }

    /// Backs: a data action over the per-action limit is a 413 of kind
    /// `action_too_large`, not the 500 catch-all.
    #[test]
    fn an_oversize_action_maps_to_payload_too_large() {
        let mapped = AppError::engine(EngineError::ActionTooLarge {
            index: 0,
            size: 70_000,
            max: 65_536,
        });
        assert_eq!(mapped.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(mapped.kind, Some("action_too_large"));
    }
}
