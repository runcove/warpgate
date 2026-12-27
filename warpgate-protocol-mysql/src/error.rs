use std::error::Error;

use warpgate_common::WarpgateError;
use warpgate_database_protocols::error::Error as SqlxError;
use warpgate_database_protocols::mysql::protocol::response::ErrPacket;
use warpgate_tls::{MaybeTlsStreamError, RustlsSetupError};

use crate::stream::MySqlStreamError;

#[derive(thiserror::Error, Debug)]
pub enum MySqlError {
    #[error("protocol error: {0}")]
    ProtocolError(String),
    #[error("sudden disconnection")]
    Eof,
    #[error("server doesn't offer TLS")]
    TlsNotSupported,
    #[error("client doesn't support TLS")]
    TlsNotSupportedByClient,
    #[error("TLS setup failed: {0}")]
    TlsSetup(#[from] RustlsSetupError),
    #[error("TLS stream error: {0}")]
    Tls(#[from] MaybeTlsStreamError),
    #[error("Invalid domain name")]
    InvalidDomainName,
    #[error("sqlx error: {0}")]
    Sqlx(#[from] SqlxError),
    #[error("MySQL stream error: {0}")]
    MySqlStream(#[from] MySqlStreamError),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("packet decode error: {0}")]
    Decode(Box<dyn Error + Send + Sync>),
    #[error("RSA public key: {0}")]
    RsaPublicKey(#[from] rsa::pkcs8::spki::Error),
    #[error("RSA: {0}")]
    Rsa(#[from] rsa::Error),
    #[error("UTF-8: {0}")]
    Utf8(#[from] std::str::Utf8Error),
    #[error(transparent)]
    Warpgate(#[from] WarpgateError),
}

impl MySqlError {
    pub fn decode(err: SqlxError) -> Self {
        match err {
            SqlxError::Decode(err) => Self::Decode(err),
            _ => Self::Sqlx(err),
        }
    }

    /// An error the target answered with, without its message, which can name the
    /// account Warpgate signs in with.
    pub fn from_target(failed: &str, error: &ErrPacket) -> Self {
        Self::ProtocolError(format!(
            "{failed}: error {}, SQL state {:?}",
            error.error_code, error.sql_state
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_error_is_shown_without_its_message() {
        let error = MySqlError::from_target(
            "handshake failed",
            &ErrPacket {
                error_code: 1045,
                sql_state: Some("28000".into()),
                error_message: "Access denied for user 'marker'@'10.0.0.1'".into(),
            },
        );
        assert_eq!(
            error.to_string(),
            r#"protocol error: handshake failed: error 1045, SQL state Some("28000")"#
        );
    }
}
