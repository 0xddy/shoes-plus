// Unified cryptographic connection abstraction
//
// This module provides a common interface for different TLS-like protocols,
// allowing rustls and REALITY to be used interchangeably throughout the codebase.

mod tls_connection;
pub mod tls_deframer;
mod tls_reader_writer;
pub(crate) use tls_connection::{TlsConnection, tls_error};
mod crypto_connection;
mod crypto_handshake;
mod crypto_reader_writer;
mod crypto_tls_stream;

// Re-export core types
pub use crypto_connection::{CryptoConnection, feed_crypto_connection};

pub use crypto_tls_stream::{CryptoTlsStream, TlsReadMode};
// CryptoReader, CryptoWriter, and IoState are used internally within this module
