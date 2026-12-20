//! Media relay of the CommsCraft server: the Media Relay Authentication Service
//! ([MS-AVEDGEA]) and the relay tokens it issues. Sans-I/O: no sockets, no clock.

#![forbid(unsafe_code)]

pub mod mras;
pub mod token;
pub mod turn;
