//! Shared CLI services used by the command line and Olem Desktop.
pub mod doctor;
pub mod migration;
pub mod projects;
pub mod statistics;
pub mod update;

#[cfg(test)]
#[path = "../../test-support/cache.rs"]
mod test_cache;
