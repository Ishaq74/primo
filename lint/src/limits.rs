/// Maximum source-file size accepted by text analyzers (32 MiB).
pub(crate) const MAX_SOURCE_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum findings retained by any single analyzer.
pub(crate) const MAX_DIAGNOSTICS_PER_ANALYZER: usize = 25_000;

/// Maximum aggregate source bytes retained for one Unix FixEngine recovery transaction (256 MiB).
#[cfg(unix)]
pub(crate) const MAX_FIX_BACKUP_BYTES: u64 = 256 * 1024 * 1024;
