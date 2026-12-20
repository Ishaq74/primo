/// Maximum source-file size accepted by text analyzers (32 MiB).
pub(crate) const MAX_SOURCE_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum findings retained by any single analyzer.
pub(crate) const MAX_DIAGNOSTICS_PER_ANALYZER: usize = 25_000;
