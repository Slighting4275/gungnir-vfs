# Changelog

## Unreleased

### Fixed

- Empty Trash skips cached Btrfs subvolumes when a fresh scan cannot finish. It reports incomplete results and leaves those items in place.
- Trash discovery no longer reuses cached subvolumes from excluded Btrfs roots. Listing, deletion and restoration use the current eligible volumes.
- Trash scans report incomplete results when Btrfs cannot classify a volume. Unverified volumes remain excluded.
- Restored trash discovery on Btrfs kernels that return status 1 with valid subvolume information. Snapshots, read-only subvolumes and empty results remain excluded.
- Restored client builds on recent Zig nightlies by pinning the external C translator and isolating its package cache.

### Development

- Moved Trash discovery, subvolume caching and directory checks into one module. Listing and Empty Trash check each directory as they reach it.
- Added tests for a stalled scan with cached items and for the distinction between missing and unusable trash directories.
- The pre-commit hook now runs the configured privacy check before static checks. Rejected content stays out of hook output.

### Documentation

- Clarified SSHFS reconnection limits and how to verify the root-only cross-user tests in CI.
- Clarified the initial mount state and how late probe replies affect recovery.
- Documented how to interpret mount health states and recover an SSHFS connection after a `SuspectMount` error.
- Clarified which metadata requests the daemon protects and how to check a mount before retrying a transfer.
