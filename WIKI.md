# Gungnir VFS mount health

If a metadata request returns `SuspectMount`, check the mount before retrying. A path can still appear in the mount table after its server stops responding.

## What the daemon checks

`gungnird` reads the Linux mount table and probes supported network and FUSE mounts, including SSHFS, with `statfs` on separate threads. Local filesystems skip these probes.

| State | What happened | Effect on guarded metadata requests |
| --- | --- | --- |
| Healthy | The mount is new and awaiting its first probe, or the last probe answered promptly. | Proceed. |
| Slow | The probe answered late but within its deadline. | Proceed. |
| Hung | The probe missed its deadline or timed out. | Fail fast with `SuspectMount`. |
| Gone | The probe reported a lost connection or another dead-mount error. | Fail fast with `SuspectMount`. |

Only a reply before the deadline clears the suspect state. A late reply leaves the mount marked Hung until a later probe succeeds in time. A probe that is still blocked keeps its thread until the kernel returns. The monitor avoids starting a second probe for the same mount. Direct filesystem calls by other applications can still block.

## Recover an SSHFS mount

1. Check the mount table from a local directory. Run `findmnt -rnC -t fuse.sshfs -o TARGET,FSTYPE` to list SSHFS targets without walking their contents. An entry only confirms registration.
2. Check the SSHFS service and the connection to its server. If the server is reachable, check that the exported folder itself is usable. On hosts that mount one another, keep the return mount outside the exported tree to avoid recursive traversal.
3. Pause new transfers and account for pending writes. If a normal unmount reports a busy mount, wait for open files to close before restarting the service. If reconnection fails, use the service that owns the mount to remount it once safe. Restarting `gungnird` does not reconnect SSHFS.
4. Confirm the mount is present and a known remote file can be read. Retry the failed operation after the monitor has had time to probe again. Check the destination before retrying a transfer.

An SSHFS transport can reconnect after a stalled read if no writes are pending. The failed read may need to be retried. A frozen SSHFS process or a pending write can still require intervention. The daemon reports mount health independently of the SSHFS service.

For a systemd user service, review `journalctl --user -u gungnird.service -n 50` locally. Remove account names, paths and server details before sharing diagnostics.

## Incomplete Trash listings

An absent trash directory or a missing `files/` directory under an owned trash directory contributes no items. If `files/` exists but `info/` is missing, the daemon reports an incomplete listing and Empty Trash reports a failure. The same applies when ownership or access checks fail. Check the affected directory before retrying.

If Btrfs cannot classify a volume, the daemon omits it and reports an incomplete listing. A recent scan cannot bring back cached descendants of the excluded volume. Check the volume and refresh Trash before retrying a restore or deletion.

The daemon’s Empty Trash request requires a fresh scan. If a scan is already running or times out, the daemon can still empty other reachable trash directories. It leaves cached subvolume entries alone and reports that items may remain. Wait for the scan to finish, refresh Trash and check what remains before retrying.

## Verify a change

Use `./check --install-hook` for pre-commit checks. If a local privacy scanner is configured, the hook runs it before the static checks and reports failures without printing rejected lines.

To verify cross-user isolation, open the GitLab pipeline for the exact commit. In the successful `rust:test-hooks` job, check for `ok   cross-user tests as root`. This final gate runs both tests with a second user even when the earlier unprivileged run skips them.
