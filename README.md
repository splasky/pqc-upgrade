# SSH PQC checker and updater

Install uv and OpenSSH, then run `uv sync --locked` to create the project’s
`.venv`. The project is MIT licensed and uses the Python standard library.

```sh
uv run python -m pqc_upgrade
uv run python -m pqc_upgrade --all
uv run python -m pqc_upgrade openwrt
```

The interactive menu checks selected aliases or all aliases, previews updates,
applies updates, and quits. Aliases come from `~/.ssh/config` and its includes.

## Verify default PQC

**Check all** and `--all` open fresh, host-key-verified SSH connections under
the original client KEX settings and summarize PQC, classical, and unverified
results. For example:

```text
Default KEX on new destination connections: 2 PQC, 1 classical, 1 unverified
PQC was not verified by default for every selected host.
```

A classical result triggers a separate PQC-only probe. If that probe succeeds,
the server already supports PQC and the original connection still counts as
classical. A jump host needs its own alias and check to verify that leg. These
checks describe new connections and leave existing sessions in place.

Non-interactive exit codes are `0` when all selected hosts use PQC by default,
`1` when any host uses classical KEX or is unverified, and `2` for input or
local setup errors.

## Platform support

| Remote platform | Checks and diagnostics | Configuration update |
| --- | --- | --- |
| Ubuntu or Debian OpenSSH | Yes | Standard systemd `ssh.service` |
| Arch Linux OpenSSH | Yes | Standard systemd `sshd.service` |
| RHEL 9 or 10 OpenSSH | Yes | Standard systemd `sshd.service`, within the effective RHEL crypto policy |
| OpenWrt Dropbear or OpenSSH | Yes | Read-only support |

An OpenWrt preview identifies the platform and, when visible in the SSH process
tree, the running daemon. Check the alias again after a Dropbear or firmware
upgrade to see whether PQC is now negotiated. The tool preserves existing host
keys and classical KEX support. Unknown or unverified service configuration
requires manual review.

## Authentication and updates

Press Enter at the authentication prompt to use the alias’s SSH settings,
including public-key authentication. Choose `p` for password or
keyboard-interactive login. OpenSSH and remote sudo handle their own prompts.

- **`Permission denied (publickey)`** means the server offered public-key
  authentication. Use the alias’s configured authentication and verify the
  correct identity is available.
- **`sudo is unavailable`** means the session is non-root and cannot elevate
  through sudo. Use an existing root alias for supported updates. Root
  sessions execute directly, and read-only diagnostics use the login identity.
- **Classical KEX** with a successful PQC-only probe points to the normal
  client negotiation settings. If the probe fails, verify the daemon’s KEX
  support and effective policy before deciding whether to upgrade the daemon.

Updates display the current and proposed KEX lists and require confirmation.
The tool backs up and validates the configuration, arms a five-minute remote
rollback timer, then reloads the SSH service. It commits the update after a
separate connection negotiates PQC and logs in with the same authentication
settings. If verification fails, the tool attempts immediate restoration. The
remote timer can restore the configuration after a lost management connection.
The rollback state lives under `/run/pqc-upgrade` and depends on systemd.

## Local verification

Run `uv run python -m unittest discover -s tests`. The tests exercise
negotiation classification, summaries, authentication dispatch, and the
read-only OpenWrt path. Live platform updates and timed rollback still require
end-to-end verification on disposable hosts.

## Git in the initial workspace

This workspace stores Git metadata in `.git-local` because its `.git` mount
is read-only. Use `git --git-dir=.git-local --work-tree=. status` from the
project root. Normal clones use the default Git layout.
