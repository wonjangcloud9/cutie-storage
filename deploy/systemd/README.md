# systemd service

`cutie-storage.service` runs the default single-node engine as a dedicated `cutie` user with a read-only view of the system and `/var/lib/cutie-storage` as its only writable path. The unit has not been run in the project's CI. Test it on a non-production host first.

Directives that your systemd version does not know are ignored with a warning in the journal.

## Install

1. Get the binary. Use `cutie-storage` from a release tarball named `cutie-storage-<version>-linux-<arch>.tar.gz` if the [releases page](https://github.com/wonjangcloud9/cutie-storage/releases) has one, or build it from a checkout with `cargo build --locked --release`. Release binaries for Linux are built on Ubuntu 24.04. On a distribution with an older glibc they may not start. Build from source there.

   ```sh
   sudo install -m 0755 cutie-storage /usr/local/bin/cutie-storage
   ```

2. Create the service user and the configuration directory.

   ```sh
   sudo useradd --system --user-group --no-create-home \
     --home-dir /var/lib/cutie-storage --shell /usr/sbin/nologin cutie
   sudo install -d -m 0750 -o root -g cutie /etc/cutie-storage
   ```

3. Install the environment file and set the administrator key pair. Generate the secret with `openssl rand -hex 32`. Choose one of the two modes described in the file.

   ```sh
   sudo install -m 0600 -o root -g root cutie-storage.env.example \
     /etc/cutie-storage/cutie-storage.env
   sudoedit /etc/cutie-storage/cutie-storage.env
   ```

4. Install and start the unit. systemd creates `/var/lib/cutie-storage` with mode 0700 for the `cutie` user.

   ```sh
   sudo install -m 0644 cutie-storage.service /etc/systemd/system/cutie-storage.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now cutie-storage
   ```

5. Check the service.

   ```sh
   systemctl status cutie-storage
   journalctl -u cutie-storage -n 50
   curl -fsS http://127.0.0.1:9000/_health
   ```

   The console is at `/_cutie/` on the same address.

## Security profile

Development mode serves plain HTTP with an unencrypted database. For anything else, configure a security profile as described in the [security manual](https://wonjangcloud9.github.io/cutie-storage/security-en.html).

- Put `profile.json`, the certificate chain, the private key, the database key and the user secret files in `/etc/cutie-storage`, owned by `root:cutie` with mode 0640. Keep a separate backup of the database key. Without it the data cannot be read.
- [The example profile](../../docs/profile.example.json) uses container paths under `/run/cutie`. Change every path to its absolute location under `/etc/cutie-storage`.
- Set `CUTIE_SECURITY_FILE=/etc/cutie-storage/profile.json` in the environment file and remove `CUTIE_INSECURE_HTTP`.
- An existing plaintext database is not converted in place. Follow the migration steps in the security manual before switching.
- The health check then needs TLS: `curl --cacert /path/to/ca.pem https://127.0.0.1:9000/_health`.

The sandbox makes every path outside the data directory read-only and hides device nodes and home directories. A profile that uses `audit_socket`, a `db_key_command` provider or a hardware token may need additional `ReadWritePaths=`, `BindPaths=` or `PrivateDevices=no` in a drop-in.

## Changing the data directory

Run only one server per data directory, and keep it on a local disk. To move it, create the directory for the `cutie` user with mode 0700 and add a drop-in. Do not set `CUTIE_DATA` in the environment file as well, because the environment file takes precedence.

```ini
# /etc/systemd/system/cutie-storage.service.d/data.conf
[Service]
Environment=CUTIE_DATA=/srv/cutie-storage
WorkingDirectory=/srv/cutie-storage
ReadWritePaths=/srv/cutie-storage
```

## Stopping and upgrading

`systemctl stop cutie-storage` sends SIGTERM. The server stops accepting connections and waits up to 8 seconds for open ones. `systemctl show -p ExecMainStatus cutie-storage` shows the exit code. If it is not 0, find the cause in the journal before taking a backup.

Back up before an upgrade, then stop the service, replace `/usr/local/bin/cutie-storage` and start it again. Backup and restore procedures are in the [operations guide](https://wonjangcloud9.github.io/cutie-storage/guide-en.html).
