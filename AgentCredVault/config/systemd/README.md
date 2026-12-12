# systemd units for cvstore / cvproxyd

Two units:

| Unit | Binary | Backend / role |
|---|---|---|
| `cvstore.service` | `/opt/credsvault/bin/cvstore` | **security_gateway backend** (`vault-sg`) |
| `cvproxyd.service` | `/opt/credsvault/bin/cvproxyd` | transparent credential proxy |

For deployments that install into a versioned release directory, the RPM
also ships `config/systemd/*.service.tmpl`; those are the same units with
`__EXEC__`, `__CONFIG__`, `__RUN__`,
`__RUN_NAME__` and `__DATA__` placeholders for the
deployment layer to render. `RUN_NAME` is `RUN` relative to `/run`, because
systemd creates `RuntimeDirectory` under `/run`.

They assume the following path layout:

| Path | Purpose |
|---|---|
| `/opt/credsvault/bin/` | binaries |
| `/var/lib/cvstore/vault-sg/` | SG-backend encrypted Vault |
| `/var/lib/cvstore/data/` | legacy file-backend records, not used by SG |
| `/run/credsvault/store.sock` | cvstore CSIP socket |
| `/etc/credsvault/cvproxyd.json` | cvproxyd bootstrap config |
| `/etc/credsvault/cvstore.json` | cvstore backend config (`sg`) |
| `/etc/credsvault/tls/ca.crt`, `ca.key`, `1.bin`, `/var/lib/credsvault/2.bin` | MITM CA (wrapped key + shards) |
| `/run/credsvault/`, `/var/log/credsvault/` | CredsVault sockets and audit log |

The backend is selected at **runtime** by `/etc/credsvault/cvstore.json`.
All backends are compiled into the same `cvstore` binary; there are no
backend feature flags. `cvstore.service` is configured for SG and allows
`AF_UNIX AF_INET AF_INET6` so the SG child can reach etcd.

On hosts without systemd, use `scripts/credsvault-supervisor.sh up` instead:
it starts `cvstore`, waits for `store.sock`, starts `cvproxyd`, and restarts
either process if it exits. `down` stops both and cleans up the capture
rules. `status` reports the local process state.

## 1. Build and install (SG backend)

```bash
cargo build --release
sudo install -d -o root -g root -m 0755 /opt/credsvault/bin
sudo install -m 0755 target/release/cvstore  /opt/credsvault/bin/cvstore
sudo install -m 0755 target/release/cvproxyd /opt/credsvault/bin/cvproxyd
sudo install -m 0755 target/release/cvctl    /opt/credsvault/bin/cvctl
sudo install -d -o root -g root -m 0700 /var/lib/cvstore/vault-sg
```

SG also needs the Python bridge and etcd; see section 4.

### Generate the MITM CA (if you do not have one)

```bash
sudo install -d -m 0700 /etc/credsvault/tls
sudo /opt/credsvault/bin/cvctl ca --out-dir /etc/credsvault/tls
```

This creates `ca.crt`, `ca.pem`, the wrapped `ca.key`, `1.bin` and the fixed
`/var/lib/credsvault/2.bin`; the private key is generated in memory and never
written as PEM. Running the same command when `ca.key` already exists
re-wraps that CA under fresh shards instead of generating a new key; pass
`--oldkey` to do so. Pass `--newkey` to force a new CA key pair and certificate
(this replaces the CA; agents must be given the new `ca.pem`). The re-wrap
removes the old `ca.key`, `1.bin` and `2.bin` before writing the new set. It is
not atomic: if interrupted, startup fails on the missing or mismatched files,
and the CA must be reset manually with `cvctl ca --newkey`.
Back up the container and both shards after generation; losing any one makes
the CA private key unrecoverable.

Defaults: ECDSA P-256 / SHA-256, 10-year validity, CN
`AgentCredsVault MITM CA`; `--cn`, `--days`, `--curve P-256|P-384` and
`--oldkey` are available. `ca.pem` is the certificate to distribute to
agents/guests; the private key stays at 0600.

`cvproxyd` needs `/etc/credsvault/cvproxyd.json` and the CA files. Render
`config/cvproxyd.deploy.template.json` (replace the `__*` and gVisor
placeholders) and provision the CA files yourself.

## 2. Install and start

The canonical units are the templates in `config/systemd/`; render the
deployment paths before installing:

```bash
render_unit() {
    sed -e 's|__EXEC__|/opt/credsvault|g' \
        -e 's|__CONFIG__|/etc/credsvault|g' \
        -e 's|__RUN__|/run/credsvault|g' \
        -e 's|__RUN_NAME__|credsvault|g' \
        -e 's|__DATA__|/var/lib/cvstore|g' "$1"
}
render_unit config/systemd/cvstore.service.tmpl  | sudo tee /etc/systemd/system/cvstore.service  >/dev/null
render_unit config/systemd/cvproxyd.service.tmpl | sudo tee /etc/systemd/system/cvproxyd.service >/dev/null
sudo chmod 0644 /etc/systemd/system/cvstore.service /etc/systemd/system/cvproxyd.service
sudo systemctl daemon-reload
sudo systemctl enable --now cvstore.service
sudo systemctl enable --now cvproxyd.service
```

`cvproxyd.service` has `Wants=cvstore.service` and `After=cvstore.service`, so
starting both from boot orders cvstore first. If cvstore crashes at runtime,
`cvproxyd` keeps serving the credentials already loaded in memory; only the
management/write path fails.

## 3. Verify

```bash
systemctl status cvstore.service cvproxyd.service
journalctl -u cvstore.service -f
journalctl -u cvproxyd.service -f
test -S /run/credsvault/store.sock && echo store-ok
test -S /run/credsvault/mgmt.sock && echo mgmt-ok
```

Expected cvstore log:

```text
cvstore: listening on /run/credsvault/store.sock (allow_uid=Some(0), data backend ready)
```

## 4. SG backend setup (formal deployment)

1. Install the Python bridge and pin its dependencies:

   ```bash
   sudo python3.11 -m pip install 'security-gateway==<pinned>' etcd3gw
   sudo install -d -m 0755 /opt/credsvault/current/lib
   sudo install -m 0644 crates/cvstore/scripts/sgvaultd.py /opt/credsvault/current/lib/sgvaultd.py
   ```

   The `sg` child currently runs as root. A dedicated uid/gid can be set with
   `backend_config.uid` / `backend_config.gid`; omitted values keep the child
   at cvstore's uid.

2. Install the etcd node identity:

   ```bash
   sudo install -d -o root -g root -m 0700 /etc/credsvault/etcd
   # /etc/credsvault/etcd/node.crt, node.key, node-ca.pem: ECDSA P-256
   ```

   `security_gateway` rejects RSA node identities; use an ECDSA P-256 key.
   The namespace must be dedicated to this vault (`credsvault-sg` here):
   reusing a namespace that still holds mint/handover state can make
   `Vault.open` hang.

3. Generate `/etc/credsvault/cvstore.json` from
   `config/cvstore.sg.template.json` (mode 0600), replacing its placeholders
   with the current paths and etcd settings. The unit expects this file to exist;
   a missing config makes `cvstore` fail closed.

   The two backends use different data sets (`data/` vs `vault-sg/`) and
   switching does not migrate automatically; there is no migration tool.
   Recreate credentials after a switch (seed file or
   `cvctl credential add`).

## 5. Credential seed file (optional)

`cvproxyd` can import a subset of credentials at startup. Add one path to
`/etc/credsvault/cvproxyd.json`:

```json
"bootstrap_credentials_file": "/etc/credsvault/credentials.seed.json"
```

The seed file is a separate 0600 root-owned document (a template lives at
`config/creds.seed.example.json`):

```json
{
  "schema_version": 1,
  "credentials": [
    {
      "name": "openai-prod",
      "type": "https",
      "user_id": "deploy",
      "user_name": "deploy",
      "real_cred": "<real-secret>",
      "allowed_hosts": ["api.openai.com"],
      "fake_cred": "fcred-0198a7c4d2f37a8e9b1c5d6e7f8a9b0c"
    }
  ]
}
```

Semantics:

- add missing credentials by `name` on every startup; an existing name is
  skipped, so the admin remains authoritative. Deleting a seeded credential
  via admin while the seed file still lists it will re-create it on the next
  restart; remove it from the seed file first;
- `fake_cred` is optional; when omitted it is generated and can be read with
  `cvctl dump` (or `GET /v1/credentials/list`);
- `user_id` / `user_name` default to `bootstrap`;
- only creation: the seed never updates or deletes;
- a missing seed file is a warning; invalid content or wrong permissions fail
  startup;
- the file is kept at 0600.

The same seed file can be imported into a running daemon without a restart:

```bash
sudo cvctl credential import --file /etc/credsvault/credentials.seed.json
```

It keeps the add-missing-by-name semantics and honors an explicit `fake_cred`
(pass `--ignore-fake-cred` to let the daemon allocate new keys instead).

Install the seed file and point the bootstrap config at it:

```bash
sudo install -o root -g root -m 0600 /path/to/credentials.seed.json \
    /etc/credsvault/credentials.seed.json
```

Then add `"bootstrap_credentials_file": "/etc/credsvault/credentials.seed.json"`
to `/etc/credsvault/cvproxyd.json`. Under systemd, `ProtectSystem=strict` still
allows reading it from `/etc`.

## 6. Notes and caveats

- **One process manager.** The units are the supported deployment path; do not
  also launch `cvproxyd` by hand while systemd owns it.
- **No daemon state file.** `cvproxyd` no longer reads or writes
  `/var/lib/credsvault/daemon.json`; the MITM CA must be provisioned at
  `ca_cert_file` / `ca_key_file`. The legacy inline-CA fallback has been
  removed.
- **Capture cleanup.** `cvproxyd` removes its netfilter rules on normal exit,
  but a SIGKILL/OOM bypasses that;
  `ExecStopPost=-... uninstall-capture --config /etc/credsvault/cvproxyd.json`
  is the safety net. The leading `-` prevents a cleanup failure from marking a
  successful stop as failed. `capture.lock` and `cvproxyd.lock` are placed next
  to `mgmt_socket`, so moving the runtime directory moves the locks with it.
- **Root is required in V1.** `cvstore` needs root because `FsApi::open`
  requires the data root to be owned by the service uid; `cvproxyd` needs root
  for the transparent listener and iptables.
- **The legacy file backend stores credentials in plaintext** under
  `/var/lib/cvstore/data/`. The formal deployment is SG; if file mode is used,
  protect the directory and backups accordingly.
- **Backups**: SG backend = `/var/lib/cvstore/vault-sg/` (`vault.db` +
  `secrets/`, stop cvstore first or include the SQLite WAL); file backend =
  `/var/lib/cvstore/data/`.
- **`RestrictAddressFamilies`** for cvproxyd includes `AF_NETLINK` because it
  drives iptables; if you switch away from capture, it can be reduced.
  `cvstore.service` needs `AF_UNIX AF_INET AF_INET6`: the SG child reaches
  etcd over TCP, while file mode only needs `AF_UNIX`.
- **Upgrades**: replace the binaries, then
  `systemctl restart cvstore.service cvproxyd.service`. The backend is chosen
  by `cvstore.json`; there are no backend build flags.
- Unit syntax can be checked with:

  ```bash
  systemd-analyze verify /etc/systemd/system/cvstore.service /etc/systemd/system/cvproxyd.service
  ```
