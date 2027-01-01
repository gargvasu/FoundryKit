# Generic Deployment & Operations Guide

Portable instructions for deploying any FoundryKit application to Linux ARM64 (e.g., Raspberry Pi 5) or AMD64 private VPS hosts. Keep personal hostnames, domains, paths, and credentials strictly outside Git.

## 1. Architecture

- One non-root distroless container per app, read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`.
- Loopback-bound port (`127.0.0.1:8080`) behind a local HTTPS reverse proxy (Caddy).
- Local persistent SQLite directory (`/data/db`, NVMe preferred — **never** Nextcloud/WebDAV/NFS).
- Optional object storage directory (`/data/storage`) or Nextcloud WebDAV over HTTPS.
- Read-only secrets mount (`/run/secrets`, mode `0600` files inside `0700` dir).
- Host-only `foundry-admin` binary stays on the host (never copied into the container image).

## 2. Networking & HTTPS

- **Tailscale-first private access:** bind container to `127.0.0.1:<port>` and front with `deploy/caddy/Caddyfile.private`.
- **Custom domain via Cloudflare DNS:** use `deploy/caddy/Caddyfile.cloudflare-dns` with a scoped DNS token stored in `/run/secrets`.

## 3. Passkeys & Sign in with Apple

- WebAuthn requires HTTPS and exact `RP_ID == host(ORIGIN)` (plain HTTP allowed only for `localhost`/`127.0.0.1`).
- Apple login requires a Services ID, return URL `https://<host>/api/v1/auth/apple/callback`, and PKCS#8 `.p8` key mounted read-only via `APPLE_PRIVATE_KEY_FILE`.
- Emergency recovery: run `sudo foundry-admin <db-path> auth emergency-reset` directly on the host. Note: unrestricted root or Docker privileges can bypass ordinary application-level controls.

## 4. Backup, Restore & Upgrades

1. Take a pre-upgrade encrypted backup (`scripts/backup.sh`).
2. Pull/build the new container image tag (`deploy/Dockerfile`).
3. Update `APP_IMAGE` in the private host `.env` and run `scripts/deploy.sh update`.
4. Verify `/healthz` (container liveness is independent of remote Nextcloud availability).
5. On rollback, restore the previous image tag (and use `scripts/restore.sh` only if DB state must roll back; post-restore token revocation runs automatically).
