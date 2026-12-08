# auth-service

User accounts and authentication for the YIEMN platform: signup, login, rotating refresh tokens, logout, and profile (including an icon: preset or photo). Rust (axum + tokio), DynamoDB, Docker, Kubernetes.

Built to scale horizontally to millions of users: the service is stateless, every database access is a single-key lookup, and other services verify access tokens locally without calling this one.

## Quick start

```bash
# Zero dependencies (in-memory store):
make run-memory
# Same, over HTTPS on https://localhost:8443 (self-signed):
make run-https
# Full stack with DynamoDB Local:
make up
# Tests (no AWS needed):
make test
```

The Docker image builds from the code in the GitHub repo (`ggamble22/YIEMN_server`), not your local files. It uses `main` by default. To build another branch, tag or commit, set `GIT_REF`:

```bash
GIT_REF=my-branch docker compose up --build                       # bash
$env:GIT_REF="my-branch"; docker compose up --build              # PowerShell
docker build -t auth-service --build-arg GIT_REF=my-branch .      # image only
```

With Docker Compose the service runs over **HTTPS** at `https://localhost` (port 443, using a self-signed certificate made at startup, so browsers and `curl` will warn; use `curl -k`). See [HTTPS](#https).

Local changes must be pushed to GitHub before a Docker build sees them. For a quick local loop, use `cargo run` / `cargo test` instead.

```bash
curl -s localhost:8080/v1/auth/signup -H 'content-type: application/json' \
  -d '{"email":"ada@example.com","password":"correct horse battery","display_name":"Ada","role":"student"}'
```

## API

All errors share one shape: `{"error": {"code": "...", "message": "..."}}`.

| Method | Path | Auth | Body | Success |
|---|---|---|---|---|
| POST | `/v1/auth/signup` | – | `email, password, display_name, role?, icon?` | 201 user + tokens |
| POST | `/v1/auth/login` | – | `email, password` | 200 user + tokens |
| POST | `/v1/auth/refresh` | – | `refresh_token` | 200 new token pair |
| POST | `/v1/auth/logout` | – | `refresh_token` | 204 |
| POST | `/v1/auth/logout-all` | Bearer | – | 204 |
| GET | `/v1/users/me` | Bearer | – | 200 user |
| PATCH | `/v1/users/me` | Bearer | `display_name?`, `icon?` | 200 user |
| PUT | `/v1/users/me/photo` | Bearer | raw image bytes (JPEG/PNG/WebP, ≤ 5 MiB) | 200 user |
| GET | `/v1/users/icons` | – | – | 200 `{"icons": [...], "photo_upload_enabled": true}` |
| GET | `/v1/photos/{key}` | – | – | 200 `image/jpeg` (the URL in a user's `icon`) |
| GET | `/healthz` | – | – | liveness |
| GET | `/readyz` | – | – | readiness (checks DynamoDB) |
| GET | `:9090/metrics` | – | – | Prometheus (internal port, never public) |
| GET | `:9090/admin` | – | – | Admin dashboard page (internal port; see [Admin dashboard](#admin-dashboard)) |
| GET | `:9090/v1/admin/status` | Admin token | – | Server, database and activity status |
| GET | `:9090/v1/admin/users` | Admin token | `?limit=&cursor=` or `?email=` / `?id=` | Page of accounts, or one lookup |
| GET | `:9090/v1/admin/users/{id}` | Admin token | – | One account and its signed-in devices |

Roles: `student` (default), `parent`, `educator`. `admin` cannot be self-assigned.

**Icons.** A user's icon is optional and is either a preset or a photo:

```json
"icon": null
"icon": { "type": "preset", "id": "owl" }
"icon": { "type": "photo",  "url": "https://cdn.example.com/v1/photos/avatars/<user>/<random>.jpg" }
```

- **Preset:** pick from `GET /v1/users/icons` (`fox`, `owl`, `rocket`, …); the frontend maps each id to artwork. Set at signup (`"icon": "owl"`) or with `PATCH /v1/users/me`. Change the set with `USER_ICONS`.
- **Photo:** `PUT /v1/users/me/photo` with the image file as the body:
  ```bash
  curl -X PUT localhost:8080/v1/users/me/photo -H "authorization: Bearer $TOKEN" \
    -H 'content-type: image/jpeg' --data-binary @me.jpg
  ```
  Uploading again replaces the photo.
- **Remove / switch:** `PATCH /v1/users/me` with `"icon": null` or `"icon": "fox"`. Leaving `icon` out keeps it. The old photo is deleted from storage whenever it is replaced or removed.

What happens to an uploaded photo:
1. **Re-encoded from raw pixels.** This strips all metadata, including **EXIF GPS location**, which matters when a child takes a selfie at home. It also means we only ever store and serve a plain JPEG, never the uploaded bytes.
2. **Auto-rotated, centre-cropped and resized** to 256×256 (~10–30 KB).
3. **Screened** with AWS Rekognition content moderation (nudity, violence, drugs, hate symbols…). A flagged photo returns `422 photo_rejected` and is never stored. The reason is deliberately not shown, so the filter can't be probed.
4. **Stored** in a private S3 bucket under a fresh random key. Keys can't be guessed or enumerated, and objects are immutable, so they're cached forever.

Errors: `400` for unreadable or unsupported images, or images smaller than 64×64 or larger than 6000×6000; `413` if over `PHOTO_MAX_BYTES`; `403` if the user's role isn't in `PHOTO_ICON_ROLES`. Decoding runs on the blocking pool behind a per-pod limit (`MAX_CONCURRENT_PHOTO_JOBS`), with decoder memory caps against decompression bombs.

Token response:

```json
{ "access_token": "eyJ…", "refresh_token": "<user>.<session>.<secret>", "token_type": "Bearer", "expires_in": 900 }
```

## How it works

**Access tokens** are HS256 JWTs (15 min) with `sub` (user id), `role`, `iss`, `exp`, `jti`. Any service in the ecosystem validates them with the shared secret, so auth never becomes a per-request bottleneck.

**Refresh tokens** are opaque, 256-bit random, and rotate on every use. Only a SHA-256 of the secret is stored. Replaying an already-used token is treated as theft and revokes that session for everyone holding it. Rotation is a conditional write, so two concurrent refreshes can't both win.

**Passwords** use Argon2id. Hashing runs on the blocking thread pool behind a semaphore so login spikes can't stall the async runtime or blow up pod memory. Login always runs a hash, even for unknown emails, and returns the same 401 for every failure, so attackers can't tell which emails exist.

### DynamoDB layout (single table)

| Item | `pk` | `sk` |
|---|---|---|
| User profile (incl. `icon` preset id **or** `icon_photo_key`) | `USER#<id>` | `PROFILE` |
| Email reservation | `EMAIL#<email>` | `EMAIL` |
| Session | `USER#<id>` | `SESSION#<session_id>` |

Photos themselves live in S3, not DynamoDB. Signup writes the profile and email reservation in one transaction, which is how email uniqueness is guaranteed. Expired sessions are removed by DynamoDB TTL at no cost. There are no scans or GSIs; all reads are point lookups or a query within one user's partition.

### Code map

```
src/
  main.rs            startup, public + internal servers, graceful shutdown
  admin/             admin dashboard: page (index.html), status + accounts API
  lib.rs             router + middleware stack
  config.rs          env-var config
  routes/            HTTP handlers (auth, users, health)
  auth/              passwords, JWTs, refresh tokens, AuthUser extractor
  repo/              Repo trait + DynamoDB and in-memory implementations
  media/             photo processing, storage (S3 / memory), moderation (Rekognition / off)
  aws.rs             shared AWS SDK config
  middleware/        rate limiting, Prometheus metrics
tests/api.rs         end-to-end API tests
```

Handlers only see the `Repo`, `PhotoStore` and `Moderator` traits, so the storage engine can change without touching business logic, and tests run in milliseconds against the in-memory store.

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `JWT_SECRET` | **required** | ≥ 32 bytes. `openssl rand -base64 48` |
| `STORAGE_BACKEND` | `dynamodb` | `memory` for local hacking only |
| `DYNAMODB_TABLE` | `auth` | |
| `DYNAMODB_ENDPOINT` | – | e.g. `http://localhost:8000` for DynamoDB Local |
| `AWS_REGION` | – | Credentials come from the standard AWS chain (IRSA in EKS) |
| `JWT_ISSUER` | `auth-service` | Validated on every token |
| `ACCESS_TOKEN_TTL_SECS` | `900` | |
| `REFRESH_TOKEN_TTL_SECS` | `2592000` | 30 days, sliding |
| `RATE_LIMIT_PER_MINUTE` | `30` | Per IP on signup/login/refresh, per pod. `0` disables |
| `TRUST_FORWARDED_FOR` | `false` | Use right-most `X-Forwarded-For` hop. Enable only behind one trusted proxy |
| `CORS_ALLOWED_ORIGINS` | – | Comma-separated |
| `MAX_CONCURRENT_HASHES` | CPUs × 2 | Argon2 concurrency cap per pod |
| `USER_ICONS` | 16 built-in ids | Comma-separated icon ids (a-z, 0-9, `-`). Removing one is safe: clients fall back to a default |
| `PHOTO_STORAGE` | `s3` | `memory` for local runs only |
| `PHOTO_BUCKET` | – | Required when `PHOTO_STORAGE=s3` |
| `S3_ENDPOINT` | – | For S3-compatible stores (MinIO, LocalStack) |
| `PHOTO_PUBLIC_BASE_URL` | `/v1/photos` | Prefix of photo URLs given to clients. In production, a CDN in front of `/v1/photos` |
| `PHOTO_MAX_BYTES` | `5242880` | Upload limit (5 MiB). Keep the ingress body size above this |
| `PHOTO_MODERATION` | `rekognition` | `off` for local runs only — never in production |
| `PHOTO_MODERATION_MIN_CONFIDENCE` | `60` | Rekognition label confidence (0–100) that rejects a photo. Lower = stricter |
| `PHOTO_ICON_ROLES` | all roles | Who may upload photos, e.g. `parent,educator`. Everyone can still use presets |
| `MAX_CONCURRENT_PHOTO_JOBS` | `2` | Image decodes per pod (each up to ~100 MiB) |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | – | Serve HTTPS with this certificate and key (PEM). Reloaded automatically when the files change. See [HTTPS](#https) |
| `TLS_SELF_SIGNED` | `false` | Generate a certificate at startup. Local development only |
| `TLS_SELF_SIGNED_HOSTS` | `localhost,127.0.0.1` | Names the self-signed certificate is valid for |
| `ADMIN_PUBLIC` | `false` | Also serve the dashboard at `/admin` on the public HTTPS port. Needs a real (non-development) `ADMIN_TOKEN` |
| `ADMIN_TOKEN` | – | Enables the admin dashboard; at least 32 characters (`openssl rand -base64 32`). Unset = disabled |
| `BIND_ADDR` / `METRICS_ADDR` | `0.0.0.0:8443` with TLS, else `0.0.0.0:8080` / `:9090` | |
| `LOG_FORMAT` | `json` | `pretty` for local |

## HTTPS

The server can terminate TLS itself, on port **8443** by default:

| Setting | Result |
|---|---|
| `TLS_CERT_PATH` + `TLS_KEY_PATH` | HTTPS with your certificate (PEM chain + private key, e.g. Let's Encrypt or a mounted Kubernetes TLS secret) |
| `TLS_SELF_SIGNED=true` | HTTPS with a certificate generated at startup for `TLS_SELF_SIGNED_HOSTS` (default `localhost,127.0.0.1`). Local development only |
| neither | Plain HTTP on 8080 |

It listens on 8443 rather than 443 because the container runs as a non-root user, and ports below 1024 need extra privileges. Map 443 to it instead: Docker Compose publishes `443:8443`, so `https://localhost` works.

### Let's Encrypt on a single server (Docker Compose)

For a server you run yourself with Docker Compose (a VPS or a machine with a public IP), one script gets a free, trusted certificate and keeps it renewed.

**Before you run it:** point your domain's DNS at the server, and open ports **80** and **443** to it (firewall, router port forwarding, or cloud security group). Let's Encrypt checks you own the domain over port 80.

```bash
# Linux / macOS / WSL / Git Bash
./scripts/letsencrypt.sh api.example.com you@example.com --staging   # test run first
./scripts/letsencrypt.sh api.example.com you@example.com             # real certificate
```
```powershell
# Windows PowerShell
.\scripts\letsencrypt.ps1 api.example.com you@example.com -Staging
.\scripts\letsencrypt.ps1 api.example.com you@example.com
```

Do the `--staging` run first. Let's Encrypt limits real certificates to a few per week for each domain, and a test run doesn't count. Staging certificates aren't trusted by browsers; the second run swaps in the real one.

What the script does:
1. **Creates `.env`** with strong random `JWT_SECRET` and `ADMIN_TOKEN` values (keeping any already there), and sets `COMPOSE_FILE` so `docker compose` always includes `docker-compose.letsencrypt.yml` from then on.
2. **Gets the certificate** with certbot, which answers Let's Encrypt's check on port 80.
3. **Starts everything** with `docker compose up -d`.

**Staying up to date:** the `certbot` service runs alongside the server and checks twice a day, renewing when the certificate is within 30 days of expiring (certificates last 90 days). After a renewal, a hook copies the new files to a shared volume, and the server loads them within a minute **without restarting**. Check with `docker compose logs certbot`. Renewal only happens while the stack is running, so keep it running (or restart it with `docker compose up -d` after a reboot; the services restart automatically if Docker does).

The Let's Encrypt add-on also locks the server down for the internet: the database port is no longer published, the internal port (metrics and admin dashboard, plain HTTP) is meant for your local network only, so don't forward port 9090 in your router or cloud firewall (from elsewhere use `https://<your-domain>/admin` or `ssh -L 9090:localhost:9090 you@server`), and the development secrets in `docker-compose.yml` are replaced by the ones in `.env`.

> This Compose setup still uses **DynamoDB Local in memory** and **in-memory photo storage**, so accounts and photos are lost whenever the containers restart. Before real users sign up, point it at AWS DynamoDB and S3 (`DYNAMODB_ENDPOINT` unset, real AWS credentials, `PHOTO_STORAGE=s3`, `PHOTO_MODERATION=rekognition`), or deploy with Kubernetes.

**In Kubernetes, TLS is handled by the ingress** (cert-manager certificate on `auth.example.com`), and pods stay on plain HTTP inside the cluster. To encrypt that hop too, mount a TLS secret, set `TLS_CERT_PATH`/`TLS_KEY_PATH`, switch the probes to `scheme: HTTPS` on port 8443, and add `nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"` to the ingress.

The internal port (9090: metrics and the admin dashboard) stays plain HTTP; it's only reachable from inside the cluster or through `kubectl port-forward`.

## Admin dashboard

A read-only web page showing server health, database status, activity counters and the stored accounts (with each account's signed-in devices). It never shows password or token hashes.

- **Turn it on** by setting `ADMIN_TOKEN` (at least 32 characters). Without it, the dashboard doesn't exist (404).
- **Where:** `/admin` on the **internal port** (9090), next to `/metrics`. With Docker Compose: <http://localhost:9090/admin> on the server, or `http://<server-ip>:9090/admin` from another computer on the same network (Docker publishes 9090 on all interfaces; allow it through the server's firewall if needed). Sign in with `ADMIN_TOKEN`: set your own in `.env` (`ADMIN_TOKEN=<long random value>`); otherwise the development value in `docker-compose.yml` is used, which anyone can read in this repo.
- **Keep 9090 on your local network.** It's plain HTTP, so don't forward it in your router or open it in a cloud firewall. For access over the internet, use the HTTPS address below or an SSH tunnel.
- **On the public HTTPS address too** (optional): set `ADMIN_PUBLIC=true` and the dashboard is also at `https://<your-domain>/admin`. The Let's Encrypt setup turns this on (set `ADMIN_PUBLIC=false` in `.env` to turn it off). The server refuses to start with `ADMIN_PUBLIC=true` and the development token from this repo, since anyone can read that. After 10 wrong tokens in a minute from one address, that address is blocked for the rest of the minute.
- **In Kubernetes** it isn't exposed to the internet. Reach it through an encrypted tunnel:
  ```bash
  kubectl -n auth port-forward deploy/auth-service 9090:9090
  # then open http://localhost:9090/admin
  ```
- **What it shows:** status and uptime, HTTPS mode, database reachability and latency, item count and table size (DynamoDB updates these about every 6 hours), request/sign-up/login/rate-limit/photo counters since that instance started (each replica reports its own; use Prometheus for fleet totals), key settings, and an account browser with exact email or user-ID lookup.
- **Cost on DynamoDB:** looking up one account is a single read. Browsing pages is a Scan, so each page costs reads roughly proportional to the items scanned; fine for occasional admin use.
- Every admin API call is logged (`admin API access`), and failed sign-ins are counted (`admin_auth_failures_total`).

The token is a shared secret: store it in a password manager, rotate it by changing the Kubernetes secret and restarting, and remember that the dashboard shows children's personal data (names and emails), so only give it to people who need it.

## SSH and SCP on port 7022

Docker Compose includes a small `ssh-forward` service that forwards port **7022** to this machine's own SSH server on port 22. SCP uses the same connection, so one port covers both:

```bash
ssh -p 7022 you@your-server
scp -P 7022 backup.tar.gz you@your-server:~/
```

(Note the capital `-P` for `scp`.)

- The machine must already run an SSH server on port 22. On Windows, that's **Settings → System → Optional features → OpenSSH Server**, then start the "OpenSSH SSH Server" service. Most Linux servers have one already.
- Open port 7022 in the firewall / router / cloud security group if you'll connect from outside.
- Connections arrive through Docker, so the SSH server's logs show Docker's internal address rather than the real client address (this affects tools like fail2ban).
- On a public server, use SSH keys and turn off password logins (`PasswordAuthentication no` in `sshd_config`). Bots scan every open port, 7022 included.
- Don't want it? Run `docker compose stop ssh-forward`, or delete the service from `docker-compose.yml`.

## Deploying

1. `infra/terraform`: creates the table (on-demand, TTL, point-in-time recovery, encryption, deletion protection), a private encrypted S3 bucket for photos, and a least-privilege IAM role for IRSA (DynamoDB, the bucket's `avatars/` prefix, and Rekognition moderation).
2. Put the role ARN in `k8s/serviceaccount.yaml`, your image in `k8s/kustomization.yaml`, your domain in `k8s/ingress.yaml`, and the bucket name and photo URL base in `k8s/configmap.yaml`.
3. Put a CDN (e.g. CloudFront) in front of `https://<your-domain>/v1/photos/*` with your ingress as the origin, and set `PHOTO_PUBLIC_BASE_URL` to the CDN URL. Photos are immutable and sent with `Cache-Control: immutable`, so the CDN serves almost all photo traffic.
4. Create the secret: `kubectl -n auth create secret generic auth-service --from-literal=JWT_SECRET="$(openssl rand -base64 48)"` (add `--from-literal=ADMIN_TOKEN="$(openssl rand -base64 32)"` to enable the admin dashboard).
5. `kubectl apply -k k8s/`.

The deployment runs ≥ 3 replicas spread across zones, autoscales on CPU (3–60 pods), uses a PodDisruptionBudget, zero-downtime rolling updates, drains connections on SIGTERM, and runs as non-root with a read-only filesystem in a distroless image.

## Scaling to 1M+ users

- **Storage**: 1M users ≈ 1M profile + 1M email items, a few hundred MB. DynamoDB on-demand handles this with single-digit-ms latency and no tuning; it scales far beyond 1M.
- **Traffic**: with 15-min access tokens, 100k concurrently active users generate roughly 110 refreshes/s. Each refresh is 3 small DynamoDB operations. API requests elsewhere in the platform never touch this service.
- **The real cost is Argon2**: roughly 20–50 logins/s per CPU core. The HPA adds pods when CPU passes 65%, and the semaphore keeps each pod's memory flat during spikes.
- **Photos**: 1M users with photos ≈ 1M × ~25 KB ≈ 25 GB in S3 (well under $1/month). Uploads are rare and cost one decode (~50–200 ms CPU) plus one Rekognition call (~$1 per 1,000 images). Reads go through the CDN. Ask clients to downscale to ~1024 px before upload, which makes uploads faster and cheaper.
- **Rate limiting** is per pod. The ingress limit gives a global ceiling; for strict global limits, move the counter to Redis/ElastiCache or use AWS WAF rate rules.

## Before production

- **Children's data.** The platform serves kids. In the US, collecting personal data from under-13s requires verifiable parental consent (COPPA); the EU/UK have similar rules. This service does not yet collect birthdates or model parent–child links. Decide the policy (e.g. age gate at signup, parent-managed child accounts) before launch.
- **Photos of children are personal data.** Under COPPA, a photo of a child under 13 counts as personal information, so it needs verifiable parental consent before collection. Until parental consent exists, consider `PHOTO_ICON_ROLES=parent,educator`. Students still get preset icons, which the frontend can offer as the default.
- **Photo visibility.** Photo URLs are public-but-unguessable: anyone who is given a URL can view it. That's standard for avatars, but if child photos should only be visible to signed-in users or classmates, switch to short-lived signed URLs.
- **Reporting and takedown.** Automated moderation misses things. Add a "report this photo" flow and an admin action that clears a user's icon (clearing already deletes the stored object).
- **Email verification and password reset** are not implemented. Both need an email provider (e.g. SES) and short-lived single-use tokens stored like sessions.
- **Key rotation / asymmetric signing.** If third parties will verify tokens, switch to EdDSA/RS256 and publish a JWKS endpoint so services never hold a signing secret.
- **Account deletion** (`DELETE /v1/users/me`) for data-protection requests.
