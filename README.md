# DEADFALL

Python implementation of the ARTEX autonomous security-assessment platform, with DEADFALL's skill policy/library, request pacing, manual HTTP Repeater, coverage ledger and task-specific model-chain controls.

Start the local container deployment:

```sh
docker compose up -d --build --wait
```

Open `http://localhost:9999/setup/` and use the setup token in `docker compose logs deadfall`. Configure a model in System → LLM, then create a task for an authorized target and scope.

See the [Docker quick start](DOCKER.md) for container networking, the lean and tools images, and model provider setup.

ARTEX is the functional baseline; DEADFALL retains its own skill library and policy, request pacing, Repeater, coverage ledger, task-specific model chains, quotas and rotation. Historical ARTEX proposals are not promises that DEADFALL implements them. Original FIX-005 credential encryption remains excluded; original FIX-012 does not replace DEADFALL's existing chains, quotas and rotation. Original FIX-013 includes host vulnerability screening only: no vulnerable lab applications or exploit resources are bundled.

## Source installation and lifecycle

Requirements: Python 3.12 or later, uv, Node 22, npm, PostgreSQL 17; Docker Compose is optional for a local source database. Run from the checkout:

```sh
python3 scripts/manage.py install --compose-db
python3 scripts/manage.py start
```

`--compose-db` starts the separate `deploy/compose.source.yml` database on loopback port 55432 and creates `config.json` only when absent. It never replaces existing configuration. Omit it when supplying an existing PostgreSQL URL through `DEADFALL_PG_DSN` or `config.json`. The install command uses the Python and npm lockfiles and builds the static UI. Missing uv, Node/npm or an invalid configuration fails explicitly.

Source HTTP defaults to loopback 8787 and the recording proxy to loopback 8788. `--addr`, `--proxy` and `--data` override them. `python3 scripts/manage.py dev` supervises both the backend and Next development server (port 3000); the frontend proxy targets the default backend. Keep that backend address in development or update `web/next.config.mjs` deliberately. `--restart` allows at most four crash restarts with backoff. Ctrl+C terminates and reaps both child process groups; `python3 scripts/manage.py stop --data /same/data/path` verifies the saved process identity before signalling it. Stale process records fail rather than signalling an unrelated PID; remove a stale `launcher.json` only after confirming the old process exited.

Windows uses the same Python launcher or `scripts/manage.ps1`.

For updates, first stop the source server, preserve a whole-instance backup, then:

```sh
python3 scripts/manage.py update --ref origin/main
python3 scripts/manage.py start
```

Use a reviewed tag or commit when pinning a release. Update refuses a dirty checkout, an invalid reference, an already-installed target and a non-fast-forward target. It fetches from the checkout's existing `origin`, advances only by fast-forward, then rebuilds dependencies and UI. If the build fails, the command fails and the source stays at the selected revision; correct the dependency/build error and rerun `install` before restarting. Existing data/configuration are retained. The launcher does not silently reset local work or roll back database migrations.

The `.sh` scripts remain convenience wrappers for install/update/start/stop/dev.

## Compose deployment

```sh
python3 scripts/manage.py install --mode compose
python3 scripts/manage.py start --mode compose
python3 scripts/manage.py stop --mode compose
python3 scripts/manage.py update --mode compose --ref origin/main
```

The default UI remains `127.0.0.1:9999`; use `DEADFALL_BIND_ADDRESS` and `DEADFALL_PORT` to change the host binding. Compose uses an internal PostgreSQL DSN; `DEADFALL_COMPOSE_PG_DSN` is the explicit external-database override. The source `DEADFALL_PG_DSN` does not accidentally redirect the container to its own loopback interface. Database, data and skills use persistent named volumes. JWT keys live under the persistent data volume's `keys/`.

The recording proxy listens inside the container on 8788. To publish it for operator clients:

```sh
docker compose -f docker-compose.yml -f deploy/compose.proxy.yml up -d --wait
```

The overlay defaults to loopback 8788. App restart does not delete volumes. `docker compose down -v` is deliberately absent from lifecycle commands.

### Observability (OpenTelemetry & Arize Phoenix)

DEADFALL ships with OpenTelemetry (OTLP + OpenInference) tracing baked into the Docker image. Under plain `docker compose up -d`, tracing stays **disabled (zero-overhead no-op)** until an OTLP endpoint is configured.

To launch DEADFALL alongside a local [Arize Phoenix](https://phoenix.arize.com/) trace UI (`http://127.0.0.1:6006`):

```sh
docker compose -f docker-compose.yml -f docker-compose.phoenix.yml up -d --wait
```

To export traces to an external OTLP collector (such as a remote Phoenix, Langfuse, or Grafana Tempo instance) without starting the local Phoenix container, set `OTEL_EXPORTER_OTLP_ENDPOINT` (and optional `OTEL_EXPORTER_OTLP_HEADERS`) in your environment or `.env`:

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://your-collector:6006/v1/traces
OTEL_SERVICE_NAME=deadfall
DEADFALL_OTEL_PROJECT=deadfall
```

For source installations, install the optional extra with `uv sync --extra otel`.

### Notifications (Slack & Telegram)

Outbound notifications are configured in the web console under **System → Notifications** (or via `/api/notifications/channels`):

- **Slack (`slack`):** Configure an Incoming Webhook URL (`webhook_url`). Messages are rendered using Slack Block Kit / mrkdwn.
- **Telegram (`telegram`):** Configure a `bot_token`, target `chat_id`, optional forum topic `message_thread_id`, and optional custom `base_url` (defaults to `https://api.telegram.org`). Messages are rendered using Telegram HTML.
- **Events:** Each channel can subscribe to **new findings** and **exploration/broadcast messages** (`goal`, `intent`, `fact`, `hint`, and `digest` nodes), with built-in test delivery and persisted digest/render limits in **System → Settings**.
- **Interactive Telegram Chat Bridge:** For two-way Telegram control (operator pairing, slash commands, and inline approve/deny buttons for pending target-gate/intercept approvals), configure the bridge under **System → Chat Bridge** (`/api/chat-bridge/config`).

Local/private notification endpoints are blocked by default and require `DEADFALL_NOTIFY_ALLOW_LOCAL=true`.

### Runtime controls

`.env.example` documents defaults. Compose forwards:

| Controls | Default / behavior |
|---|---|
| `DEADFALL_TASK_BUDGET_TOKENS`, `DEADFALL_TASK_BUDGET_TURNS`, `DEADFALL_INTENT_BUDGET_TOKENS`, `DEADFALL_INTENT_BUDGET_TURNS` | `0`, unlimited; positive values enable the corresponding budget |
| `DEADFALL_TRUSTED_PROXIES` | empty; only explicitly trusted proxy networks influence forwarded client addresses |
| `DEADFALL_UNTRUSTED_BOUNDARY` | true; target/tool content stays untrusted |
| `DEADFALL_TOOL_RAG`, `DEADFALL_TOOL_RAG_TOPK` | false / 12; optional post-binding projection preserves core/deferred tools |
| `DEADFALL_RSI_LESSONS` | off; opt-in lesson recall modes follow runtime policy |
| `DEADFALL_BTW_MAX_OUTPUT_TOKENS` | empty; runtime side-question default |
| `DEADFALL_NOTIFY_ALLOW_LOCAL` | false; local notification endpoints require deliberate opt-in |
| `DEADFALL_LLM_PROVIDER`, `MODEL`, `BASE_URL`, `PROXY`, `STREAM` | environment-profile fallback; provider-specific keys in `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`; stored profile chains stay authoritative |
| `DEADFALL_UPDATE_CHECK`, `DEADFALL_RELEASE_REPOSITORY` | false / empty; no update request unless enabled with a configured owner/repository |
| `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_SERVICE_NAME`, `DEADFALL_OTEL_PROJECT` | empty / `deadfall`; optional OTLP + OpenInference tracing (no-op when endpoint is unset; auto-wired by `docker-compose.phoenix.yml`) |

Noise filtering is applied by the runtime; there is no separate supported noise environment toggle. Request pacing, notification render limits, optional context compaction and other persisted controls remain in System settings. Do not infer a supported environment variable from an upstream name that is absent from this implementation.

The release notice checks stable numeric versions in the configured DEADFALL repository, caches metadata for one hour, and omits notices on errors. Dismissal is saved per version in browser local storage. It never installs an update and rejects the ARTEX repository.

## Whole-instance backup and restore

`scripts/instance_backup.py` requires the PostgreSQL client commands `pg_dump`, `pg_restore` and `psql`, compatible with the server version. Supply the DSN in `DEADFALL_PG_DSN`; credentials are passed through subprocess environment rather than command arguments. Stop DEADFALL writers before backing up so the PostgreSQL snapshot and copied files represent one quiescent instance. Keep PostgreSQL running.

```sh
python3 scripts/manage.py stop
python3 scripts/instance_backup.py backup \
  --data ./data --skills ./skills --keys ./data/keys \
  --config /path/to/config-directory --output /separate/backups --keep 7
python3 scripts/manage.py start
```

The config directory should contain the intended configuration files only. An output directory inside a backed-up tree is rejected. Backups contain a custom-format PostgreSQL dump, data, skills, optional key/config directories, and a file-size/SHA-256 manifest. Publication is atomic and refuses filename collisions. Dump failure leaves no completed archive; retention removes only recognizable completed `deadfall-*.tar.gz` backups. `--keep 0` retains all. Archives are mode 0600 and may contain credentials; use existing storage protections, as encryption is outside the current scope.

Restore into a **new empty database and a new filesystem destination**:

```sh
export DEADFALL_PG_DSN='postgres://user:password@127.0.0.1:5432/new_deadfall?sslmode=disable'
python3 scripts/instance_backup.py restore /backups/deadfall-example.tar.gz \
  --destination /restored/deadfall
export DEADFALL_SKILL_DIR=/restored/deadfall/skills
export DEADFALL_JWT_KEY_DIR=/restored/deadfall/keys
python3 scripts/manage.py start --data /restored/deadfall/data
```

Use `data/keys` when keys were included only through the data directory. Verify and select the restored config explicitly with `DEADFALL_CONFIG` if needed; it is not automatically executed or copied over local settings. Restore validates every archive entry and hash before database changes, rejects symlinks/traversal/duplicates and nonempty databases, and uses one database transaction. It publishes staged files only after database restore succeeds. A final filesystem publication failure leaves the restored database for explicit recovery; it never clears it automatically.

For Compose, stop only the app with `docker compose stop deadfall`; retain the PostgreSQL service. Copy the named data/skills volumes to quiescent host staging directories using a temporary helper container, and run the same backup command against an explicitly reachable database endpoint. Alternatively, run the script in an operator container with PostgreSQL clients, read-only mounted data/skills/key volumes, a writable backup directory and membership in the Compose network. Restore into new named volumes/new database, copy the verified restored trees, configure the new DSN, then `docker compose up -d --wait deadfall`. Keep old volumes until the restored health/data have been checked.

## Migrations

Startup serializes schema work with a PostgreSQL advisory lock on one connection. It validates the entire applied migration history **before** replaying the base schema. Files have unique positive four-digit versions and names such as `0004_example.sql`. The journal records exact filename and SHA-256. Edited, renamed, missing and out-of-order applied migrations fail closed. Every pending migration commits its SQL and journal row together; a later failure retains prior successful migrations. Never edit an applied migration: append a new version.

The replayable `schema.sql` is not retroactively treated as an immutable historical migration. Legacy LLM-record columns and the value-leading partial ICP scope index are adopted idempotently. Migration tests include concurrent startup, rollback, old data, raw responses and query-plan/count checks.

## Tool deployment and packaging

The lean image remains available. For upstream-equivalent tool/browser capabilities, build the optional tools image after the lean image:

```sh
docker compose build
docker compose -f docker-compose.yml -f docker-compose.tools.yml build
docker compose -f docker-compose.yml -f docker-compose.tools.yml up -d --wait
```

The tools layer adds Nmap, Dalfox, BBOT and Playwright/Chromium while retaining DEADFALL's extra tools. The added Python tools use `/opt/deadfall-tools` to avoid changing application dependencies; `bbot` and `playwright` are on PATH. Run Python browser programs with `/opt/deadfall-tools/bin/python`; browsers are installed in `/opt/deadfall-browsers`. The image build runs command version checks and renders a local browser page with networking disabled. Version build arguments pin the added tools. Other existing tools retain their configurable version arguments. Browser/module presence does not certify every scanner's optional runtime integrations.

`Dockerfile.dockerignore` and `Dockerfile.tools.dockerignore` provide tracked build-context exclusions. The operator's ignored `.dockerignore` and `integration_tests/` remain ignored and are not force-added.

The repository has no CI workflows. Build and validate releases locally: run `bash scripts/build-frontend.sh`, then `uv build`, then `python3 scripts/release_artifacts.py` to produce wheels/source archives, checksums, a CycloneDX dependency inventory and explicitly unsigned local provenance without publishing. Locked dependencies improve repeatability; base images and preexisting optional tool defaults still need explicit version/digest pins for bit-for-bit historical rebuilds.

## Evaluation and review commands

Fixture runs are offline and do not demonstrate live model capability. Benchmark adapters, review rules and posture controls were adapted from ARTEX's corresponding scripts at baseline `b5c0bb9`, with strict schema validation, RS256 authentication, explicit live opt-in and corrected invalid/partial handling. No vulnerable corpus is distributed. Evaluation scripts produce local artifacts and do not submit reports automatically.

## License

The project is distributed under the repository's AGPL-3.0 license. Upstream-derived benchmark, review and posture scripts retain their documented ARTEX provenance.
