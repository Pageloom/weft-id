# Project Instructions

## What This Project Is

WeftID is a multi-tenant identity federation platform that acts as middleware between applications and identity providers (Okta, Entra ID, Google Workspace, SAML/OIDC). Core capabilities:

- SAML 2.0 and OAuth2 identity provider integration
- SAML 2.0 Identity Provider for downstream service providers (SSO assertions, per-SP signing certificates)
- Multi-factor authentication (TOTP-based with backup codes)
- User lifecycle management with inactivation/reactivation workflows
- Comprehensive audit logging and activity tracking
- Tenant-isolated data with Row-Level Security (RLS)

## Before Starting Work

**Read `.claude/THOUGHT_ERRORS.md`** for common mistakes to avoid. Key gotchas:

- **Tests**: Use `make test` or `poetry run python -m pytest` (not `pytest` directly)
- **Code quality**: Run `make check` (lint, format, type check, compliance)
- **UUIDs**: Convert to string when comparing across boundaries
- **Background jobs**: Restart worker container, not app container
- **Mocking sessions**: Patch `starlette.requests.Request.session`, not client cookies

## Git Commits

- Keep them short and to the point
- The summary should be short (80 chars or less)
- The description should include a short definition of what problem was addressed
- The description should then explain, tersely, how it was done
- Hard-wrap the description at 72 columns (never one long line per paragraph)
- Do NOT include Claude attributions in commit messages

## Architecture Overview

This project follows a layered architecture:

```
Request → Router → Service → Database → PostgreSQL
```

- **Routers** (`app/routers/`): HTTP/template layer only. Never import database modules directly.
- **Services** (`app/services/`): Business logic and authorization. Receives `RequestingUser`, returns Pydantic schemas, raises `ServiceError` subclasses.
- **Database** (`app/database/`): SQL execution with tenant scoping. Returns dicts.

### Authentication vs Authorization

- **Authentication** (router layer): FastAPI dependencies in `app/dependencies.py` and `app/api_dependencies.py` identify the caller and return a user dict. They redirect unauthenticated users.
- **Authorization** (service layer): Functions in `app/services/auth.py` check role-based access. They receive a `RequestingUser` and raise `ForbiddenError` if the role is insufficient.

## Key Files

| File | Purpose |
|------|---------|
| `app/pages.py` | Authorization registry. All routes must be registered here |
| `app/constants/event_types.py` | Event type registry for audit logging |
| `app/schemas/common.py` | `RequestingUser` TypedDict and common schemas |
| `app/services/exceptions.py` | ServiceError subclasses (ForbiddenError, NotFoundError, ValidationError) |
| `app/services/event_log.py` | `log_event()` function for audit logging |
| `app/services/activity.py` | `track_activity()` for read operation tracking |
| `app/utils/crypto.py` | HKDF key derivation from `SECRET_KEY` (session, MFA, SAML, email) |
| `app/utils/redirects.py` | `safe_redirect()` / `safe_external_redirect()`. Single validation point for redirect targets |
| `app/utils/email.py` | All outbound emails. Shared layout with inline styles, branded header/footer |
| `app/utils/email_branding.py` | Fetches tenant logo PNG + name for email headers |
| `app/dev/preview_emails.py` | Sends all 15 email types to MailDev for visual testing |
| `.claude/references/roadmap.md` | How the roadmap and backlog are tracked on GitHub (`Pageloom/weft-id-roadmap` + the WeftID project) |
| `.claude/BACKLOG.md` | Retired. A pointer to the roadmap repo; no items are logged here |
| `.claude/BACKLOG_ARCHIVE.md` | Frozen record of backlog items completed before 2026-10-03 |
| `.claude/ITERATION_*.md` | Active iteration plans managed by `/lead` (gitignored) |
| `.claude/references/issue-tracking.md` | How issues and security advisories are tracked on GitHub (labels, commands) |
| `.claude/ISSUES.md` | Retired. Scan history and a pointer to GitHub; no issues are logged here |
| `.claude/ISSUES_ARCHIVE.md` | Frozen record of issues resolved before 2026-10-03 |
| `app/services/service_providers.py` | SP registration, SSO response building |
| `app/routers/saml_idp/` | SAML IdP admin, SSO, metadata (package) |
| `app/database/service_providers.py` | SP database queries |
| `app/database/sp_signing_certificates.py` | Per-SP signing certificate queries |
| `app/templates/icons/` | SVG icon files (19 Heroicons outline, viewable as images) |
| `static/js/utils.js` | Shared `WeftUtils` JS object (modals, sticky bars, clipboard, locale) |
| `static/js/cytoscape.min.js` | Cytoscape.js graph library (group graph views) |
| `app/version.py` | Runtime version via `importlib.metadata` (falls back to baked-in `VERSION` file) |
| `docs/VERSIONING.md` | Semver policy: patch/minor/major definitions, identity-specific rules |
| `CHANGELOG.md` | Release changelog (Keep a Changelog format) |
| `Dockerfile` | Production multi-stage build (GHCR images, no dev deps) |
| `app/Dockerfile` | Dev build (used by `dev/docker-compose.yml`) |
| `dev/docker-compose.yml` | Dev compose (nginx, app, worker, db, maildev, memcached) |
| `deploy/docker-compose.yml` | Self-hosting compose (Caddy + GHCR image, automatic HTTPS) |
| `deploy/Caddyfile` | Caddy reverse proxy config (on-demand TLS for tenant subdomains) |
| `deploy/.env.example` | Production environment template with generation instructions |
| `deploy/install.sh` | Self-hosting install script (downloads files, generates secrets, writes .env) |
| `.github/workflows/publish.yml` | GHCR publish workflow (triggers on `v*.*.*` tags) |
| `app/cli/provision_tenant.py` | CLI to provision a tenant and super admin (`python -m cli.provision_tenant`) |
| `app/dev/seed_dev.py` | Meridian Health dev seed script (canonical dev data fixture) |
| `dev/scim-testbed.sh` | Bootstraps a local Authentik SCIM receiver outside the repo for outbound-SCIM testing |
| `dev/scim-testbed.md` | SCIM testbed walkthrough (wire-up, lifecycle, what it exercises) |
| `dev/oidc-conformance.md` | OpenID Foundation conformance suite walkthrough (`make oidc-conformance`) |
| `dev/oidc_conformance_report.py` | Turns a conformance export into the results table (`make oidc-conformance-report`) |
| `dev/screenshots.py` | Captures docs screenshots with Playwright from `dev/screenshots.toml` (`make screenshots`) |
| `dev/selfhost-smoke.sh` | Self-hosting smoke test: installs the documented way and verifies it (`make selfhost-smoke`) |
| `.github/workflows/selfhost-smoke.yml` | Runs the smoke test on amd64 and arm64 for each release (called by `publish.yml`) |
| `.github/workflows/oidc-conformance.yml` | Conformance CI (E2E triggers), uploads results, writes the run summary |
| `docs/conformance/oidc.md` | Public OIDC conformance results, deviations, how to rerun |
| `mkdocs.yml` | Zensical documentation site configuration |
| `docs/` | Documentation site source (Markdown) |
| `site/` | Built documentation site (gitignored, built at Docker image time, served at `/docs`) |
| `.claude/THOUGHT_ERRORS.md` | Common mistakes to avoid |

## Directory Structure

```
app/
├── cli/              # CLI management commands (run via python -m cli.<command>)
├── routers/          # HTTP layer (imports services only)
│   ├── api/v1/       # RESTful API endpoints
│   ├── auth/         # Login, logout, onboarding (package)
│   ├── saml/         # SAML SP authentication (package)
│   ├── saml_idp/     # SAML IdP admin, SSO, metadata (package)
│   └── users/        # User management (package)
├── services/         # Business logic (imports database)
│   ├── users/        # User CRUD, profile, lifecycle (package)
│   ├── groups/       # Group CRUD, hierarchy, membership (package)
│   └── saml/         # SAML providers, certificates (package)
├── database/         # SQL execution (returns dicts)
│   ├── groups/       # Group queries (package)
│   ├── oauth2/       # OAuth2 queries (package)
│   ├── saml/         # SAML queries (package)
│   └── users/        # User queries (package)
├── schemas/          # Pydantic models
├── templates/        # Jinja2 templates
├── middleware/       # Request processing
├── jobs/             # Background task handlers
└── constants/        # Enums and constants
tests/                # Mirrors app/ structure
├── e2e/              # Playwright E2E tests (run via make e2e)
db-init/              # Database schema baseline + migration runner
  schema.sql          # Complete baseline schema (applied on fresh DB)
  migrate.py          # Forward-only migration runner
  migrations/         # Incremental migration files (0001_name.sql)
dev/compliance_check.py  # Architectural compliance checker
dev/deps_check.py        # Dependency security scanner
dev/                  # Dev docker-compose and tooling
deploy/               # Production docker-compose and deployment files
docs/                 # Documentation site (Zensical source)
  getting-started/    # Getting started guide
  admin-guide/        # Administrator documentation
  user-guide/         # End-user documentation
  api/                # API documentation
  self-hosting/       # Self-hosting guide
site/                 # Built documentation site (gitignored, built at image time)
.claude/skills/       # Skill definitions (/pm, /dev, /test, etc.)
.claude/references/   # Detailed patterns and checklists for agents
```

### Package-Split Pattern

When a module grows large, it is split into a package directory with focused submodules:

- Public submodules are named by concern (e.g., `crud.py`, `hierarchy.py`, `membership.py`)
- Private helpers use an underscore prefix (e.g., `_converters.py`, `_validation.py`)
- `__init__.py` re-exports public functions for backwards compatibility
- When splitting a module into a package, mock targets in tests must be updated to reference the submodule (e.g., `routers.users.crud.some_func` instead of `routers.users.some_func`)

## Core Types

**RequestingUser** (TypedDict in `app/schemas/common.py`):
```python
{
    "id": str,           # User ID
    "tenant_id": str,    # Tenant ID for scoping
    "role": str,         # "super_admin" | "admin" | "user"
    "email": str,
    # ... additional fields
}
```

**ServiceError Subclasses** (in `app/services/exceptions.py`):
- `ForbiddenError` - Authorization failures (403)
- `NotFoundError` - Resource not found (404)
- `ValidationError` - Input validation failures (400)

## Service Function Pattern

```python
def do_something(
    requesting_user: RequestingUser,
    data: SomeSchema,
) -> ResultSchema:
    """Authorization: Requires admin role."""
    _require_admin(requesting_user)
    # ... business logic ...
    # ... database calls ...
    # ... event log ...
    return ResultSchema(...)
```

## Event Logging Pattern

**Writes must log events** (after successful mutation):
```python
from app.services.event_log import log_event

log_event(
    tenant_id=requesting_user["tenant_id"],
    actor_user_id=requesting_user["id"],
    event_type="user_created",  # Past tense, from event_types.py
    artifact_type="user",
    artifact_id=user_id,
    metadata={"role": user_data.role}  # Context for audit trail
)
```

**Reads must track activity** (at function start):
```python
from app.services.activity import track_activity

def get_users(requesting_user: RequestingUser) -> list[UserResponse]:
    track_activity(requesting_user["tenant_id"], requesting_user["id"])
    # ... rest of function
```

## Tenant Isolation

Database functions use Row-Level Security (RLS):
- All queries are scoped via `tenant_id` parameter
- Use `UNSCOPED` constant for intentional cross-tenant operations (system tasks only)
- Database layer functions: `fetchall(tenant_id, ...)`, `fetchone(tenant_id, ...)`, `execute(tenant_id, ...)`

## Group System Architecture

Groups organize users and support hierarchical relationships via a DAG (Directed Acyclic Graph) model.

### Data Model

| Table | Purpose |
|-------|---------|
| `groups` | Group definitions (name, description, type) |
| `group_memberships` | User-to-group membership |
| `group_relationships` | Direct parent-child edges |
| `group_lineage` | Closure table for all ancestor-descendant pairs |

### DAG Model

- Groups can have **multiple parents** (unlike a tree)
- Only true cycles are prevented (A cannot be both ancestor AND descendant of B)
- Example: Groups A and B can both be children of C, and A can become a child of B

### Closure Table Pattern

The `group_lineage` table pre-computes all ancestor-descendant relationships:

```
ancestor_id | descendant_id | depth
------------+---------------+------
group_a     | group_a       | 0      -- self-reference (every group has this)
group_a     | group_b       | 1      -- direct child
group_a     | group_c       | 2      -- grandchild (transitive)
```

**Benefits:**
- O(1) cycle detection: `SELECT 1 FROM group_lineage WHERE ancestor_id = child AND descendant_id = parent`
- O(1) ancestry queries: find all ancestors or descendants with a single query
- Depth tracking enables hierarchy visualization

**Maintenance:**
- On group creation: insert self-reference row `(group_id, group_id, 0)`
- On relationship creation: insert transitive paths atomically (all ancestors of parent become ancestors of all descendants of child)
- On relationship deletion: rebuild lineage for affected subtree

### Transactional Consistency

Relationship changes must update both `group_relationships` AND `group_lineage` atomically. Use the database `session()` context manager for transactions:

```python
with session(tenant_id=tenant_id) as cur:
    # 1. Insert/delete the direct relationship
    cur.execute(...)
    # 2. Update the lineage table
    cur.execute(...)
    # Transaction commits when context exits
```

### Group Types

- `weftid`: Manually managed groups (admin can add/remove members)
- `idp`: Identity Provider groups (synced from external IdP, read-only in WeftID)

## Frontend: Icons, JavaScript Utilities, and Graph Views

### Icons

All SVG icons are centralized in `app/templates/icons/` as pure, valid SVG files (viewable as images). Never paste inline SVGs into templates. Use the `icon()` global function (registered in `app/utils/templates.py`):

```jinja2
{{ icon("chevron-down", class="w-4 h-4 text-gray-400") }}
{{ icon("chevron-down", class="w-4 h-4", id="filter-chevron") }}
```

No import needed. `icon()` is a Jinja2 global available in all templates. It reads the SVG file and injects the provided HTML attributes (`class`, `id`, etc.) onto the `<svg>` element.

Available icons (all Heroicons outline): `arrow-path`, `arrow-right`, `arrows-pointing-in`, `arrows-pointing-out`, `arrows-up-down`, `check`, `check-circle`, `chevron-down`, `chevron-right`, `chevron-up`, `clipboard`, `cursor-arrow-rays`, `download`, `envelope`, `exclamation-circle`, `exclamation-triangle`, `information-circle`, `link`, `link-slash`, `pencil`, `server-stack`, `shield-check`, `squares-plus`, `user`, `user-group-plus`, `x-mark`.

To add a new icon: create `app/templates/icons/<name>.svg` as a valid SVG with `xmlns="http://www.w3.org/2000/svg"`. Use Heroicons outline paths with `viewBox="0 0 24 24"`. The `icon()` function handles attribute injection at render time.

### WeftUtils

Common UI patterns are consolidated in `static/js/utils.js` as the `WeftUtils` object. Before writing new JavaScript, check what's already there: confirmation modals, show/hide modals, clipboard copy, sticky action bars, locale/timezone detection. Inline event handlers (`onclick`, `onsubmit`) are blocked by CSP — use `WeftUtils` or `<script nonce="{{ csp_nonce }}">` blocks instead.

- `WeftUtils.apiFetch(url, options)` — drop-in `fetch()` wrapper for state-changing API calls. Automatically injects the `X-CSRF-Token` header (from the `<meta name="csrf-token">` tag) on POST/PUT/PATCH/DELETE requests and sets `credentials: 'same-origin'`. Always use this instead of bare `fetch()` for state-changing requests.
- `WeftUtils.listManager(config)` — universal list view manager. Handles localStorage persistence (page size + filter state), collapsible filter panel (toggle, apply, clear), page size selector, and multiselect with a sticky bulk action bar. See `.claude/references/list-view-patterns.md` for the full config shape and examples.

All JavaScript in this project targets **ES2020** (`const`/`let`, arrow functions, template literals, optional chaining — no `var`). See `.claude/references/js-patterns.md`. Server-side template values must be placed in a `<script type="application/json" id="page-data">` block and read via `JSON.parse(...)` — never embed `{{ }}` expressions directly in `<script>` bodies.

### Cytoscape.js (Group Graphs)

Group list and detail pages use Cytoscape.js (`static/js/cytoscape.min.js`) for interactive graph views. Key rule: **always initialize Cytoscape on a visible container.** If the graph is inside a hidden tab, defer initialization to `requestAnimationFrame` after the tab becomes visible. Initializing on a hidden container results in a zero-size layout with no error.

Graph layouts are persisted to the database via `PUT /api/v1/groups/graph/layout`.

## Outbound Emails

All outbound emails are in `app/utils/email.py` (15 functions). Key architecture:

- **Shared layout**: `_wrap_html()` / `_wrap_text()` add a branded header (tenant logo + name) and a Pageloom footer to every email. Individual functions build only their unique content.
- **Inline styles only**: Email HTML uses inline `style` attributes on every element (no `<style>` blocks or CSS classes). Email clients strip `<style>` blocks, so this is required for reliable rendering. Style constants (`_S_BUTTON`, `_S_INFO_BOX`, etc.) keep the strings DRY.
- **Branding**: `app/utils/email_branding.py` fetches the tenant's pre-rasterized logo PNG and name. The logo is stored in `tenant_branding.logo_email_png` and populated at logo save time (upload, mandala save, provisioning). SVG-to-PNG conversion uses `cairosvg` and only runs on save, never on email send.
- **tenant_id parameter**: Every email function accepts `*, tenant_id: str | None = None`. When provided, the email includes the branded header. All call sites pass it.
- **Preview script**: `docker compose exec app python ./dev/preview_emails.py --tenant meridian-health` sends all 15 email types to MailDev for visual testing.

## Versioning & Release

The canonical version lives in `pyproject.toml`. `app/version.py` exposes it at runtime via
`importlib.metadata`, falling back to a baked-in `VERSION` file in production images (where the
package isn't installed with `--no-root`). See `docs/VERSIONING.md` for the full policy.

**Two Dockerfiles:**
- `app/Dockerfile` — dev build (all deps, dev entrypoint with `--reload`, used by `dev/docker-compose.yml`)
- `Dockerfile` (root) — production multi-stage build (main deps only, no dev scripts, OCI labels)

Changes to the dev Dockerfile may need mirroring in the production one if they affect dependencies,
static assets, or the app directory structure.

**Self-hosting:** `deploy/docker-compose.yml` runs the GHCR image with Caddy for automatic HTTPS
(on-demand TLS, HTTP-01 challenge). Migrations run automatically before the app starts. See
`deploy/.env.example` for configuration. The migrate service connects as `postgres` (superuser);
the app connects as `appuser` (created by `schema.sql`) to preserve RLS enforcement. `deploy/install.sh`
automates first-time setup (downloads files, generates secrets, prompts for domain/SMTP, writes `.env`).
After install, provision the first tenant and super admin via CLI:
`docker compose exec app python -m cli.provision_tenant --subdomain <sub> --tenant-name <name> --email <email> --first-name <first> --last-name <last>`.
The super admin receives an invitation email and goes through the standard onboarding flow.

**Release flow:** bump version in `pyproject.toml`, push main, run `make release-tag` (derives `v1.2.3` from `pyproject.toml`, local only), push the tag. The GHCR
workflow validates the tag matches `pyproject.toml`, then builds and pushes to `ghcr.io/pageloom/weft-id`.
The full checklist is in `docs/VERSIONING.md`; it includes refreshing the OIDC conformance results page
(`docs/conformance/oidc.md`) with `make oidc-conformance-report ARGS="--write-docs"`.

## Background Jobs

Background jobs run in a separate worker container.
- Code location: `app/jobs/`
- Job registry: `app/jobs/registry.py`
- **Changes require worker restart**: `docker compose restart worker`

## Outbound SCIM Testbed

For end-to-end testing of outbound SCIM (POST/PUT/DELETE against a real
receiver), `dev/scim-testbed.sh` bootstraps a local Authentik instance.
Lifecycle is via `make scim-testbed-{up,down,destroy,status,logs,info}`.

The testbed runtime lives **outside this repo** by default (under
`~/.local/share/weft-id/scim-testbed/authentik/`), so its generated
secrets and postgres volume can't leak into source. Override the
location with `SCIM_TESTBED_DIR` if needed.

`make scim-testbed-up` prints the wire-up steps: create the Authentik
admin, add a SCIM Source named `weftid`, copy the bearer token, then
in WeftID's SCIM tab use `Generic SCIM 2.0` + target URL
`http://host.docker.internal:9000/source/scim/weftid/v2/` + **Import
existing token**. The `host.docker.internal` host is allowed in
`IS_DEV` mode via the SSRF guard's dev allowlist.

See `dev/scim-testbed.md` for the full walkthrough.

## Development Commands

### Python Development Tasks (Use Poetry)

**Run tests:**
```bash
make test                                    # Run all tests (parallelized by default)
make test ARGS="-v -k my_test"               # With extra pytest args
make watch-tests                             # Watch mode: auto-rerun only affected tests on file changes
make test ARGS="--testmon"                   # Run only tests affected by recent changes (one-time)
```

Note: Tests run in parallel by default (`-n auto` configured in `pyproject.toml`).

`make test` (and `watch-tests`, `coverage`) run against their own database, `appdb_test`, which
`make test-db` (`dev/test_db.py`) creates and migrates first. The dev worker only connects to
`appdb`, so its periodic sweeps cannot race the tests. A bare `poetry run python -m pytest`
still uses `appdb` unless you set `POSTGRES_DB=appdb_test`; CI sets its own database.

**Watch mode** (`make watch-tests`) uses `pytest-testmon` to intelligently run only tests affected by your code changes. On first run, it builds a coverage database (`.testmondata`). Subsequent runs only execute tests that cover the changed code, providing much faster feedback than running the full suite.

**Code quality (lint, format, type check, compliance):**
```bash
make check                                  # Run all checks (CI-equivalent)
make fix                                    # Auto-fix lint/format, then check types and compliance
```

**Dependency security scanning:**
```bash
python dev/deps_check.py                # Scan dependencies
python dev/deps_check.py --include-dev  # Include dev deps
```

**E2E tests (Playwright):**
```bash
make e2e                            # Run all E2E tests (requires Docker services running)
make e2e ARGS="--headed --slowmo=500"  # Debug in visible browser
make e2e ARGS="-k test_sp_initiated"   # Run specific test
```

E2E tests live in `tests/e2e/` and are **excluded** from `make test` (via `--ignore=tests/e2e` in `pyproject.toml`). They run sequentially (`-n 0`) and require Docker services plus MailDev to be running. Tests are skipped automatically if MailDev is not reachable.

**Combined coverage (unit + E2E):**
```bash
make coverage                       # Merged coverage from both test suites
make coverage ARGS="--html"         # Also generate htmlcov/ report
```

Runs unit tests and E2E tests separately with coverage collection, then uses `coverage combine` to merge data files into a single report. Shows true overall coverage including SAML SSO/SLO paths that only E2E tests exercise.

**Full QA sweep:**
```bash
make quality-all                    # Code quality + unit tests + E2E tests
```

### Docker Infrastructure (Use Make)

**Service management:**
```bash
make up          # Build and start all services
make down        # Stop and remove containers
make status      # Show service status
make up-app      # Rebuild and restart one service (no deps)
```

**Logs and debugging:**
```bash
make logs        # Tail all logs
make logs-app    # Tail specific service logs
make sh-app      # Open shell in service container
```

**Frontend/CSS build:**
```bash
make build-css   # Build Tailwind CSS (run after modifying templates)
make watch-css   # Watch templates and auto-rebuild CSS (recommended for active development)
```

**Documentation site:**
```bash
make docs        # Build docs from docs/ into site/ (for local preview)
```

The documentation site is built from Markdown sources in `docs/` using Zensical (reads `mkdocs.yml` for configuration). The built output in `site/` is gitignored and built automatically during the Docker image build. For local preview, run `make docs`. Only commit changes to `docs/` source files.

**Quick reference:**
```bash
make help        # Show all available targets
```

**Database migrations:**

Migrations run automatically on `make up` in dev (via the `migrate` one-shot service).

```bash
make migrate         # Apply pending migrations on running dev DB
make db-init         # Wipe DB volume and reinitialize (baseline + migrations)
```

**Creating a new migration:**
1. Create a `.sql` file in `db-init/migrations/` with 4-digit prefix: `0001_description.sql`
2. Write pure SQL (no `BEGIN/COMMIT`, no psql directives like `\set`)
3. Use `SET LOCAL ROLE appowner;` at the top for DDL ownership
4. The runner wraps each migration in its own transaction

**Checking migration status:**
```bash
docker compose exec -T db psql -U postgres -d appdb \
  -c "SELECT version, status, started_at, completed_at FROM schema_migration_log ORDER BY id"
```

**On failure:** The runner logs the error in `schema_migration_log`, rolls back the transaction, and exits non-zero. Fix the migration file and rerun `make migrate` to retry.

### Frontend Development Workflow

**Tailwind CSS is built locally** from `static/css/input.css` → `static/css/output.css`

The build process scans all templates (`app/templates/**/*.html`) and generates CSS containing only the Tailwind utility classes actually used in your templates.

**When adding new Tailwind classes to templates:**

**Option 1: Manual rebuild** (when needed)
```bash
make build-css
```
Run this after you've added new Tailwind classes to any template file. The generated CSS will be updated with the new classes.

**Option 2: Watch mode** (recommended for active development)
```bash
make watch-css
```
Leave this running in a separate terminal while working on templates. It automatically detects changes to HTML files and rebuilds the CSS. Press Ctrl+C to stop watching.

**In Docker:**
The CSS is built during the Docker image build process, so running `make up` will always rebuild the CSS from scratch.

### Development Workflow

**Starting a development session:**
1. Start Docker services: `make up` (builds and starts all services)
2. (Optional) Start watch modes in separate terminals:
   - CSS: `make watch-css` - auto-rebuild CSS on template changes
   - Tests: `make watch-tests` - intelligently rerun only affected tests on code changes
3. Work on code/templates normally
4. Watch modes provide immediate feedback if running

**Note on test watch mode**: The first run builds a coverage database. After that, only tests affected by your changes will run, making iterations much faster (e.g., changing one function might run 5 tests instead of 500).

**Before committing code:**
1. Run code quality checks: `make fix`
2. Run tests: `make test`
3. If you modified templates and didn't use watch mode: `make build-css`

All checks must pass before committing.

## Best Practices

1. **All writes go through the service layer** - routers never call database modules directly
2. **Every service write must emit an event log** - "if there is a write, there is a log"
3. **Read service functions must track activity** - call `track_activity(tenant_id, user_id)` at the start of read-only service functions
4. **Authorization via `app/pages.py`** - single source of truth for page access and navigation
5. **New pages must be registered in `app/pages.py`** - each route checks access via this file
6. **Migrations** go in `db-init/migrations/` with 4-digit numbering (e.g. `0001_description.sql`). Pure SQL, no `BEGIN/COMMIT`, use `SET LOCAL ROLE appowner` for DDL
7. **Run formatting and linting** before committing code
8. **API-first methodology** - any functionality available in the web client must also be exposed via API endpoints under `/api/v1/`. API endpoint docstrings must document all accepted fields/parameters (not a subset).
9. **Backlog management** - the backlog lives in `Pageloom/weft-id-roadmap` (see `.claude/references/roadmap.md`). Complete an item with `Fixes Pageloom/weft-id-roadmap#N` in the commit message; nothing is added to `.claude/BACKLOG_ARCHIVE.md`
10. **All string fields must have `max_length`** - every `str` field in Pydantic input schemas (Create, Update, Import) **and every `Form()` parameter in route handlers** must specify `max_length`. Use these standard limits: names/titles 255, descriptions 2000, URLs 2048, enum-like fields 50, subdomains 63, domains 253, passwords 255, emails 320, UUIDs/IDs 50, verification codes 100, timezone 50, locale 10. Database columns should have matching `CHECK` constraints or `VARCHAR(N)` types.
11. **Use watch mode during development** - run `make watch-tests` in a separate terminal to get immediate feedback on code changes. It intelligently reruns only affected tests, providing fast iteration cycles (seconds instead of minutes).
12. **State-changing fetch() calls to API endpoints must use `WeftUtils.apiFetch()`** - bare `fetch()` with `credentials: 'same-origin'` on a non-GET endpoint is a CSRF vulnerability. Bearer-token clients are unaffected.
13. **Dynamically built *same-origin* redirects go through `safe_redirect()`** - a redirect to a path on our own origin whose target is built from request data (path params, query params, session values) uses `safe_redirect()` from `app/utils/redirects.py`, never a bare `RedirectResponse`. `RedirectResponse` with a literal string target is fine. This is the single point where same-origin redirect policy is enforced, and it is what keeps CodeQL's `py/url-redirection` clean - a bare dynamic `RedirectResponse` re-opens an alert class that once reached ~200 findings and got code scanning switched off for four months.

    This is enforced by the `redirect-validation` compliance check (`make check`): inside `app/routers/`, `RedirectResponse` may only be constructed with a literal string target. Anything computed is a high-severity violation.

    **Do not apply `safe_redirect()` to a deliberate off-origin redirect** - it rejects absolute URLs and would silently send the user to `/dashboard` instead. Waive those with `# redirect-ok: <reason>` on, or directly above, the call. Four legitimate off-origin cases exist, each with its own validation:
    - **OAuth2 / OIDC `redirect_uri`** (`app/routers/oauth2.py`): an absolute URL, validated by exact match against the client's registered `redirect_uris` before use. Leave these as `RedirectResponse`.
    - **Forward-auth handshake hops** (`app/routers/forward_auth/runtime.py`): use `safe_external_redirect()` with an allowlist resolved from the tenant's own registered domains. It returns `None` rather than falling back, so the caller must fail closed.
    - **SAML hops to the external IdP** (`app/routers/saml/`, `app/routers/auth/logout.py`): the AuthnRequest and LogoutRequest destinations come from the IdP's own registered metadata, not from request data.
    - **Signed object-storage download URLs** (`app/routers/account.py`, `app/routers/api/v1/exports.py`): a time-limited signed URL minted by the exports service.

## Testing Requirements

- **New code must have comprehensive test coverage** - aim for ~100% on new code
- **Test both layers**: unit tests for service functions, integration tests for routes/API endpoints
- **Cover happy paths and key edge cases** - don't just test the golden path
- **All existing tests must pass** - never break existing functionality
- Tests live in `tests/` mirroring the app structure
- **E2E tests** live in `tests/e2e/` and run separately via `make e2e`. They cover SAML SSO flows (SP- and IdP-initiated), SLO, MFA (email and TOTP), group-based SP access, and login using Playwright. They are excluded from `make test`.
- **Test environment**: Tests set `IS_DEV=true` (in `tests/conftest.py`) to bypass production validation

## Agent Workflow

- Use `/pm` to add items to the product backlog and prioritise the roadmap (GitHub, `Pageloom/weft-id-roadmap`)
- Use `/lead` to groom a backlog item into iterations and implement them one per session (for M/L/XL items)
- Use `/dev` to implement items from the roadmap backlog (checks GitHub issues and draft security advisories first, for S/M standalone items)
- Use `/test` to review quality and push coverage intelligently
- Use `/compliance` to verify architectural principles are followed
- Use `/security` to scan for OWASP Top 10 and other security vulnerabilities
- Use `/deps` to audit third-party dependencies for known CVEs and vulnerabilities
- Use `/refactor` to analyze codebase for refactoring opportunities and technical debt
- Use `/changelog` to draft changelog entries from git history before tagging a release
- Use `/tech-writer` to review app copy for clarity and maintain the documentation site

## Issue Tracking

Open work is tracked on GitHub, not in `.claude/ISSUES.md`. The repository is public. See
`.claude/references/issue-tracking.md` for labels and commands.

- Vulnerabilities in our own code (`/security`, or found along the way) go to **private draft
  security advisories**. Never put an unfixed vulnerability in a public issue, a commit message,
  a PR body, or a file under `.claude/`
- Everything else is a GitHub issue: `/test`, `/compliance` and `/tech-writer` findings are `bug`
  with a `severity-*` label; `/deps` findings are `security` + `dependencies` with a `severity-*`
  label; `/refactor` findings are `enhancement` with a `prio-*` label
- `/dev` checks draft advisories and open issues before the roadmap backlog (bugs before features)
- **When resolved:** `Fixes #N` in the commit message closes the issue. For an advisory, tell the
  user the fix has landed; publishing or closing it is their decision
- `.claude/ISSUES_ARCHIVE.md` is frozen history (still used for regression hunting)

## Roadmap and Backlog

Features and the roadmap are tracked in the public `Pageloom/weft-id-roadmap` repository and
ordered in the WeftID GitHub project (`Pageloom` project 2), not in `.claude/BACKLOG.md`. See
`.claude/references/roadmap.md` for the structure and commands.

- Top-level issues are stages, in order. Their sub-issues are backlog items in priority order;
  groomed items have iteration sub-issues
- The roadmap is public and read-only for outsiders. Never write PII, customer or prospect
  names, or anything that puts a customer, competitor or vendor in a bad light
- **When completed:** `Fixes Pageloom/weft-id-roadmap#N` in the commit message closes the item
- `.claude/BACKLOG_ARCHIVE.md` is frozen history (items completed before 2026-10-03)
