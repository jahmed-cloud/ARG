# Changelog

All notable changes to Azure Resource Guardian are documented here.
Format: [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Reports in colour, draw.io one click away - 2026-12-17
- The report summary opens with **actionable findings by severity** as a pie chart in severity colours. The cost
  section shows the monthly trend in Azure blue and **12-month cost by service** as a pie. They are mermaid
  charts, so they render in the portal, the web app, the PDF, GitHub and VS Code.
- Severities are **coloured badges** (critical red, high orange, medium amber, low blue) in the portal, the web app
  and the PDF.
- **draw.io download:** `architecture.drawio` and `backlog.csv` are listed under *Downloads* next to the report
  pages in the portal, and the web app's Analysis page has a **Diagram (draw.io)** button. The Architecture
  page's *Export draw.io (all)* is a button now, not a plain link.
- The PDF export labels and the portal's home page describe the three-page reports.
- New README screenshots from a made-up demo subscription. Images `632db58` (amd64 and arm64) on ghcr.io.

### CVE check: a short why and an action per result, faster, App Service ready - 2026-12-17
- Every CVE check result carries a short **why** (`reason`) and an **action** (`action`), e.g. "Branch affected; App
  Service hides patch level" / "Run php -v in Kudu SSH". The response adds `steps`: resources per verdict and action,
  internet-facing first.
- **Defender confirms:** a CVE that Defender's vulnerability scan lists on a machine makes it impacted and replaces the
  version guesses. The exploited-in-the-wild list counts these confirmations (`confirmed`), also for products the
  vendor / product matching does not know. A pending kernel package (`linux-image-*`, `kernel`) reads "Kernel update
  pending".
- **Unreported Linux kernels and Windows builds** are triaged with Update Manager's last assessment: security updates
  pending, reboot pending, never assessed, or stopped.
- **Fixed:** Windows Server 2012 R2 read `windows_server_2012:r2` as a version and showed as not affected.
- **Faster:** CPE matches are indexed by product, and the Docker API reads only the newest snapshot id while its facts
  are cached.
- **Azure App Service:** cache on the shared `/home` (or `CVE_CACHE_DIR`), atomic writes, one download per key at a
  time, a stale copy while a source is down, `NVD_API_KEY`, 10 s connect timeout.
- Compute > CVE check shows the action in a new **Action** column (Docker UI and local portal) and in the CSV.

### Fixed: savings lost to throttling - 2026-12-17
- **Resource Graph throttling** (`RateLimiting`, 15 queries per 5 s per user) no longer drops a scanner's results, and
  with them its savings, when analyses run in parallel: queries wait for the quota reset
  (`x-ms-user-quota-resets-after`) and the process paces itself under the quota after the first throttle.
- **Cost Management throttling** (429 after retries) no longer re-runs the query without CostUSD, which left the
  subscription without a billing-currency rate (savings in USD only, "n/a" on the index). The rate falls back to the
  12-month rows when the 30-day rows lack CostUSD, and the reports index prices the USD savings of reports already
  written without a rate from their cost files.

- **Reports are three pages instead of 17.** `README.md` (summary, actions by area, cost, design critique, AI
  review), `findings.md` (every finding by area) and `appendix.md` (estate overview, providers, inventory, scanner
  runs), plus `raw/` and `backlog.csv`. A report is 57% shorter (27,500 to 11,900 words on a test subscription) and
  repeats less: defaults stated once, no generic cost lines, no restated resource facts. Older reports still open.
- **Architecture diagrams download as draw.io.** *draw.io (all)* on the Architecture page saves every diagram
  (tenant, landing zone, each subscription's resources and network) in one editable file with Azure icons. Each
  report adds `architecture.drawio`.
- **Local runs are faster:** 80 s instead of 147 s on a test subscription, 59 s for a re-run within six hours. Six
  scanners run at once, the cost queries run alongside them, repeated Azure lookups are shared, and cost data is
  cached for six hours.
- **Images are on GitHub Container Registry** (`ghcr.io/jahmed-cloud/azure-resource-guardian-*`) instead of
  Docker Hub. Deploy to Azure, `docker-compose.hub.yml` and `build-push.sh` use it; set `ARG_REGISTRY` to push
  elsewhere. Docker Hub keeps the older builds.
- **Deploy to Azure: choose the database size and region.** A region without PostgreSQL capacity
  (`SkuNotAvailable`: Central India offers no Burstable size) no longer blocks the deployment: set **Database
  Location**, or a **Database Sku** including the newer Basv2 sizes.
- **The README is a third of its length:** one page on how to run ARG, what it checks and what you get, with the
  details in `docs/`.
- **Deploy to Azure costs about $29 a month instead of $42.** The default plan is B1: one API process and one scan
  at a time. Choose B2 for two of each.
- Deploy to Azure is one click. It needs only an admin password, creates PostgreSQL (reachable only from the app,
  TLS required) and generates the keys. Before, the form needed an existing database URL and two hand-made keys.
- The frontend image reads the API address from `ARG_API_UPSTREAM`. App Service no longer depends on a quoted
  `sed` startup command, and only the API takes port 8000.
- Published the [b48b040 source](https://github.com/jahmed-cloud/ARG/tree/b48b040) for AMD64 and ARM64.
  App Service and Compose default to `latest`. Set Image Tag or `ARG_IMAGE_TAG` to pin a build.

### Deployment and scans - 2026-12-13

- Added an Azure App Service deployment button for the published containers with external PostgreSQL.
- Commit pending jobs before dispatch so a fast worker can see the new scan.
- Omit submitted inputs from validation errors to prevent passwords appearing in malformed login responses.
- Verify schedule defaults independently of local overrides.

### Finding evidence and actions - 2026-12-13

- By issue shows an example action. Expand the row to inspect the sample and open its finding.
- Finding details show up to four scanner observations, the next action, risks and verification.
  Expand the instructions, raw evidence and context for the full record.
- Deep dives link repeated instructions to the first matching fix within the same issue and page.
  Each resource keeps its own evidence and verification.

### One finding per issue - 2026-11-11
- **No duplicate findings**: findings are stored by a fingerprint (resource ID in any casing, or tenant + Entra
  object, plus the finding type; migration `c9f4a1b7d305`). A re-scan updates the row, so acknowledged / suppressed
  / false-positive status survives. Entra ID findings are stored once per tenant, not once per subscription.
- **Less duplicate work**: Entra ID scanners run once per tenant and scan; settings are read once per job.
- **Findings on a resource that should be removed are folded into that finding** (`evidence.covers`); it takes the
  highest severity among them. Not applied where a person dismissed the removal.
- **Expired app secrets / certificates**: one finding per app.
- **Scan totals**: resources are counted once (were summed per scanner: 735 for a subscription of 17); findings are
  counted after merging. Online and offline now report the same numbers.
- **Shorter text**: network-exposure findings name only the problem in the title; prerequisites appear once.
- **Findings page**: "By issue" view (one row per issue, the fix shown once, the Azure Policy that prevents it);
  ordered by severity, then saving; the Savings column and the bulk actions work (wrong field name, wrong request
  body). `GET /findings/groups`.
- **Overview**: potential savings and identity issues come from findings (they read tables nothing writes).
- **Stat tiles** count finding types the scanners emit; tiles nothing fed were renamed to what is measured.
  Identity score counts expired credentials, dormant users, guests and standing access (old type names matched
  nothing).
- **Security**: login lockout (`MAX_LOGIN_ATTEMPTS`, `LOCKOUT_DURATION_MINUTES`, per account and address, HTTP 429);
  same response time for unknown users; security headers and a Content-Security-Policy on every nginx response
  (index.html had none); the Docker Hub compose file binds PostgreSQL and the API to this machine only; Terraform
  state uploads above 1 MB pass nginx.
- New: `CONTEXT.md`, `TASK.md`.


### CVE check, containers, web endpoints and policy graph - 2026-10-24
- **CVE check** (Compute > CVE check, local portal and Docker UI, admins; `scripts/subscription_analysis/cve.py`):
  which VM, Arc server, SQL Server instance, App Service app or container a CVE concerns - NVD's affected versions (one
  CVE per request, cached a day) and CISA's Known Exploited Vulnerabilities catalog (once a day) matched to the
  inventory, with impacted / potentially impacted / not affected, the reason and the fixed version; recently exploited
  CVEs for products the estate runs, each with a Check button. Only the CVE ID is sent; no CVE database is mirrored.
  Appliance firmware: FortiOS, FortiWeb and PAN-OS. Routes: `GET /estate/cve/<id>`, `GET /estate/cve/kev`.
- **Containers** (Compute > Containers): every container of Container Apps, Container Apps jobs, Container Instances
  and App Service custom containers - image, registry, tag / digest, network exposure, state and the packages Defender
  reports outdated in that exact image. An Azure Container Registry image without findings is "no Defender findings"
  (up to date or not scanned), not "scanned".
- **One exposure verdict** (`network.container_exposure`, `network.web_endpoint`) for the inventory, Compute and the
  CVE check: a Container App with external ingress in a VNet-internal environment is VNet only, not internet-facing;
  deployment slots get their own exposure; apps with public access off are not counted as internet-facing.
- **Web endpoints in the Estate inventory**: App Service apps and slots, Static Web Apps and Container Apps carry their
  hostname and custom domains - in the resource dossier, searchable, a *Web exposure* filter and breakdown, CSV columns.
- **Policy graph** (Policy > Graph): how policy reaches a scope (parent chain, initiatives where they are assigned,
  inheritance, exclusions, what is in effect) or where an initiative is assigned, drawn server-side with the Azure icons
  (`policy_graph.py`, `GET /estate/policy-graph.svg`); tree scopes and assignments open it directly. Tree scopes name
  the initiatives assigned on them.
- **Menus**: one-line descriptions for every page (local portal menu, Docker sidebar on hover). Fixed: the local
  portal menu showed "BE" instead of its chevron.
- Tests: `test_cve_check.py`, plus container, web endpoint and graph cases in the Compute, Policy, Estate and portal
  tests.

### Compute, Policy and grouped menus - 2026-10-22
- **Compute** (local portal `/compute`, Docker UI *Compute*, admins): every VM and Azure Arc server with the
  operating system it reports, end of support (`scanners/base/lifecycle.py`), public IP, vulnerability scanner,
  pending security updates (Update Manager), outdated packages and CVEs (Defender), SQL Server instances, and the
  language runtime of every App Service app. Machines, SQL Server and App Service views, filters in the URL, search
  across software / packages / CVE IDs, a machine dossier and CSV. Collected with the estate refresh;
  `GET /estate/compute`.
- **New findings** (`machine_security_scanner`): `internet_facing_machine_unpatched`,
  `machine_vulnerability_scan_missing` (with the Defender for Servers Plan 1 cost) and `sql_server_end_of_support`,
  each with implementation guidance. `vm_unsupported_os` reads the reported OS, covers Arc servers and warns before
  the date and for machines on ESU.
- **Policy** (local portal `/policy`, Docker UI *Policy*, admins; `scripts/subscription_analysis/policy_analyzer.py`):
  issues, an assignment tree by scope with Microsoft's management group / subscription / resource group icons
  (search shows where an assignment is made and where it applies), assignments with the effect each of their
  policies runs with (initiative drill-down and CSV in the assignment dossier), the policy in effect per subscription,
  policies in force, exemptions and a markdown report (`GET /estate/policy`, `/estate/policy.md`).
- **Built-in vs custom definitions**: Resource Graph also returns built-in, static and capability definitions; only
  `policyType == Custom` ones are now read as custom, so built-ins keep their real source.
- **Grouped menus**: the local portal's menu groups Estate (Inventory, Compute, Architecture) and Governance (Policy,
  Landing zone); the Docker sidebar adds an Estate group and its groups fold under their headings (remembered per
  browser; the group of the open page always shows).
- Both pages are built in ARG's workspace design. 76 scanners, 117 finding types
  ([scanner-catalog.md](docs/scanner-catalog.md)). Tests: `test_compute_view.py`, `test_policy_analyzer.py`.

### Estate, architecture, analysis, guidance and AI review - 2026-10-19
- **Estate page in the Docker UI** (admins): every resource across the connected subscriptions with filters,
  breakdowns, usage profiles, cost, suggestions, CSV and markdown overview; refreshed by the worker after every scan
  (`ESTATE_REFRESH_AFTER_SCAN`) or on demand. API: `/api/v1/estate`, `/estate/status`, `/estate/refresh`,
  `/estate/overview.md`. Migration `f3b8d2a6c917` (`estate_snapshots`).
- **Architecture**: network diagrams (hubs, spokes, peering, routes, DNS, firewalls) and a landing-zone view that
  compares management groups and Azure Policy in force with the Azure Landing Zones reference (pinned library,
  `python -m scripts.update_alz_library`); local portal and Docker UI.
- **Analysis page** in the Docker UI: the 5-part subscription analysis written by the worker after each scan
  (`ANALYSIS_REPORT_AFTER_SCAN`), backlog CSV (Azure Boards import), zip download. Migration `b5d2e8f1c3a7`.
- **Finding dossier**: a finding opens in a side panel (Findings, Cost Savings, Estate) with scripts, analysis,
  evidence, resource context, related findings and implementation guidance (why, when not, effort hours / story
  points, run-cost change, references).
- **ARG's own UI throughout**: Overview, Findings, Cost Savings, Settings and the layout keep ARG's design; the
  Estate, Analysis and Architecture screens, the finding dossier and the analysis settings are built in ARG's
  workspace language (`components/workspace`).
- **Reasoning and AI review**: built-in reasoning on every finding; optional AI review by an Azure OpenAI deployment
  in your own tenant (Settings, off by default; GUIDs masked; Entra ID sign-in or `ARG_AOAI_API_KEY`).
- **Insights**: Defender for Cloud and Advisor items correlated with ARG findings (no double counting), retirement
  calendar, resilience posture, fit-for-purpose network access decisions (`sensitive_data_tags`).
- **Analysis settings** (local portal *Settings* page, Docker *Settings*; `scanner_settings`, migration
  `a7c41e9d2b58`): optional checks, blocked providers, confidential-data tags, AI review, currency, amortized cost,
  required VM extensions, landing-zone mapping. `.env` (`AMORTIZED_COST`, `DISPLAY_CURRENCY`,
  `REQUIRED_VM_EXTENSIONS`) sets the defaults until saved.
- **Reset findings** (admins) and a sign-in check before a scan runs (no mock data when credentials fail).
- **Azure DevOps**: `azure-pipelines.yml` with the same checks as the GitHub workflow, including the gitleaks secret
  scan; guides [prerequisites.md](docs/prerequisites.md) and [azure-devops.md](docs/azure-devops.md). Throw-away
  script folders (`scratch/`, `tmp/`, `local/`, `*.local.*`) are git- and docker-ignored.

### Currency dropdown and amortized / actual cost - 2026-10-19
- **Currency dropdown** in the Docker UI top bar and the local portal: *Billing currency* (the invoice's, at Cost
  Management's own rate), USD, or any currency with a European Central
  Bank reference rate. Dashboard, Cost Savings, Findings (including amounts inside titles), local report pages, the
  portal dashboard and the estate page convert; the choice is remembered per browser. `GET /api/v1/dashboard/currency`.
- **Amortized or actual cost.** Amortized stays the default; switch with Settings → Analysis settings (Docker and
  local portal), `--actual-cost` / `AMORTIZED_COST=false` (CLI and local portal) or `amortized_cost` in
  `--config`. Every Cost Management query without an explicit type follows it; budgets keep actual cost.
- The default currency, the cost basis and the required VM agent extensions are analysis settings (see above);
  the Docker billing rate comes from the estate snapshot. Tests: `test_currency_choice.py`,
  `test_billing_currency.py`, `test_currency_and_cost_basis.py`.

### Azure Policy governance - 2026-10-18
- **Policy scanners** (one shared Resource Graph snapshot per subscription, including assignments and exemptions
  inherited from management groups): `policy_assignment_scanner` (nothing assigned, DoNotEnforce),
  `policy_exemption_scanner` (no expiry, expired, orphaned, whole-initiative waivers), `policy_remediation_scanner`
  (DeployIfNotExists / Modify with non-compliant resources and no remediation task ever), `policy_effectiveness_scanner`
  (Indexed-mode definitions aimed at resource groups / subscriptions; "Allowed locations" without "Allowed locations
  for resource groups"), `policy_coverage_scanner` (resource types no assignment evaluates). Each finding lists the
  affected objects and the `az` commands to fix them.
- **What governs this resource?** Assignments scope by scope (with `notScopes`), covering exemptions and compliance per
  policy for one resource id: Governance page card, `GET /api/v1/governance/what-governs`, `python -m scripts.what_governs`.
- **`python -m scripts.find_managed_policy --managed-by <value>`** lists every policy object a deployment tool stamped
  with `metadata.managedBy` - the recovery list when its state is lost.
- **`vm_required_extension_scanner`** (opt-in, `REQUIRED_VM_EXTENSIONS`): VMs and optionally Arc servers missing or
  failing a required agent extension.
- The Governance page's policy tile counts the new policy findings. Reference: [docs/azure-policy.md](docs/azure-policy.md),
  [docs/azure-policy-limits.md](docs/azure-policy-limits.md). Tests: `test_policy_scanners.py`.
- **Secret scan in CI:** a gitleaks job scans the full history on every push and pull request. Generated
  `SECRET_KEY` / `ENCRYPTION_KEY` values from the first commit are revoked - installations still using them must
  rotate ([docs/docker-deployment.md](docs/docker-deployment.md#rotating-secret_key-and-encryption_key)).

### Security - 2026-10-18
- **Webhooks cannot reach internal services (SSRF).** Slack / Teams / custom webhooks are delivered only to `https://`
  URLs without credentials whose host resolves to public addresses; loopback, private, link-local and cloud metadata
  (`169.254.169.254`) are refused and redirects are not followed. `WEBHOOK_ALLOW_PRIVATE_HOSTS=true` allows an internal
  receiver on purpose (metadata stays blocked).
- **Password reset links are no longer written to the log.** Without SMTP no reset email is sent and nothing but the
  recipient and subject is logged, also when delivery fails; admins reset passwords under Settings - Users.
  `LOG_PASSWORD_RESET_LINKS=true` restores the old behaviour for local development (warned about at start).
- `GET /auth/system-status` returns booleans only (no SMTP host name).
- `FRONTEND_BASE_URL` is validated (http(s), host, no credentials / query / fragment); a non-https URL in production
  is warned about. Production refuses the placeholder `ENCRYPTION_KEY` and a default or short `ADMIN_PASSWORD`, not
  only the placeholder `SECRET_KEY`.
- Details: [docs/docker-deployment.md](docs/docker-deployment.md#security-settings). Tests: `test_security_hardening.py`.

### CI/CD gate, API keys and cheaper regions - 2026-10-18
- **CI/CD gate.** `python -m scripts.subscription_analysis --fail-on high` exits 2 when findings at or above the
  severity remain (`--gate-ignore` types); `--sarif`, `--junit` and `--ci-json` write GitHub code scanning / Azure
  DevOps test results; GitHub Actions and Azure DevOps annotations and job summaries. Guide: [docs/ci-cd.md](docs/ci-cd.md).
- **Personal API keys** (Settings - API keys): `Authorization: Bearer arg_...` or `X-API-Key`, acting as their owner
  (same role and subscriptions), at most 10 active, 1-365 days, stored as SHA-256 hashes; a key cannot create keys.
  `GET /api/v1/findings/gate?fail_on=high` answers `passed` for pipelines.
- **Local portal API** under `/api/v1` (subscriptions, analyses, reports, findings, gate, SARIF, JUnit) with
  `Authorization: Bearer <ARG_PORTAL_API_TOKEN>`; OpenAPI at `/api/v1/openapi.json`.
- **AI prompt (API only).** Every report folder gets `ai-prompt.md` (instructions, context and findings, GUIDs masked)
  to paste into an approved AI assistant; also `GET /api/v1/reports/{key}/ai-prompt` and `/api/v1/findings/ai-prompt`.
- **Cheaper regions** (`cheaper_region_available`, wave 3): running VMs and Premium App Service plans whose size lists
  at least 10 % and USD 20/month cheaper in another region of the same geography, limited to "Allowed locations"
  policies and valued at the resource's own price; shown as **Region move** and kept out of the savings totals.
  Regional VM prices keep regions that share a meter.
- **Tenant-wide data for admins and contributors only.** Identity (Entra ID) findings, score and trend are hidden
  from subscription owners, readers and auditors everywhere (Findings, exports, dashboard, reports); on-demand scans
  are for admins and contributors.
- **Daily automatic scan at a fixed time**: `FULL_SCAN_SCHEDULE` (cron, default `0 9 * * *`) in
  `SCAN_SCHEDULE_TIMEZONE` (default `Asia/Kolkata`); skipped, not failed, while no subscription is connected.
- **The local admin from `.env` always stays**: it cannot be deactivated, demoted, deleted or reset in the UI, and
  every backend start restores it from `.env`.
- `connect_azure --client-id` connects a principal an Entra admin created (tenants where users may not register
  applications). The header's Start a Scan opens the scan dialog.
- Parallel local analyses share one cached `az` token and give `az` 45 s: no false "sign-in is no longer valid" under
  load.
- Sign-in page fits the window without scrolling.
- Removed never-used code (`azure_service`, `cost_service`, unused Redux slices and helpers) and dependencies
  (pandas, numpy, aiohttp, flower, passlib, tenacity, unused azure-mgmt SDKs, axios, @mui/lab, ESLint, Vitest).
- Example names in tests and docs are neutral placeholders.

### Subscription-scoped access - 2026-09-30

- Anyone in the configured Entra tenant can sign in with Microsoft (`ENTRA_AUTO_PROVISION`, needs
  `AZURE_OAUTH_TENANT_ID` set to the tenant GUID). Without a group they are viewers and see only the subscriptions
  they are Owner of in Azure (checked at sign-in and every token refresh with the tenant's scanner principal,
  30-minute lease, fail closed) or were given reader access to in ARG - nothing until then.
- `ENTRA_ADMIN_GROUP_IDS` members are admins, `ENTRA_CONTRIBUTOR_GROUP_IDS` members analysts (every subscription,
  scans and findings, not tenants or users). Roles of accounts created by Microsoft sign-in follow the groups at
  every sign-in and cannot be changed in Settings; those sessions end after `ENTRA_SESSION_HOURS` (12).
- Owners and admins manage readers per subscription (Subscriptions - Manage access): an ARG account by email, or an
  Entra user looked up through Microsoft Graph (User.Read.All on the scanner principal). Audit-logged; nothing
  changes in Azure. API: `GET/POST /subscriptions/{id}/access`, `DELETE /subscriptions/{id}/access/{grant}`.
- One filter (`backend/services/access.py`) now limits every read route - dashboard, findings, costs, governance,
  security, scans, drift, subscriptions, reports - to the caller's subscriptions. Viewers previously saw the full
  dashboard and scan list; they now see only their subscriptions. Auditors can now read the subscription pages (they were
  blocked from most). Identity, Remediation and Start a Scan are hidden for viewers.
- Fixed: "Sign in with Microsoft" failed on every attempt (`settings.JWT_ALGORITHM` does not exist; the setting is
  `ALGORITHM`).
- Migration `d4e1a7c3b902`: reader grants for local accounts, `users.entra_managed`.
- Tests: unit rules, a dashboard check that a viewer without access gets an always-false filter on every query, and
  a PostgreSQL test of isolation on every scoped route, grants and Microsoft sign-in.

### Reader roles on every subscription - 2026-09-29

- `scripts/Grant-ArgRoles.ps1` assigns Cost Management Reader and Security Reader (plus Reader with
  `-IncludeReader`) on every subscription the `az login` can see, in all signed-in tenants, to yourself (`me`,
  default), a user, a group or a service principal such as `arg-scanner`. Roles already in place, also inherited
  ones, are skipped; subscriptions where you cannot assign roles are skipped with the reason; `-WhatIf` previews.
  Documented as the manual step for the Docker stack and for the local scanner's prerequisites.

### Connect Azure in one command - 2026-09-29

- `python -m scripts.connect_azure` connects the Docker stack the way the local scanner works: after `az login` it
  creates or reuses the read-only service principal `arg-scanner`, assigns Reader, Cost Management Reader and
  Security Reader on each subscription (existing roles skipped), and registers the tenant and subscriptions in ARG.
  By default it takes every subscription the `az login` can read (Enabled, Warned, PastDue) in all signed-in
  tenants, one principal per tenant; a subscription without rights to assign Reader is skipped with the reason and
  a summary lists connected and skipped ones. `--current-tenant-only` and `--subscription` limit it, `--scan`
  starts a scan, `--new-secret` replaces an expiring secret. The secret goes
  from Azure straight to ARG's API and is never printed. The manual Settings / Subscriptions steps remain.
- `PATCH /api/v1/tenants/{id}` also accepts `client_id` / `client_secret`, so an expired secret no longer means
  deleting the tenant (which requires deleting its subscriptions and their scan history). Omitted fields are kept.
- The frontend container health check uses `127.0.0.1`: busybox `wget` resolved `localhost` to `::1`, nginx listens
  on IPv4 only, and the container always reported unhealthy.
- New guide [docs/connect-azure.md](docs/connect-azure.md) (one command, manual, secret rotation, troubleshooting);
  README, deployment, local development, runbook, contributing and architecture docs updated. README shows scans
  and reports screenshots.

### UI screenshots and sign-in - 2026-09-29

- README shows the redesigned Docker UI (sign-in, overview, findings, settings; `docs/images/`) and a default
  sign-in table for the Docker UI and the local portal.
- `python -m scripts.configure_env --rotate-admin` writes a new random `ADMIN_PASSWORD` to an existing `.env` and
  prints it; the backend applies it on its next start.
- Merged upstream through `9f8b159` (amortized cost, resource providers, VM right-sizing, Podman) with the redesigned
  UI; `MEMORY.md` is kept locally as upstream decided.

### Changed
- **Savings at your own price.** Savings that were list-price estimates are now valued at the resource's own
  30-day amortized cost, so negotiated discounts, reservations and savings plans count. Removals (idle IoT Hub,
  unattached disk, old snapshot, unused or orphaned public IP, public IP next to Bastion, empty load balancer and
  Application Gateway, unused Private Link DNS zone) save what the resource actually costs; price changes (App
  Service plan generation) are scaled to it, never above the list-price difference. Without cost data the list
  estimate stays, labelled as such (`saving_basis`, `list_price_saving_usd`, `amortized_cost_usd_30d` in the
  evidence). See the guide, section 5a-2.
- **Cost basis is amortized cost.** Actual cost put reservation and savings-plan purchases on the subscription that
  bought them, so a VM covered by a savings plan bought elsewhere showed ~2 CHF a month instead of ~147 CHF, and
  the buying subscription looked expensive. Per-resource cost, subscription totals, trends, savings and the estate
  now use AmortizedCost (Cost Management spreads the commitment over the resources that use it); the report states
  the basis and shows the invoiced (actual) cost next to it. Budgets are still compared with actual cost (that is
  what Azure evaluates), and Marketplace SaaS stays on actual cost (purchases are not amortized). VM right-sizing
  detects commitment coverage from invoiced vs amortized cost. The Docker cost dashboard uses the same basis.
- The Copilot skill (`.github/skills/arg-subscription-analysis`) stays in the repository and is up to date: PDF
  export, `-Parallel` / `-Estate` runs, the idle and utilisation logic, amortized cost, budgets on their own scope,
  resource providers and validated VM right-sizing.

### Added
- **Podman on Windows.** `scripts/Start-PodmanStack.ps1` builds and starts the Docker stack with Podman Desktop:
  it builds with `podman build` (podman-compose on Windows drops the `dockerfile:` path) from a clean
  `git archive` of HEAD (the Windows client ignores `.dockerignore`) and runs the stack rootless, so its ports
  reach Windows `localhost`. See local-run.md, section 8.
- **Resource providers.** Each report (01 - Current findings, section 7) shows which providers the subscription
  accepts (registered) and which not, against what it uses: in use, registered but not in use, platform (always
  registered), not registered, registering, and in use but not registered. It lists the "Allowed resource types" /
  "Not allowed resource types" policy assignments that apply (on the subscription, a resource group or an ancestor
  management group, enforced or audit only). The estate overview adds the same view across all subscriptions. New
  finding `resource_type_denied_by_policy` (`resource_provider_policy_scanner`) for resource types in use that such a
  policy denies. Registered but unused providers are not findings - Azure registers many on its own.

### Removed
- `MEMORY.md` is no longer part of the repository; maintainers keep their AI-assistant notes locally.

### Fixed
- VM right-sizing titles and severity used the list-price difference while the saving was capped at what the VM
  actually costs (e.g. "~USD 142/month" on a finding worth USD 66). Title, severity and savings now use the capped
  value, the description names both figures and why they differ, and a capped saving under USD 10/month is not
  suggested.
- The backend container stopped at once when its image was built from a Windows checkout
  (`exec /entrypoint.sh: No such file or directory`, CRLF line endings). `.gitattributes` keeps shell and docker
  files LF, and the image strips carriage returns from the entrypoint. `.dockerignore` keeps `reports/` and
  `.venv-local/` out of the build context.
- **Budgets were compared with the whole subscription.** Resource-group budgets and budgets filtered to a meter (for
  example one per AI model) were judged against the entire subscription's monthly cost, producing "exceeded by
  80,391 %" on a 20 CHF budget. Each budget is now evaluated like Azure does: actual cost at its own scope and with
  its own filter, with Azure's current spend in the evidence. "Overlapping budgets" is reported only for budgets
  with the same scope and filter. The report overview compares only subscription-wide, unfiltered budgets with the
  subscription total, and budgets show "-" instead of a 0.00 cost.

### Added
- **Validated VM right-sizing** (`vm_rightsizing_scanner`, finding `vm_rightsizing_opportunity`). Based on Azure
  Advisor's documented resize criteria with the stricter user-facing limits for every VM: over 30 days of 30-minute
  windows, the target size must keep CPU P95 at or below 40 % (P99 at or below 80 %), memory P99 at or below 60 %,
  disk use at or below 40 % of its limits and network under 100 Mbps; keep Premium Storage, Accelerated Networking,
  CPU architecture, Hyper-V generation, the temp disk and the disk / NIC counts; be offered in the region and be
  cheaper. Burstable targets must also stay under their documented base CPU performance. Candidates are Azure
  Advisor's own target and one size down in the same family; the cheapest that passes wins, and Advisor targets
  that fail are named with the failed check. Network appliances, Spot, scale-set / AKS / Databricks VMs, ephemeral
  OS disks and VMs younger than 30 days are never suggested. The value is the retail price difference, capped at
  the VM's actual cost; commitment-covered VMs and end-of-life series are called out. The estate overview lists
  the validated suggestions first; its average-CPU list is now labelled a screening list.

### Fixed
- VM retail prices match both price-list name formats (`Standard_D8s_v5` and `D8als v6`).
- A portal analysis that fails with an `ImportError` (code updated while the portal was running) now says to restart
  the portal instead of only showing the import error.
- **An expired `az login` no longer produces a partial report.** Conditional Access can expire the CLI token in the
  middle of a run; every scanner then logged warnings and the report was written with holes. The credential now
  fails fast after the first token error (`FailFastCredential`) and the run stops with "run az login again"; token
  calls time out after 60 s instead of hanging when `az` waits for an interactive prompt.
- The local portal no longer hangs on start-up or page loads when the Azure CLI session has expired (20 s token
  timeout, clear message to run `az login`).
- `docs/run-locally.md` (portal start, sign-in, reports, stop, troubleshooting) - `local-run.md` linked to it.
- `python -m scripts.generate_scanner_catalog` regenerates `docs/scanner-catalog.md` from the scanner registry.
- `.env` is no longer tracked (it only held the `.env.example` placeholders; `.gitignore` already excluded it).

### Docker workspace redesign and review - 2026-09-28

- Pulled upstream v0.2 through `da69387`, preserving local changes and Docker configuration.
- Redesigned the React sign-in, navigation and overview with a restrained forest/stone palette, editorial typography, grouped navigation, an estate summary, prioritized findings and guided first-use setup.
- Fixed concurrent database-session use in the dashboard, applied subscription filters to all summary queries, and replaced fabricated zero-cost history with recorded billing data.
- Unassessed posture areas display no score; invalid/reversed history dates return validation errors. History failures now show an explicit message.
- Sorted priority findings by severity explicitly and placed unknown savings last.
- Corrected the upstream nearest-rank percentile implementation and added boundary coverage.
- Hardened the Linux entrypoint against Windows CRLF line endings.
- Validation: 236 Python tests pass; frontend TypeScript/Vite production build and targeted Python lint pass.

### Upstream refresh and Estate integration - 2026-09-26

- Pulled five additional commits through `8929fe9`, retaining estate inventory/configuration/usage, the Marketplace SaaS scanner, parallel analysis and report naming fixes alongside the local improvements.
- Resolved the shared stylesheet overlap without dropping estate-specific styles or the responsive design.
- Extended responsive and keyboard support to Estate, added accessible view/sort/expansion states, and surfaced network/status failures.
- Prevented duplicate estate metric collection when multiple refresh requests arrive together; a concurrent-request regression test verifies one collection.
- Revalidated the expanded offline suite: 205 tests pass. See the [validation record](docs/merge-validation.md) for browser checks and integration limits.

### Local merge and deployment improvements - 2026-09-25

- Integrated upstream `4c8108f` with the local source snapshot; retained local originals in an ignored backup. See [merge decisions and validation](docs/merge-validation.md).
- Kept the local portal, subscription CLI, scanner pagination, parallel ARM enrichment, governance configuration, remediation scripts and full-stack deployment from upstream.
- Added BuildKit pip/npm download caches and strict frontend lockfile installation to the existing multi-stage images.
- Fixed production port removal using Compose reset tags and corrected `ENVIRONMENT` to `APP_ENV`; right-sized API worker/pool defaults.
- Made worker, scheduler and frontend startup wait for backend readiness. Readiness returns 503 on database failures; added pooled connection checking.
- Added persistent report and Beat volumes, loopback-only development database/API bindings and an optional Redis development override.
- Added safe environment generation, dependency-hash caching in local launchers, LF shell-script rules, and a CI workflow for Python, frontend and container smoke checks.
- Removed `.env` from the tracked working tree and replaced reusable secret values in `.env.example` with placeholders. Git history is unchanged.
- Added route-level loading/error recovery, deferred page bundles, a same-origin API default, and a real favicon.
- Improved React dashboard hierarchy, mobile drawer behavior, Scans navigation, keyboard labels, focus visibility, reduced-motion support and shared table containment.
- Kept successful dashboard data during refresh errors, canceled obsolete requests and prevented overlapping polling.
- Refreshed the local portal with a workspace overview, responsive cards/tables, clearer selection counts, mixed-state select-all, empty search state and inline connection/action errors.
- Moved local login throttling off the async event loop; added regression tests for readiness and environment generation.
- Fixed offline Alembic SQL generation for the existing finding-script migration while retaining its online behavior and migration identity; added a regression test.
- Added architecture, local setup, deployment/rollback, and validation documentation; corrected stale README development commands and nonexistent folders.


## [0.2] - 2026-09-28

### Fixed
- **Utilisation that averaged away busy periods, and "saturated" from one-minute spikes.** An App Service plan
  that idles with nightly one-minute bursts showed 1.5 % CPU in the reports while the Azure portal chart (daily
  maximum) showed 100 %, and `app_service_plan_cpu_saturated` fired on any one-minute peak of 95 %. Metrics now
  carry an hourly profile - **busiest hour**, **P95 of hourly averages** and **hours with a 90 %+ burst** - next to
  the 30-day average and the one-minute peak. Saturation needs a busy hour (80 %+) or a busy month (60 %+ average);
  bursts are reported as bursts.
- `sql_database_utilization_scanner` reads CPU / DTU hourly: idle = no connections and no hour above 5 % (maintenance
  spikes no longer hide an unused database), under-utilised = connections but no hour above 5 %, saturated = an
  hour at 80 %+ (was: any one-minute peak of 95 % with a 10 % average).
- Estate: the hourly profile for every percentage metric - CPU busiest hour column, P95 and burst hours in the
  tooltip, memory busiest hour, and the busiest hour of API Management capacity, Cosmos DB RU, Data Explorer
  ingestion and storage percentages in the Usage column. Right-sizing also excludes VMs whose busiest hour is 40 %+
  and shows the busiest hour next to one-minute bursts.
- **No emoji anywhere:** severity labels in reports are plain `Critical` / `High` / `Medium` / `Low` / `Info`;
  scanner texts say "Warning:"; README headings, portal templates, notifications and scripts use plain text.

### Added
- `app_service_plan_underutilized`: plans whose P95 hourly CPU is under 10 %, busiest hour under 30 % and memory
  under 40 % are reported as over-provisioned with the next smaller SKU of the same family and an estimated saving
  of half the plan's 30-day cost.
- `local-run.md`: end-to-end runbook - sign in, fresh start, estate refresh, full analysis, portal, reading
  utilisation, tests, git workflow, Docker vs local, troubleshooting.
- **Idle storage accounts that were in use.** `unused_storage_account_scanner` and the estate counted every
  transaction against a flat 200-per-30-days threshold, so accounts with real reads and writes (static websites,
  `GetBlob` / `PutBlob` traffic) hidden under ~120 housekeeping calls were reported as idle and "delete". The 30-day
  `Transactions` metric is now split by `ApiName`; Defender / portal / inventory calls (`GetBlobServiceProperties`,
  `ListContainers`, ...) are subtracted, and an account is idle only with at most 10 real data operations. Heavy
  `Unknown` (anonymous / failed-auth) traffic counts as activity. The total-based threshold stays as a fallback.
- **Idle accounts that hold data are no longer deletion candidates.** An idle account with more than 1 GB is reported
  as `dormant_storage_data` (tier to Cold / Archive, confirm retention with the owner) with the saving estimated
  against the Cold tier, instead of the full cost. Premium page-blob accounts (VHDs) get copy-to-Standard guidance.
- Storage accounts whose VHDs back a VM (unmanaged disks) are no longer reported; boot-diagnostics targets get a note.
- **AI deep dive showed no spend.** The page promised "accounts, deployments, spend" but only listed findings (whose
  saving is "-" for security findings). It now opens with every AI account (kind, SKU, region, 30-day cost, top
  meters, model deployments incl. SKU and capacity) and AI spend on resources deleted within the window. Every other
  deep-dive page gets a "Spend in scope" table, and finding tables show the resource's 30-day cost next to the saving.
  Deployments are collected per report (`05-deep-dive/raw/inventory/ai-deployments.json`).
- **Estate recommendations.** Right-sizing candidates now also need under 40 % memory used (one size down halves the
  RAM) and never include network virtual appliances (FortiGate, Palo Alto, ... detected from the image; they report
  ~100 % memory and are licensed per vCPU); excluded counts, burst peaks and missing memory data are shown per VM,
  with a note that savings-plan / reservation-covered compute shows ~0 cost. The idle list no longer includes SQL
  `master` databases or geo / standby replicas, nor resources with failed runs or 5xx errors or registries that
  received pushes; idle storage holding data is shown as **Dormant data** on the Estate page and in the overview.
  The estate splits storage `Transactions` by `ApiName` like the scanner.
- `idle_sql_database` skips geo / standby secondaries: a DR replica takes no connections by design and was reported
  as "delete".
- **Blank values in reports and the estate.** Report tables drop columns that are blank in every row (resource
  inventory, service baselines, deep dives); a resource with no charge shows `0.00` instead of nothing; the action list
  and deep dives show an **Impact** (the saving, else Security / Performance / Operational / Structural); the savings
  register lists actions with a saving first, then the other actions without an empty saving column, and summarises
  tag / naming hygiene as counts (it listed ~1,800 rows with a blank "Monthly impact"); scanner runs show 0 warnings
  and "not reported" instead of blanks; cost drivers say "stable" / "first month" instead of an empty "Largest change".
  The report inventory adds Configuration and 30-day cost columns.
- **Estate details for types that showed nothing:** storage accounts (network exposure, private endpoints, shared key,
  blob public access, TLS, ADLS Gen2, SFTP), managed disks (OS / data, VM, zone, tier, public access, bursting,
  shared), snapshots (incremental, source, date), SQL databases (max size, zone redundancy, backup redundancy,
  auto-pause), smart detector alerts (frequency, detector, disabled), Event Grid topic source, registries (admin user,
  network, zone redundancy), runbooks (state), Arc SQL instances (license, host, disconnected) and the VM OS-disk type.
  The Estate page shows a muted "-" with a tooltip explaining why a cell is empty, and `0` cost for resources of
  analysed subscriptions that had no charge. Environment falls back to the subscription name.

### Added
- **Estate inventory** across all subscriptions: portal **Estate** page (`/estate`) and `reports/_estate/`
  (markdown overview + `estate.json`). One Resource Graph query (~30 s for 10,000+ resources) gives every resource's
  category, readable type, size / SKU (VM size, VMSS, disk SKU + GB, storage SKU/kind/tier, App Service plan, SQL,
  Redis, AKS pools, Arc SQL version/edition/vCores), OS and Hybrid Benefit, state, environment, region, tags and
  30-day cost, joined with every report finding. Filters (category, type, size, subscription, region, environment,
  state, suggestions, suggestion type, severity, search), clickable breakdowns, Resources and Suggestions views,
  sortable/paged table with detail rows, CSV export and shareable filtered links. Tag/naming findings are counted
  as hygiene, separately from actionable suggestions. CLI `--estate`; the estate is re-joined after every analysis.
- CLI `--parallel N` to analyse several subscriptions at once (launcher `-Parallel`, `-Estate`); `--all` honours `--tenant`.
- Per-subscription resource inventory shows size / SKU and state; the VM table adds size, OS image, power state and cost.
- Estate **Configuration** column and filled Size / SKU for types without a SKU: VMs (zones, data disks, NICs, Spot,
  availability set), AVD host pools / app groups / workspaces / scaling plans, VM and Arc extensions, gallery images,
  restore points, web apps (plan, HTTPS, runtime), container apps and instances (vCPU / memory, scale, image), NICs,
  public IPs, VNets, NSGs, route tables, private endpoints, DNS zones, load balancers, Key Vaults, alerts, action groups,
  availability tests, App Insights, Log Analytics, Arc machines and SQL databases, Cosmos DB and more. State now shows
  Attached / Unattached, Associated / Unassociated, expired certificates, disabled alerts and pending private endpoints.
- Estate **vCPU, RAM, 30-day average CPU % and memory used %** for VMs and scale sets (Compute SKU catalogue + Azure
  Monitor), a CPU-band breakdown and filter, and right-sizing candidates in the markdown overview. Child resources are
  named like the Azure portal (`vm › extension`); VM / Arc extensions and license profiles are hidden by default.
- Estate **usage metrics for 31 resource types** (last 30 days, Azure Monitor metrics batch API): storage
  transactions / used capacity / egress, web and function app requests / 5xx / executions, SQL CPU / connections /
  storage, PostgreSQL / MySQL / Redis / AKS / Data Explorer CPU and memory, App Service plan CPU and memory, Cosmos DB
  requests and RU peak, Key Vault API calls, AI calls and tokens, messaging, runs, gateway requests, registry pulls
  and more. New **Usage (30 d)** column, CPU / memory columns for every type that reports them, an **Activity**
  breakdown and filter with an **idle** flag, and a usage section in the markdown overview (per-type table and the
  costliest idle resources).
- `MEMORY.md`: project memory (repository, git rules, running, decisions, pitfalls).
- Author credit "Author: Junaid Ahmed · jahmed.cloud · github.com/jahmed-cloud/ARG" in the local portal footer,
  report / index / estate footers and the PDF cover.
- **Marketplace SaaS scanner** (`marketplace_saas_scanner`, 63 scanners in total): unsubscribed SaaS left behind,
  suspended or never-activated plans, terms ending within 90 days (auto-renew on or off) and material SaaS
  commitments, using the SaaS status/term from Resource Graph and 12-month cost per SaaS resource.
- **31 posture and FinOps scanners** (62 in the 0.1 baseline) across network, compute/App Service, database, storage,
  security, governance/observability and cost. See [docs/scanner-catalog.md](docs/scanner-catalog.md).
- Shared Azure API layer for scanners: paginated and tenant-scoped Resource Graph, an ARM REST client (metrics, Cost
  Management with `CostUSD`, 429 retry), a per-scan cost and metric cache, Defender plan lookup, and Retail Prices.
- `PostureScanner` base class and shared environment-naming helpers.
- **Subscription analysis CLI** (`python -m scripts.subscription_analysis`). Uses your `az login`, supports
  `--subscription` (repeatable) and `--all`, and writes `reports/<subscription>/` (README, summary.json, 01-05) plus a
  `reports/README.md` index.
- **Local portal** (`python -m scripts.local_portal`, `http://127.0.0.1:8765`). Simple local login, uses the az login
  session, runs analyses with live progress, and renders the markdown reports.
- Launchers that work from any folder: `scripts/Start-LocalPortal.ps1`, `scripts/Invoke-SubscriptionAnalysis.ps1`
  (shared `scripts/ArgLocal.psm1`), `scripts/start-local-portal.sh`. Plus `requirements-local.txt` and the make targets
  `test`, `analyze`, `analyze-all` and `portal`.
- Unit tests in `tests/unit` for the scanners, report generator and portal.
- Docs: [user guide](docs/subscription-analysis.md), [PRD](docs/PRD-subscription-analysis.md),
  [scanner catalog](docs/scanner-catalog.md), and the Copilot skill `.github/skills/arg-subscription-analysis`.

### Changed
- The worker injects an ARM client into `ScanContext`, so live scans verify metrics and configuration.
- `unused_storage_account_scanner` checks 7-day transaction metrics in live scans and only reports idle accounts,
  with actual cost as the saving.
- `missing_diagnostic_settings_scanner` checks diagnostic settings per resource in live scans and covers more
  resource types (SQL databases, web apps, AI Services, IoT Hub, Cosmos DB). The CLI example now uses the `allLogs`
  category group.
- `ORPHAN_FINDING_TYPES` includes the new orphan and idle finding types.

### Fixed
- Older scanners' Resource Graph queries now follow skip tokens. Before, results stopped at 1,000 rows, or at
  100 for the snapshot, deallocated-VM and VMSS scanners, so large subscriptions were silently under-reported.
- Subscriptions sharing a display name (e.g. several "Visual Studio Professional Subscription"s) overwrote one report
  folder; each now gets its own (`<name>_<first 8 of ID>/`, owner recorded in `.subscription-id`), and the index and
  portal show the short ID next to duplicate names.
- Executive summary trend no longer compares the first and last month with cost and labels it "possibly partial": it
  uses the last full month, the peak, credits/refunds, and flags lumpy (up-front) spend. The forecast then uses the
  12-month average instead of 30 days × 12; the monthly chart's axis now includes negative months.
- Defender recommendation titles named a GUID or the subscription ID; they now name the recommendation.
- `budget_missing` is High when the peak monthly spend is ≥ 10,000 USD (was always Medium).
- Environment detection recognises `non prod` / `nonprod` / `public non-prod`, `core prod` / `public prod` /
  `Non public-prod`, `prep`, `systest` and numbered stages (`stage1`); these were treated as unknown before, which
  also affects the environment-mismatch and mixed App Service plan checks.

### Changed (inventory)
- The subscription-analysis inventory is built from paginated Resource Graph, with creation dates merged from ARM
  per resource group, rather than from one subscription-wide ARM list.

### Security
- The local portal binds to loopback only, checks Host and Origin, uses HttpOnly/SameSite=Strict sessions and a strict
  CSP, and neutralises HTML in rendered reports.
