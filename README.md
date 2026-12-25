# Azure Resource Guardian (ARG)

> **Discover. Govern. Optimize.** Open-source Azure assessment by [Junaid Ahmed](https://jahmed.cloud).

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.2-brightgreen.svg)](https://github.com/jahmed-cloud/ARG/releases)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/)
[![React 18](https://img.shields.io/badge/React-18-61DAFB.svg)](https://react.dev)
[![Images](https://img.shields.io/badge/images-ghcr.io%2Fjahmed--cloud-2496ED.svg)](https://github.com/jahmed-cloud?tab=packages&repo_name=ARG)

ARG reads your Azure subscriptions and tells you what to fix: idle and oversized resources, security gaps, Entra ID
risks and Azure Policy that enforces nothing. Each finding shows its evidence, the steps to fix it, what the change
costs and what it saves at your own prices. ARG only reads from Azure. It writes remediation scripts for you to
review and never runs them.

## Run it

| | Local engine | Web app (Docker or App Service) |
|---|---|---|
| For | One person reviewing subscriptions | A team: scheduled scans, sign-in, access per subscription |
| Azure access | Your `az login` session | A read-only service principal |
| Needs | Python 3.12 and the Azure CLI | Docker, or an Azure subscription |
| Output | A report folder per subscription and a local portal | Dashboard, findings, reports, estate, policy and architecture pages |

### Local engine (`az login`, no Docker)

```powershell
az login
C:\path\to\ARG\scripts\Start-LocalPortal.ps1                                         # portal on http://127.0.0.1:8765
C:\path\to\ARG\scripts\Invoke-SubscriptionAnalysis.ps1 -Subscription '<id-or-name>'  # or -All
```

The launchers work from any folder and create `.venv-local` on first use (Linux and macOS:
`./scripts/start-local-portal.sh`). With plain Python, run from the repository root after
`pip install -r requirements-local.txt`:

```bash
python -m scripts.subscription_analysis --subscription "<id-or-name>"   # repeatable, or --all --parallel 3
python -m scripts.local_portal
```

The portal's sign-in only protects the portal: `admin` (`ARG_PORTAL_USER`) and `ARG_PORTAL_PASSWORD`, or a one-time
password printed at start-up. Guide: [Run locally](docs/run-locally.md).

### Deploy to Azure App Service

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fjahmed-cloud%2FARG%2Fmain%2Fdeploy%2Fapp-service.json)

Enter an admin password and select **Review + create**. The template creates a Linux B1 web app and a PostgreSQL
Flexible Server that only the app can reach, generates the keys and runs the published images, for about $29 a
month. Sign in as `admin`, then connect your subscriptions. Guide: [App Service](docs/app-service.md).

### Docker Compose

Published images, no source needed:

```bash
curl -O https://raw.githubusercontent.com/jahmed-cloud/ARG/main/docker-compose.hub.yml
curl -O https://raw.githubusercontent.com/jahmed-cloud/ARG/main/.env.example
cp .env.example .env    # set POSTGRES_PASSWORD, SECRET_KEY, ENCRYPTION_KEY, ADMIN_PASSWORD
docker compose -f docker-compose.hub.yml up -d
```

From source:

```bash
git clone https://github.com/jahmed-cloud/ARG.git && cd ARG
python -m scripts.configure_env    # writes .env with new random secrets; never overwrites an existing one
docker compose up -d --build --wait
```

Open `http://localhost:3000` and sign in as `admin` with `ADMIN_PASSWORD` from `.env`. The admin account is created
on first start and restored from `.env` on every start; `python -m scripts.configure_env --rotate-admin` sets a new
password. Then connect Azure:

```bash
az login
python -m scripts.connect_azure --scan
```

This creates or reuses the read-only service principal `arg-scanner`, gives it Reader, Cost Management Reader and
Security Reader on each subscription you can manage, registers them in ARG and starts a scan. The secret goes
straight into ARG, encrypted, and is never printed. Manual steps: [Connect Azure](docs/connect-azure.md).

The images are `ghcr.io/jahmed-cloud/azure-resource-guardian-{backend,worker,frontend}` for `linux/amd64` and
`linux/arm64`. Set `ARG_IMAGE_TAG=632db58` in `.env` to pin a build. Podman on Windows:
`.\scripts\Start-PodmanStack.ps1`. Guide: [Docker deployment](docs/docker-deployment.md).

### Example docker-compose.yml

The same stack as [docker-compose.hub.yml](docker-compose.hub.yml): PostgreSQL, Redis, the API, two scan workers,
the scheduler and the web UI on port 3000. Save it next to `.env` and run `docker compose up -d`.

<details>
<summary>docker-compose.yml</summary>

```yaml
x-arg-labels: &arg-labels
  org.opencontainers.image.source: https://github.com/jahmed-cloud/ARG

services:
  postgres:
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: ${POSTGRES_USER:-arg}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD in .env}
      POSTGRES_DB: ${POSTGRES_DB:-arg}
    volumes:
      - postgres_data:/var/lib/postgresql/data
    ports:
      - "127.0.0.1:${POSTGRES_PORT:-5432}:5432"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER:-arg}"]
      interval: 10s
      timeout: 5s
      retries: 5
    networks:
      - arg-network

  redis:
    image: redis:7-alpine
    restart: unless-stopped
    command: redis-server --appendonly yes
    volumes:
      - redis_data:/data
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 10s
      timeout: 5s
      retries: 5
    networks:
      - arg-network

  backend:
    labels: *arg-labels
    image: ghcr.io/jahmed-cloud/azure-resource-guardian-backend:${ARG_IMAGE_TAG:-latest}
    restart: unless-stopped
    env_file: .env
    environment:
      DATABASE_URL: postgresql+asyncpg://${POSTGRES_USER:-arg}:${POSTGRES_PASSWORD}@postgres:5432/${POSTGRES_DB:-arg}
      REDIS_URL: redis://redis:6379/0
      CELERY_BROKER_URL: redis://redis:6379/1
      CELERY_RESULT_BACKEND: redis://redis:6379/2
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_healthy
    ports:
      - "127.0.0.1:${BACKEND_PORT:-8000}:8000"
    networks:
      - arg-network

  worker:
    labels: *arg-labels
    image: ghcr.io/jahmed-cloud/azure-resource-guardian-worker:${ARG_IMAGE_TAG:-latest}
    restart: unless-stopped
    env_file: .env
    environment:
      DATABASE_URL: postgresql+psycopg2://${POSTGRES_USER:-arg}:${POSTGRES_PASSWORD}@postgres:5432/${POSTGRES_DB:-arg}
      CELERY_BROKER_URL: redis://redis:6379/1
      CELERY_RESULT_BACKEND: redis://redis:6379/2
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_healthy
      backend:
        condition: service_started
    networks:
      - arg-network
    deploy:
      replicas: ${WORKER_REPLICAS:-2}

  beat:
    labels: *arg-labels
    image: ghcr.io/jahmed-cloud/azure-resource-guardian-worker:${ARG_IMAGE_TAG:-latest}
    restart: unless-stopped
    command: celery -A workers.scan_worker beat --loglevel=info --schedule=/app/beat/celerybeat-schedule
    volumes:
      - beat_data:/app/beat
    env_file: .env
    environment:
      DATABASE_URL: postgresql+psycopg2://${POSTGRES_USER:-arg}:${POSTGRES_PASSWORD}@postgres:5432/${POSTGRES_DB:-arg}
      CELERY_BROKER_URL: redis://redis:6379/1
      CELERY_RESULT_BACKEND: redis://redis:6379/2
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_healthy
    networks:
      - arg-network

  frontend:
    labels: *arg-labels
    image: ghcr.io/jahmed-cloud/azure-resource-guardian-frontend:${ARG_IMAGE_TAG:-latest}
    restart: unless-stopped
    depends_on:
      - backend
    ports:
      - "${FRONTEND_PORT:-3000}:80"
    networks:
      - arg-network

volumes:
  postgres_data:
  redis_data:
  beat_data:

networks:
  arg-network:
    driver: bridge
```

</details>

## What it checks

76 scanners and 117 finding types ([catalog](docs/scanner-catalog.md)):

| Area | Examples |
|---|---|
| Waste and cost | Unattached disks, old snapshots, unused public IPs, idle SQL, Cosmos DB and IoT Hubs, storage with no traffic, VM right-sizing validated against 30 days of CPU, memory, disk and network, cheaper regions, AI spend without a gateway, Marketplace SaaS leftovers, budgets exceeded |
| Security | Public storage, SQL and Key Vaults, RDP and SSH open to the internet, Defender plans and recommendations, shared-key and API-key authentication, weak TLS, end-of-life runtimes, excess Owners |
| Identity (Entra ID) | Stale apps and service principals, expiring secrets, dormant guests and users, MFA gaps, permanent Global Admins. Web app only: needs Microsoft Graph |
| Governance and Azure Policy | Tags and naming, region rules, assignments that enforce nothing, exemptions without expiry, remediation never run, resource types no policy covers, gaps against Azure Landing Zones |
| Operations | Missing diagnostics and backups, Log Analytics caps that drop data, missing Service Health alerts, Azure retirements |
| Terraform | Unmanaged and drifted resources, with import commands |

Defender for Cloud and Azure Advisor items merge into ARG's findings without double counting.

## What you get

Each finding (`F-001`, `F-002`, ...) gives:

- the evidence, why it matters and when not to act;
- the steps and Azure CLI commands;
- what the change costs: the Azure run cost and the effort in story points;
- the saving.

Savings use each resource's own amortized cost, so discounts, reservations and savings plans count. ARG uses list
prices only when a resource has no cost data. Amounts show in the billing currency, USD or any ECB currency. An
optional AI review (off by default) asks an Azure OpenAI deployment in your own tenant to challenge each
recommendation, with GUIDs masked.

The local engine writes one folder per subscription:

```
reports/
├── README.md                 index of analysed subscriptions
├── _estate/                  inventory across all subscriptions
└── <subscription>/
    ├── README.md             summary, savings, actions by area, cost, design critique, AI review
    ├── findings.md           every finding by area: evidence, steps, cost of the change
    ├── appendix.md           estate overview, resource providers, inventory, scanner runs
    ├── architecture.drawio   as-built diagram with Azure icons
    ├── backlog.csv           Azure Boards import
    └── raw/                  JSON evidence
```

The summary opens with a severity chart and the cost section has the monthly trend and spend by service, as
charts that also render on GitHub and in VS Code. Severities show as coloured badges in the portal, the web app
and the PDF. `architecture.drawio` and `backlog.csv` are downloads next to the pages, in the portal and on the web
app's Analysis page.

| Summary | Cost |
|---|---|
| ![Report summary with the actionable findings by severity as a pie chart](docs/images/local-report-summary.png) | ![Monthly cost trend as a bar chart and 12-month cost by service as a pie chart](docs/images/local-report-cost.png) |
| **Findings** | **Architecture** |
| ![Findings with coloured severity badges, evidence, next action and cost of implementation](docs/images/local-report-findings.png) | ![Subscription architecture with Azure icons and the Export draw.io button](docs/images/local-architecture-drawio.png) |

These use a made-up demo subscription. `reports/` is git-ignored because reports contain resource and principal IDs.

The local portal and the web app also have these pages:

- **Estate:** every resource across subscriptions, with size, vCPU and RAM, 30-day usage with an idle flag, cost and
  suggestions. Filter, drill down and export CSV.
- **Architecture:** tenant, subscription, network and landing-zone diagrams with Microsoft's Azure icons. Export
  SVG or PNG, or every diagram as one editable draw.io file.
- **Policy:** what Azure Policy enforces, where each assignment applies, exemptions, and what governs a resource.
- **Compute:** operating system end of support, pending updates and CVEs. The CVE check matches NVD's affected
  versions and CISA's known-exploited list to every machine, app and container, with why each result applies and
  the action to take.

The web app adds:

- daily scans (09:00 IST by default);
- sign-in with Microsoft Entra ID, where owners see only their own subscriptions;
- remediation scripts to review;
- the subscription report as a page and a zip after each scan.

Pipelines can fail a build on new findings, with SARIF or JUnit output ([CI/CD](docs/ci-cd.md)).

## Permissions

| Role | Scope | Used for |
|---|---|---|
| Reader | Subscriptions, and the management groups above them for inherited policy | Inventory, metrics, configuration, policy |
| Cost Management Reader | Subscriptions | Cost, budgets, savings |
| Security Reader | Subscriptions | Defender for Cloud |
| Microsoft Graph application permissions `User.Read.All`, `AuditLog.Read.All`, `Reports.Read.All`, `RoleManagement.Read.Directory`, `Application.Read.All` | Tenant | Entra ID checks (web app) |

A missing role doesn't stop a run. That part is skipped and listed under *Collection warnings*.
`.\scripts\Grant-ArgRoles.ps1 -Assignee <user-or-app> -IncludeReader` assigns the missing roles (preview with
`-WhatIf`). [Prerequisites](docs/prerequisites.md) lists the endpoints and ports.

## Web app screenshots

| Sign in | Overview |
|---|---|
| ![ARG sign-in page](docs/images/login.png) | ![ARG overview dashboard before the first scan](docs/images/dashboard.png) |
| **Scans** | **Reports** |
| ![ARG scans page with scan history](docs/images/scans.png) | ![ARG reports page with report depth and format options](docs/images/reports.png) |
| **Findings** | **Settings** |
| ![ARG findings page with severity and status filters](docs/images/findings.png) | ![ARG settings page with profile, password and integrations](docs/images/settings.png) |
| **Top savings opportunities** | **Identity & Entra ID** |
| ![ARG cost savings page listing the top savings opportunities by resource with monthly and annual savings](docs/images/arg-3-savings-opportunities.png) | ![ARG identity page with the identity score, Entra ID counters and identity findings](docs/images/arg-4-identity-entra-id.png) |

The screenshots use ARG's built-in demo data, not a real tenant.

## Documentation

| Goal | Guide |
|---|---|
| Analyse subscriptions with `az login` and read the report | [Subscription analysis](docs/subscription-analysis.md), [Run locally](docs/run-locally.md) |
| Deploy to Azure App Service | [App Service](docs/app-service.md) |
| Build, deploy, back up or upgrade containers | [Docker deployment](docs/docker-deployment.md) |
| Connect Azure subscriptions to the web app | [Connect Azure](docs/connect-azure.md) |
| Decide who sees which subscription | [Access control](docs/access-control.md) |
| Check that Azure Policy works | [Azure Policy governance](docs/azure-policy.md) |
| Gate pipelines on findings | [CI/CD](docs/ci-cd.md), [Azure DevOps](docs/azure-devops.md) |
| Check software, roles, endpoints and ports | [Prerequisites](docs/prerequisites.md) |
| Develop ARG | [Local setup](docs/local-development.md), [Architecture](docs/architecture.md) |
| See what changed | [Changelog](CHANGELOG.md), [Roadmap](ROADMAP.md) |

## How it works

The web app is a React UI on a FastAPI API with PostgreSQL. Celery workers on Redis run the scanners against Azure
Resource Graph, Azure Resource Manager, Cost Management, Azure Monitor, Azure Policy and Microsoft Graph. The local
engine runs the same scanners in one process with your `az login` and writes Markdown.

ARG doesn't need [FinOps hubs](https://learn.microsoft.com/cloud-computing/finops/toolkit/hubs/finops-hubs-overview):
it queries Cost Management on each run. FinOps hubs keep long-term cost history for showback and Power BI. ARG ties
each resource's cost to its 30-day usage and adds security and architecture findings, so you get a list of
actions. The two work well together.

## Development

```bash
python -m pytest tests -q
python -m uvicorn backend.main:app --reload
cd frontend && npm ci && npm run dev
```

```
backend/    FastAPI API            scanners/   scanner plugins by area (compute, network, storage, database,
frontend/   React + Material UI                cost, identity, governance, security, terraform)
workers/    Celery tasks           scripts/    local engine, local portal, launchers, connect_azure
docker/     Dockerfiles, nginx     deploy/     App Service template
docs/       guides                 tests/      offline tests (no Azure needed)
```

New scanners subclass `BaseScanner`, register with `@register_scanner` and need a mock-data fallback so they test
without Azure. See [CONTRIBUTING.md](CONTRIBUTING.md), and report bugs or ideas in
[issues](https://github.com/jahmed-cloud/ARG/issues).

## Support and contact

ARG is free. To support it, [sponsor](https://github.com/sponsors/jahmed-cloud) the work or star the repository.

Built by **Junaid Ahmed**: [jahmed.cloud](https://jahmed.cloud) · [iam@jahmed.cloud](mailto:iam@jahmed.cloud) ·
[github.com/jahmed-cloud](https://github.com/jahmed-cloud). This is also in the app under **Settings > About**.

MIT License - see [LICENSE](LICENSE).
