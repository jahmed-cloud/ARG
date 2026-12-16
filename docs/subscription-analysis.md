# Subscription Analysis - User Guide

Run every ARG scanner against your Azure subscriptions **from your own workstation**, with your own
`az login` session. There's no Docker, database or service principal. You get a FinOps and architecture review per
subscription as markdown files, either from the command line or from a small local web portal.

- Product requirements: [PRD-subscription-analysis.md](./PRD-subscription-analysis.md)
- All scanners and finding types: [scanner-catalog.md](./scanner-catalog.md)

---

## 1. Where to run it

| You run… | From which folder | Notes |
|---|---|---|
| `scripts\Start-LocalPortal.ps1` / `scripts\Invoke-SubscriptionAnalysis.ps1` | **Any folder.** Call the script by its path, e.g. `C:\src\ARG\scripts\Start-LocalPortal.ps1` | The scripts switch to the ARG repository root themselves. A relative `-ReportsPath` is resolved from the folder you're in. |
| `./scripts/start-local-portal.sh` | Any folder | Same behaviour on Linux/macOS. |
| `python -m scripts.subscription_analysis …` / `python -m scripts.local_portal …` | **The ARG repository root** (the folder with `requirements-local.txt`) | `python -m` finds the `scripts` package relative to the current folder. |
| `make portal` / `make analyze SUB=…` / `make analyze-all` | The ARG repository root | Uses the `python` on PATH, so activate `.venv-local` first. |

**Reports always land in `<ARG repo>\reports\`** unless you pass `-ReportsPath` / `--reports-dir`, whichever
folder you started from. `reports/` is git-ignored.

---

## 2. Prerequisites (one-time)

1. **Python 3.10+** on PATH (`python --version`).
2. **Azure CLI** on PATH (`az --version`).
3. Sign in with your own account: `az login` (or `az login --tenant <tenant-id>`).
4. Your account needs these roles on every subscription you want to analyse:

   | Role | Used for |
   |---|---|
   | Reader | Resource Graph, ARM configuration, Azure Monitor metrics, diagnostic settings |
   | Cost Management Reader | Cost trend, per-resource cost (amortized), budgets (actual), savings |
   | Security Reader | Defender plans, secure score, Defender recommendations |

   If a role is missing, that part of the report is empty and the reason appears under *Collection Warnings* in
   `appendix.md`. `scripts\Grant-ArgRoles.ps1 -Assignee <user> -IncludeReader` assigns the missing
   roles on every subscription the person running it can manage (Owner or User Access Administrator); preview with
   `-WhatIf`.

The launch scripts create `.venv-local` in the repository root and install
[`requirements-local.txt`](../requirements-local.txt) on first use. To do it by hand:

```powershell
cd C:\src\ARG
python -m venv .venv-local
.\.venv-local\Scripts\pip install -r requirements-local.txt
.\.venv-local\Scripts\Activate.ps1
```

---

## 3. Local portal

```powershell
az login
$env:ARG_PORTAL_PASSWORD = 'choose-a-password'   # optional
C:\src\ARG\scripts\Start-LocalPortal.ps1         # opens http://127.0.0.1:8765
```

| Step | What happens |
|---|---|
| Portal sign-in | Username `admin` (or `ARG_PORTAL_USER`) and `ARG_PORTAL_PASSWORD`. Without a password, a one-time password is printed in the terminal. **This login only protects the portal. It never signs in to Azure.** |
| Azure CLI session card | Shows the account and tenant of your `az login`. To switch, run `az login` / `az login --tenant <id>` in a terminal and click **Refresh**. |
| Subscriptions table | Every subscription the CLI account can see, with last-analysed date, Critical/High counts, 30-day cost and estimated savings from the latest report. Use the filter box to narrow it down. |
| Analyze | Select one or more subscriptions and click **Analyze** (two run in parallel by default, `--workers`). Progress shows live. A subscription takes a few minutes, mostly Cost Management throttling. |
| Reports | Click a subscription name or open **Reports**. Markdown pages render with a sidebar; mermaid diagrams render when the browser can reach the jsDelivr CDN. JSON evidence is pretty-printed, with a raw download link. |

Options: `-Port 9000`, `-ReportsPath D:\arg-reports`, `-TenantId <id>`, `-NoBrowser`.
With plain python: `python -m scripts.local_portal --port 9000 --reports-dir D:\arg-reports --tenant <id> --workers 2 --no-browser`.

---

## 4. Command line

```powershell
# one or more subscriptions (ID or display name)
C:\src\ARG\scripts\Invoke-SubscriptionAnalysis.ps1 -Subscription 'contoso-workload-prod'
C:\src\ARG\scripts\Invoke-SubscriptionAnalysis.ps1 -Subscription 'sub-a', 'sub-b'

# every enabled subscription visible to az login
C:\src\ARG\scripts\Invoke-SubscriptionAnalysis.ps1 -All -ReportsPath 'D:\arg-reports'
```

Python equivalent (run from the repository root):

```bash
python -m scripts.subscription_analysis --subscription <id-or-name> [--subscription <another>]
python -m scripts.subscription_analysis --all --tenant <id> --parallel 3     # whole tenant, 3 at a time
python -m scripts.subscription_analysis --all --tenant <id> --estate         # estate inventory + usage (~4-5 min)
```

| Option | Meaning |
|---|---|
| `--reports-dir DIR` | Root folder for per-subscription reports (default `<repo>/reports`) |
| `--output DIR` | Exact folder, for a single subscription only (no index update) |
| `--tenant ID` | Tenant of the az login session to use |
| `--scanners a,b` | Run only these scanners (names in [scanner-catalog.md](./scanner-catalog.md)) |
| `--config FILE` | JSON with threshold overrides, see [§7](#7-tuning-thresholds) |
| `--skip-cost` | Skip the report's cost datasets (trend, breakdowns). Cost-aware scanners still query per-resource cost |
| `--estate` | Only refresh the estate inventory (`reports/_estate/`) for `--all` / `-s` targets: one Resource Graph query plus VM size specs and 30-day usage metrics (a few minutes for 10,000+ resources), joined with the existing reports. No scanners, see [§5c](#5c-estate-inventory-all-subscriptions) |
| `--parallel N` | Analyse up to N subscriptions at once (default 1). `--all --parallel 3` is a good balance; beyond that Cost Management throttling (429 retries) eats most of the gain |
| `--auth default` | Use `DefaultAzureCredential` (env vars / managed identity) instead of az login, for automation |
| `-v` | Verbose logging |

The exit code is non-zero if any subscription failed. The others are still written.

---

## 5. Output layout

```
reports/
├── README.md                        index: one row per analysed subscription
├── _estate/                         estate inventory across all subscriptions (§5c)
└── <subscription-name>/             display name made filesystem-safe; <name>_<first 8 of ID>/ when another
    │                                subscription with the same name already owns <name>/
    ├── README.md                    summary, savings, actions by area × severity, cost (trend, by service and
    │                                resource group, savings per wave, forecast), design critique, AI review
    ├── findings.md                  every finding by area (networking, compute, data, AI, security, operations,
    │                                FinOps): evidence, steps, cost of the change; area spend and Defender summary
    ├── appendix.md                  estate overview, resource providers, resource inventory, scanner runs,
    │                                collection warnings
    ├── architecture.drawio          as-built diagram (regions > resource groups > services, Azure icons)
    ├── backlog.csv                  Azure Boards import
    ├── summary.json                 totals used by the index and the portal
    └── raw/                         findings.json, scanner-runs.json, metadata.json, inventory/, cost/
```

Reports written before the three-page layout (folders `01-` to `05-`) still open; re-running a subscription
replaces them.

- Findings are numbered `F-001…` by severity then savings. The same reference is used in every file.
- **Savings waves:** wave 1 is no-regret cleanup, wave 2 is optimisation, and wave 3 is structural (no direct saving).
- **Currency:** savings are computed in USD - at each resource's own amortized cost where it is known, otherwise at list
  prices (see *Savings at your own price* in 5a-2) - and shown in the billing currency at the subscription's implied rate.
  The local portal's **Currency** dropdown (top bar) shows every page in another currency: *Billing currency* (each
  subscription's own, the default), USD, or any currency with a European Central Bank reference rate (downloaded
  once every 12 hours, no key). Billing amounts convert through USD at the subscription's own invoice rate, so they
  stay consistent with the invoice. `DISPLAY_CURRENCY=USD` makes USD the default; the choice is kept in a cookie.
- Re-running a subscription **replaces** its generated files. Copy the folder first if you want history.
- **Same display name:** each folder records its owner in `.subscription-id`, so subscriptions that share a name
  (e.g. several "Visual Studio Professional Subscription"s) never overwrite each other. The index and the portal show
  their short ID next to the name.
- **Lumpy spend:** when one month carries at least half of the year's charges, is at least 3× the other months and the
  subscription existed for the whole window (e.g. an annual Marketplace SaaS or reservation charge), the summary says so
  and the forecast uses the 12-month average instead of the last 30 days, which are not a monthly run-rate then.
  Negative months (credits/refunds) are called out.

---

## 5a. Marketplace SaaS (`marketplace_saas_scanner`)

Marketplace SaaS plans (`microsoft.saas/resources`, e.g. email security or backup services bought in the Azure portal)
are billed to the subscription, often as one large up-front charge, but have no metrics. The scanner reads the SaaS
status and term from Resource Graph and the **12-month** cost per SaaS resource from Cost Management.

| Finding | Rule | Severity |
|---|---|---|
| `marketplace_saas_unsubscribed` | Status `Unsubscribed`: the plan no longer bills but the resource is left behind | Low |
| `marketplace_saas_inactive` | Status `Suspended` (usually a failed payment) or `PendingFulfillmentStart` (bought, never activated) | High / Medium |
| `marketplace_saas_term_ending` | `Subscribed` and the term ends within `saas_renewal_window_days` (90). Auto-renew on: renewal decision due. Off: the service stops | Medium; High if auto-renew is off and ≤ 30 days remain |
| `marketplace_saas_commitment` | `Subscribed`, not a free trial, ≥ `saas_commitment_min_usd` (1,000) charged in 12 months | Low (owner and review date) |

No saving is estimated: whether to renew, resize or cancel is a business decision for the plan owner.

A missing budget (`budget_missing`) is **High** instead of Medium when the peak monthly spend in the last six full months
is at least `budget_missing_high_monthly_usd` (10,000 USD).
- **summary** = `README.md` (summary, actions, cost, critique, AI review). **full** adds `findings.md` and
  `appendix.md` (large for big subscriptions).
- Output: `reports/<subscription>/report-<detail>.pdf`, plus `report-<detail>.html` (a standalone, print-ready copy).
  Both are replaced on re-run.
- **How:** the report is rendered into one HTML document (cover page, table of contents, one section per page,
  internal links turned into in-document links, author credit).  The Microsoft Edge (or Chrome)
  already on the machine then prints it headlessly. Nothing extra to install. Set `ARG_PDF_BROWSER` to a browser path
  to override.
- No Edge/Chrome, or printing failed? Open `report-<detail>.html` (or the portal's **Print view**) and use the browser's
  **Print > Save as PDF**. Mermaid diagrams need access to the jsDelivr CDN at print time; offline they appear as code.

---

## 5a-2. Cost basis: amortized vs actual

Reports use **amortized cost** by default: Cost Management spreads reservation and savings-plan purchases over the
resources that use them. Switch to **actual (invoiced) cost** with `--actual-cost`, `AMORTIZED_COST=false` in the
environment (also for the local portal), or `{"amortized_cost": false}` in the `--config` file; in the Docker stack
it is *Settings → Governance Configuration → Analysis settings*. The README and the 12-month trend name the basis used. With actual cost a VM covered by a savings plan bought in another subscription shows almost nothing
(for example 2 CHF instead of 147 CHF a month) and the buying subscription carries the whole commitment. The README
states the basis and shows the **invoiced (actual)** cost for the same 12 months next to it; the 12-month trend has
both columns.

Actual cost is still used where it is the right measure: **budgets** (Azure evaluates them on actual cost, at the
budget's own scope - subscription or resource group - and filter, for example one AI model's meter) and
**Marketplace SaaS** (purchases are not amortized). VM right-sizing reads both: when most of a VM's amortized cost is
not invoiced as pay-as-you-go, it is covered by a commitment and the resize frees that commitment for other VMs.

**Savings at your own price.** A saving is valued at what the resource actually costs you - its amortized cost over
the last 30 days, so negotiated discounts, reservations and savings plans count - not at the public list price:

| Recommendation | Saving |
|---|---|
| Remove it (idle, unattached, orphaned, empty) | Its 30-day amortized cost. This can be above the list estimate, e.g. an idle WAF_v2 Application Gateway with capacity units |
| Change its price (VM size, App Service plan generation) | The list-price difference scaled by actual / list cost (your discount), never more than the list-price difference |
| No cost data (no Cost Management access, or no cost row for the resource yet) | The list-price estimate, labelled as such |

Each finding's evidence records `saving_basis` (`amortized cost, last 30 days` or `list price`),
`list_price_saving_usd` and `amortized_cost_usd_30d`, and the description gives both figures when they differ.
Savings that already start from the resource's own cost (idle storage and SQL, one size down, AI accounts,
Marketplace SaaS, SQL Hyperscale storage) are unchanged. Storage-account sprawl stays a list-price estimate: its
saving is the Defender for Storage price per account.

## 5a-3. Resource providers

*Resource providers* in `appendix.md` shows which resource providers the subscription **accepts** (registered) and
which it does not, against what it actually uses, with counts per status and the providers in use (also in the full
PDF):

| Status | Meaning |
|---|---|
| In use | Registered and resources exist |
| Registered, not in use | Registered, nothing deployed yet - normal for core services and the governance baseline; information only for niche providers |
| Platform (always registered) | Registration-free providers Azure keeps registered |
| Not registered | The subscription cannot create these resources until an Owner / Contributor registers the provider |
| Registering / Unregistering | A registration change in progress |
| In use, not registered | Resources exist although the provider is not registered (usually created before it was unregistered) |

A registered provider without resources is normal and costs nothing. **Core services** (Compute, Storage, Network,
Key Vault, Web, SQL, containers, messaging, Logic Apps, AI, backup, DevTestLab for VM auto-shutdown, Blueprint,
Capacity, ManagedServices, ... - `CORE_PROVIDERS`) and the **governance baseline** (`PLATFORM_PROVIDERS`: Defender,
Policy, Monitor, Cost Management, Advisor, Update Manager, managed identities) are never unregister candidates:
unregistering saves nothing and breaks the next deployment until someone registers the provider again. Findings
(`resource_provider_registration_scanner`):

| Finding | When | Severity |
|---|---|---|
| `resource_provider_blocked_registered` | A provider on the `blocked_resource_providers` list is registered (default: the retired classic providers `Microsoft.ClassicCompute`, `ClassicNetwork`, `ClassicStorage`, `ClassicInfrastructureMigrate`) | Low; Medium when resources of it exist |
| `resource_providers_registered_unused` | Opt-in (`report_unused_providers`, off by default): niche providers registered with no resources - core services and the governance baseline excluded. Informational; the unregister commands are commented out | Info |

For services the company does not allow, the control that sticks is a "Not allowed resource types" (or "Allowed
resource types") policy at the management group - the portal re-registers an unregistered provider on the next
deployment by anyone with rights.

It also lists the **"Allowed resource types" / "Not allowed resource types"** policy assignments that apply -
on the subscription, one of its resource groups or an ancestor management group - with their enforcement mode.
Resource types in use that such a policy denies raise `resource_type_denied_by_policy`. The estate overview adds
the same view across all subscriptions: providers in use, niche providers registered but unused, and every provider with the number
of subscriptions where it is in use, registered, registered but unused, or not registered.

## 5a-4. Why, when not, cost of implementation and references

Every finding carries an implementation analysis (`scripts/subscription_analysis/guidance.py`, the same in the local
report and the Docker UI's finding detail):

| Part | What it says |
|---|---|
| Why it is needed | The mechanism: what goes wrong, or what is wasted, if nothing changes |
| When it is not needed | The honest exceptions (dev/test, compensating controls, cases where the fix costs more than the risk) |
| Cost of implementation | **Azure run-cost change per month** (e.g. a private endpoint about USD 7.30, API Management Basic v2 about USD 150, Defender plans per resource) and **engineering effort** in hours (and a one-off amount when `engineering_hourly_rate_usd` is set) |
| Net effect | For findings with a saving: the saving minus the run cost of the change (the AI gateway saving is already net) |
| References | Microsoft Learn pages and the Azure pricing page for the change |

Where it shows: the *Cost of implementation* line under each finding in `findings.md`; the README totals for waves
1 + 2 (wave 3 is reported separately - it is project work); `implementation` on every finding in
`raw/findings.json`. Prices are USD pay-as-you-go list prices from the Azure Retail Prices API
(`scanners/base/guidance.py`, `PRICES_AS_OF`); enterprise agreements and other regions differ, so they are estimates
for planning.

**Defender for Cloud recommendations** are imported per resource (High by default, `defender_severities`):

- Recommendations that only ask to **buy a paid plan** ("Microsoft Defender for Storage plan should be enabled with
  Malware Scanning ...", "Microsoft Defender CSPM should be enabled", "... for Resource Manager / Key Vault / SQL ...")
  are left out - plan choice is a central cost decision, not a configuration gap. The README and the security deep
  dive say how many were left out; `defender_plan_recommendations` brings them back. The per-subscription plan
  overview with the price of each plan (`defender_plan_disabled`) is off by default too (`defender_plan_coverage`).
- Per-package OS updates ("Update openssl", "Update libc6", ...) become one entry per machine.
- The most common recommendations have curated guidance with commands for the affected resource
  (`scanners/security/defender_guidance.py`) - e.g. *Linux / Windows virtual machines should enable Azure Disk
  Encryption or EncryptionAtHost*: managed disks are already encrypted at rest, encryption at host adds the temp disk,
  caches and host-to-storage flow at no extra charge (one restart), and Azure Disk Encryption retires on
  15 September 2028. Other recommendations show Microsoft's own description, remediation and links from Defender.

**AI gateway.** `ai_spend_without_gateway` prices the gateway itself (API Management `ai_gateway_sku`, Basic v2 by
default, from the Retail Prices API) and shares it across the subscription's AI accounts by spend. The saving is
the assumed reduction (`ai_gateway_saving_ratio`, 15 %) **minus** that cost; below break-even the finding stays at Low
with no saving and states the AI spend from which the gateway pays for itself. It also says what the gateway
delivers (per-app token metrics, token limits, managed-identity access, failover, optional semantic cache - which
needs Azure Managed Redis on top).

## 5a-4b. What the executive summary leads with

The README is written for the person who has to decide, not for the person who fixes one resource
(`scripts/subscription_analysis/insights.py`):

| View | What it answers |
|---|---|
| **Actionable vs hygiene** | Findings are counted without tag / naming hygiene (rated Low; reported as cost allocation instead) |
| **Where the money is** | The 10 costliest resources, their share of spend and which findings address them. Spend with **no recommendation** is called out - it needs a design review with the owner, because ARG (or Advisor) has no analyser for it |
| **Cost allocation** | Share of the last 30 days' spend on resources that carry every required tag, and the most-missed tag weighted by cost - the chargeback KPI, instead of hundreds of per-resource tag findings |
| **By environment** | Production vs non-production spend (tags, names, the subscription naming convention) |
| **Systemic issues** | A gap on 10+ resources (or 3+ and half of a type) is a platform default: one row with the **built-in Azure Policy guardrail** (Audit → remediate → Deny); the actions table shows it once, `findings.md` lists every resource |
| **Quick wins** | Material items (a saving, or critical / high) that take an hour or less and add no run cost |
| **Retirement calendar** | Azure retirements that affect the subscription (`service_retirement_scanner`, from Advisor - feature, API version, SKU, VM series, runtime - with the date and days left) plus ARG's end-of-support checks; overdue first |
| **Resilience posture** | Open Advisor reliability recommendations (zone redundancy, backup, geo-replication, scalability), production first, in *01 - Current findings §8*; items ARG already reports are not repeated |
| **Changes since the previous analysis** | New, resolved and re-rated findings against the report that was in the folder, and a trend over the last runs (`history.json`, kept across re-runs) |

**No double counting.** Defender for Cloud and Advisor items that a ARG finding already covers on the same
resource are merged into it (`correlate.py`; "also reported by" in the evidence), and an Advisor cost item on a
resource that already carries a ARG saving is dropped. Advisor recommendations that Azure marks Completed /
Resolved or that were dismissed are never imported.

**Advisor cost recommendations** (`advisor_cost_scanner`) bring in the savings ARG has no native analyser for -
for example Data Explorer table cache policies (per table: current and recommended hot period, the `.alter table ...
policy caching` command), VM and App Service right-sizing, Basic logs - capped at the resource's own 30-day cost.

**Azure Boards backlog.** Every report folder has `backlog.csv` for *Boards → Queries → Import work items*: one Task
per systemic issue (guardrail and all affected resources) and per remaining actionable finding, with description,
why, cost, remediation, commands, references and a "done when"; priority from severity, Remaining Work from the effort
estimate, tags `ARG; <subscription>; <area>; wave <n>; <finding type>`.

## 5a-5. Settings

| Where | How |
|---|---|
| Local portal | **Settings** in the top bar; saved to `<reports-dir>/settings.json` and used by the next analysis from the portal, `Invoke-SubscriptionAnalysis.ps1` or `python -m scripts.subscription_analysis` |
| Docker stack | Settings → Governance Configuration → *Analysis Settings* (admins); used from the next scan. Findings of a check that is switched off are suppressed with the reason; findings a clean scan no longer reports are resolved |
| One run | `--config file.json` overrides both |

| Setting | Default | Effect |
|---|---|---|
| `naming_convention_enabled` | on | Naming convention check (`naming_convention_violation`). Most resources cannot be renamed in place - switch off unless a naming standard is being enforced |
| `required_tags_check` | off | One `missing_required_tags` finding per resource without the required tags. Off: tag coverage is still the cost-allocation KPI in the summary, without thousands of findings |
| `display_currency` | Billing currency | Docker web app: amounts in the Azure invoice's currency (e.g. CHF) at Cost Management's own rate (billing cost / USD cost, last 30 days, refreshed with the estate inventory), or USD. The local report always shows the billing currency with USD alongside |
| `ai_reasoning`, `ai_endpoint`, `ai_deployment`, `ai_max_findings` | off | The optional AI review of thinking mode (see *Thinking mode*) |
| `sensitive_data_tags` | empty | `Tag=value` pairs marking confidential data (e.g. `DataClassification=Confidential`). An open storage account, Key Vault, database or AI endpoint carrying one gets a private-endpoint recommendation even when it is idle (see *Network access: the target architecture*) |
| `defender_recommendations` | off | Import Defender for Cloud recommendations as findings. Off: the report shows them as a summary by severity, each linked to Defender for Cloud, where triage, exemptions and owners are tracked |
| `defender_plan_recommendations` | off | Include Defender's paid plan-enablement recommendations |
| `defender_plan_coverage` | off | One finding listing the Defender plans on Free with the cost of each on this subscription |
| `report_unused_providers` | off | `resource_providers_registered_unused` for niche providers only (core services and the governance baseline are never listed); informational |
| `blocked_resource_providers` | classic providers | Providers that must not be registered |
| `engineering_hourly_rate_usd` | not set | Turns effort hours into a one-off amount |
| `ai_gateway_sku` | Basic v2 | API Management tier priced into the AI gateway recommendation (Basic v2, Standard v2, Developer) |

### Network access: the target architecture

For storage accounts, Key Vaults, SQL servers, Cosmos DB and AI accounts open to all networks the scanners
recommend the **target architecture** (Well-Architected / Cloud Adoption Framework landing zone) - not the cheapest
control - and rank every other option (`scanners/base/access_need.py`):

| Situation (Resource Graph + 30 days of metrics) | Target | Interim step |
|---|---|---|
| Data in active use (production, non-production or unknown) | Private endpoint + private DNS, public access off | When the endpoint needs prerequisites (no subnet in the region, no `privatelink.*` zone in the tenant, callers without a private path): a service endpoint for VNet callers, else IP rules - closes the internet exposure today, free |
| Confidential-data tag (`sensitive_data_tags`) | Private endpoint, always | as above |
| 0-10 data operations / API calls in 30 days - it only keeps data | Public access off: no network path at all (stronger than a private endpoint nobody uses) | - |
| Holds VM boot diagnostics | Managed boot diagnostics, then public access off / delete | - |
| Written only by Azure services | Default Deny + trusted Microsoft services | - |
| Tagged `arg-public` (external clients, static website, CDN origin) | Public, hardened (Entra ID, short-lived SAS) | - |

Each option is listed with its role (target / interim / alternative / not suitable), the exposure that remains
after it, its run cost and why it does or does not fit this resource. Severity: high for production data in use
and confidential data, medium when the environment is unknown, low for non-production, idle data and endpoints
public by design. The README's *Open endpoints - target architecture* line summarises them; *Recommendations that
add run cost* lists what the targets cost.

### Thinking mode

**Built-in reasoning (always on, `reasoning.py`).** Every finding carries *How ARG reasoned*: what was observed
(the resource's own values - usage, configuration, callers, private DNS, environment), what changes the answer here
(environment, prerequisites, other findings on the same resource, when it is not needed), every option considered
with its role, the recommendation, the risks specific to the finding type, how to verify the fix (CLI and metrics)
and the confidence with its reason. Shown in `findings.md`, `raw/findings.json` and the Docker finding detail.

**AI review (optional, `thinking.py`, setting `ai_reasoning`).** An Azure OpenAI model in the company tenant reviews
the subscription like a principal architect: challenges recommendations where the evidence points elsewhere, finds
themes across findings (one root cause, sequencing) and asks the owner what the data cannot answer. It is told to
cite resources and numbers and never to give generic advice.

| Setting | Meaning |
|---|---|
| `ai_reasoning` | Switch the AI review on (off by default) |
| `ai_endpoint` | `https://<name>.openai.azure.com` (or `*.cognitiveservices.azure.com`, `*.services.ai.azure.com`); other hosts are refused |
| `ai_deployment` | The chat model deployment (JSON output), e.g. `gpt-4.1` |
| `ai_max_findings` | Findings sent per subscription (default 30, most severe / most expensive; tag and naming hygiene excluded) |

What is sent: subscription name, environment, cost by service, and per finding its type, severity, resource name and
type, evidence facts and the built-in recommendation and options. GUIDs are replaced by aliases; tag values and
secrets are never sent. Sign-in: Entra ID - the `az login` session locally, the service principal in Docker (it
needs *Cognitive Services OpenAI User* on the resource) - or the `ARG_AOAI_API_KEY` environment variable. One request
per subscription, typically 6-15k input and 2-4k output tokens. Output: an *AI review* line in the README,
an *AI review* section in the README (summary, themes, questions for the owner) and an *AI review* block per finding
(`findings.md`, Docker finding detail). A failed call never fails the report.

## 5c. Estate inventory (all subscriptions)

The subscription reports answer "what is wrong in this subscription". The **estate** answers "what do we run,
where, at what size, and what should change" across the whole tenant, so architecture and FinOps decisions can
be made on the complete picture (e.g. "all deallocated D-series VMs", "every Premium disk that is unattached",
"which subscriptions still run SQL Server 2016 on Arc").

| | |
|---|---|
| **Portal** | **Estate** in the top bar (`/estate`). Click **Refresh inventory** for a live Resource Graph query plus VM specs and 30-day usage metrics across every enabled subscription of the signed-in tenant (~4-5 min) |
| **CLI** | `python -m scripts.subscription_analysis --all --tenant <id> --estate` |
| **Files** | `reports/_estate/README.md` (markdown overview, linked from `reports/README.md`), `estate.json` (portal data), `inventory.json` (raw inventory) |
| **Kept current** | Every analysis (CLI or portal job) re-joins the estate offline, so new findings and costs appear without a new inventory query |

What each resource carries: category (Compute, Storage, Networking, Databases, Hybrid & Arc, …), readable type,
**size / SKU** (VM size; VMSS SKU × instances; disk SKU + GB; storage SKU · kind · access tier; App Service plan SKU ×
instances; SQL / PostgreSQL / Redis SKU; AKS version, pools and nodes; Arc SQL version · edition · vCores), OS image
and Azure Hybrid Benefit (`· AHB`), power / disk / agent state, environment (from `Environment` tags such as
`Core Prod`, `Non public-prod`, `public non-prod`, `prep`, then from names), region, subscription, resource group,
tags, last-30-days cost and the report findings on it. A **Configuration** column adds per-type details (VM zone,
data disks, Spot; NIC attachment and IP; private endpoint target; certificate expiry; alert severity, ...).

**VMs and scale sets** also get **vCPU** and **RAM** (from the Compute SKU catalogue of their region) and the
**30-day average CPU %** and **memory used %** (Azure Monitor platform metrics `Percentage CPU` and
`Available Memory Bytes`; memory used = 1 - available / RAM). Hover the CPU value for the 30-day peak. Deallocated
VMs have no metrics. Network virtual appliances (firewalls) often report almost no available memory, so they show
~100 % memory used - that is how the appliance reserves memory, not a problem. The markdown overview lists running
VMs by average-CPU band and the **right-sizing candidates**: running, 4+ vCPU, under 5 % average CPU, a busiest hour
under 40 % **and** under 40 % memory used (one size down halves the RAM and doubles the load). Network virtual appliances (FortiGate, Palo Alto, Check Point, Cisco,
... detected from the Marketplace image) are never listed - they are vendor-sized and licensed per vCPU - and the
excluded counts are shown. A peak of 80 % or more, or missing memory data, is noted per VM. VM costs are what Cost
Management attributes to the VM: compute covered by a reservation or savings plan shows close to 0, so check the
commitment before counting a saving.

Child resources are named like the Azure portal (`vm-app-01 › DSC` for the DSC extension on `vm-app-01`). VM / Arc
extensions and Arc license profiles are hidden unless you tick *Include VM / Arc extensions and license profiles*.

**Usage - last 30 days (every type Azure Monitor reports on).** On refresh, ARG reads platform metrics for 31
resource types through the Azure Monitor **metrics batch API** (`<region>.metrics.monitor.azure.com … metrics:getBatch`,
up to 50 resources of one type / region / subscription per call, daily points, averaged or summed over 30 days). No
agent is needed. The **Usage (30 d)** column shows the activity and extra facts; **CPU avg / Memory avg** appear for
every type that reports them.

| Type | Metrics → shown as |
|---|---|
| VMs, scale sets | `Percentage CPU` → CPU avg (+ peak); `Available Memory Bytes` ÷ RAM → memory used % |
| App Service plans | `CpuPercentage`, `MemoryPercentage` (plus an hourly batch: busiest hour, P95, burst hours) |
| Web / Function apps, slots | `Requests`, `Http5xx` (failed), `FunctionExecutionCount` |
| Storage accounts | `Transactions` (plus a second batch split by `ApiName` to subtract housekeeping), `UsedCapacity` (latest), `Egress` (transferred) |
| SQL databases / elastic pools | `cpu_percent`, `connection_successful`, `storage_percent` |
| PostgreSQL / MySQL flexible | `cpu_percent`, `memory_percent`, `storage_percent` |
| Cosmos DB | `TotalRequests` (Count), `NormalizedRUConsumption` peak |
| Redis | `serverLoad` (as CPU), `usedmemorypercentage`, `connectedclients` |
| AKS | `node_cpu_usage_percentage`, `node_memory_working_set_percentage` |
| Container apps / registries | `Requests`, `Replicas` / `SuccessfulPullCount`, `SuccessfulPushCount` |
| Key Vault, AI Services, AI Search | `ServiceApiHit` / `TotalCalls` + prompt/generated tokens / `SearchQueriesPerSecond` |
| Service Bus, Event Hubs, IoT Hub, Event Grid, SignalR | incoming messages / events (+ bytes, active messages, devices) |
| Data Factory, Logic apps, Automation | succeeded / failed runs, jobs |
| Application Gateway, APIM, Front Door, Firewall, Load balancer | requests / capacity, data processed, bytes |
| Data Explorer | `CPU`, `IngestionUtilization` |

### VM right-sizing (`vm_rightsizing_opportunity`)

A resize is suggested only when the new size passes **every** check below - the aim is no false positives. Each
VM gets two candidates: Azure Advisor's own target (when Advisor has one) and one size down in the same family
(half the vCPUs and memory, never below 2 vCPU). The cheapest candidate that passes wins; an Advisor target that
fails is named in the finding with the check it failed (for example memory that would reach 88 % on Advisor's
burstable size).

| Check | Rule | Source |
|---|---|---|
| CPU on the target | P95 of 30-minute CPU peaks at most 40 %, P99 at most 80 %, over 30 days | Azure Advisor's user-facing limit (40 %); P99 and 30 days added |
| Memory on the target | P99 of memory used (from the lowest available memory per 30 minutes) at most 60 % | Azure Advisor, user-facing |
| Burstable target (B-series) | Projected average at most 80 % of the size's base CPU performance, P95 at most twice the baseline | Azure Advisor burstable rule; baselines from the Microsoft Learn Bv1 / Bsv2 / Basv2 pages |
| Disk | VM cached / uncached IOPS and bandwidth consumed %, projected on the target's limits, at most 40 % at P95 | Advisor's performance metrics |
| Network | P95 outbound at most 100 Mbps | Fixed ceiling (bandwidth is not in the SKU catalogue) |
| Compatibility | Same Premium Storage, Accelerated Networking when a NIC uses it, CPU architecture, Hyper-V generation, disk / NIC counts, not restricted in the region / zone, a temp disk when the current size has one | Advisor rules; Azure resize limitations |
| Data | At least 90 % of the 30 days measured; VM at least 30 days old | Added |
| Never suggested | Network virtual appliances, Spot, scale-set / AKS / Databricks VMs, ephemeral OS disks, `arg-ignore` / `arg-reserved` tags | Advisor's own list of cases where resizing does not apply |
| Value | Retail pay-as-you-go difference; capped at what the VM actually costs (the title, severity and savings register show the capped value, and under USD 10/month is not suggested), and a VM covered by a reservation or savings plan says so (the resize frees commitment rather than cutting its invoice line); end-of-life series are named | Advisor's limitation note |

The finding states the utilisation now and projected on the new size, the monthly and yearly value, whether Azure
Advisor agrees, and the steps (owner confirmation, maintenance-window resize with a restart, one week of
monitoring). Resizing within an availability set may require deallocating the whole set.

**Hourly profile.** For every CPU, memory and percentage metric a second batch reads hourly points: the **CPU
busiest hour** column, P95 and burst hours in the CPU tooltip, the memory busiest hour, and "... busiest hour N %"
for capacity / RU / ingestion percentages in the Usage column. A 30-day average alone hides busy hours; a daily
maximum alone is a one-minute spike.

**Idle** means the type's activity metric was zero for 30 days. Storage uses the same rule as the idle-storage
scanner: `Transactions` split by `ApiName`, platform housekeeping (`GetBlobServiceProperties`, `ListContainers`,
preflight, ~120 calls a month on every account) subtracted, at most 10 real data operations (at most 200 transactions
when the split is unavailable); an idle account holding more than 1 GB is **Dormant data** (tier or archive it, don't
delete it). Container apps must also have scaled to zero, and web apps must also have no function executions
(timer/queue-triggered functions get no HTTP requests). Never idle: SQL `master` / system databases and geo / standby
replicas (DR copies take no connections until a failover); resources with failed runs or 5xx errors (something still
calls them); registries that received pushes. Use the **Activity** breakdown
to list idle resources; the markdown overview adds a usage table per type and the costliest idle resources. A batch
that fails is retried metric by metric; global resources (Front Door) use the per-resource metrics
API. Azure throttles metric reads per caller, so a full refresh of ~2,500 measured resources takes 3-4 minutes
(more parallelism does not help). Treat idle as a strong hint and confirm with the owner before deleting.

The report scanner `unused_storage_account_scanner` applies the storage rule per account: empty idle accounts are
`unused_storage_account` (saving = the account's 30-day cost), idle accounts with data are `dormant_storage_data`
(saving = cost minus the same data in the Cold tier, an estimate), and accounts holding the VHDs of a VM are skipped.
In `findings.md`, the **AI** area lists every AI account with its 30-day cost, top meters and model deployments; every
other area shows its costliest resources.

The **Estate** page:
- **Tiles** per category and **breakdowns** (by type, size/SKU, average CPU band, region, subscription, environment,
  suggestion type) that follow the current filters; click any entry to filter on it.
- **Filters:** search (name, resource group, tag, size, hostname), category, type, size / SKU, subscription, region,
  environment, state, web exposure, "with actionable / critical-high / no suggestions", suggestion type and severity.
- **Resources** view: sortable, paged table; click a row for the full ID, tags, Azure portal and report links, the
  web endpoint (below) and its suggestions. **Suggestions** view: every finding across the estate (including subscription-level ones such as
  missing budgets), sortable by severity and estimated saving.
- **Hygiene vs actionable:** tag and naming findings (`missing_required_tags`, `naming_convention_violation`,
  `tag_key_typo`) sit on almost every resource, so they are counted separately and hidden unless you tick
  *Include tag / naming hygiene findings* or pick that suggestion type.
- **Download CSV** exports the filtered rows (all pages); **Copy link** shares the filtered view (filters live in the URL).
- **Empty cells** show a muted `-`; hover it for the reason (no SKU for this type, no activity metric, not a VM...).
  **Last 30 d** is `0` for resources of analysed subscriptions that had no charge, and `-` only where the
  subscription has no report yet. **Environment** comes from tags, then the resource / resource-group name, then
  the subscription name.

Suggestions and cost come from the latest report of each subscription; subscriptions that were never analysed
still appear in the inventory, without suggestions.

**Web endpoints.** App Service apps and deployment slots, Static Web Apps and Container Apps carry the hostnames they
answer on - the platform hostname (`*.azurewebsites.net`, `*.azurecontainerapps.io`, ...) and every custom domain -
and their network exposure, from the same Resource Graph refresh (`network.web_endpoint`). Search a hostname
(`portal.example.com`) to find the resource behind it; the *Web exposure* filter and breakdown list the endpoints by
exposure and those with a custom domain; CSV exports add `host`, `domains` and `webExposure`. Exposure, one verdict
shared with the Compute view and the CVE check:

| Exposure | Meaning |
|---|---|
| Public app endpoint | App Service / Static Web App with public network access on and no private-endpoint-only setup |
| Private endpoint / Public access off | Reachable only through a private endpoint / not at all from outside |
| Internet (external ingress / public IP) | Container App with external ingress in an environment that is not VNet-internal; Container Instance with a public IP |
| VNet only (internal environment / private IP) | Container App with *external* ingress in a VNet-internal environment (it reaches the VNet, not the internet); Container Instance with a private IP |
| Internal ingress only / No inbound endpoint | Container App reachable inside its environment only / no ingress (also Container Apps jobs) |

Resource Graph does not show App Service access restrictions, Front Door / Application Gateway in front of an app or
sign-in, so a public app endpoint is reachable at network level - not necessarily open to everyone. Check access
restrictions with `az webapp config access-restriction show -g <rg> -n <app>`. The overview counts web endpoints and
those with a custom domain; it deliberately shows no "internet-facing" headline number.

### Architecture diagrams

The estate refresh also collects, read-only through Resource Graph, the management-group hierarchy
(`managementGroupAncestorsChain`), the Azure Policy assignments on management groups and subscriptions (effect,
enforcement, and the parameters of the built-in *Allowed locations*, *Allowed resource types* and *Not allowed
resource types* policies) and every VNet with its address space, subnets and peerings. `diagram.py` draws two views
from it with the official Microsoft Azure architecture icons (`scripts/subscription_analysis/azure_icons/`, used
unchanged under Microsoft's icon terms - see its `NOTICE.md`):

| View | Shows |
|---|---|
| Tenant | Tenant root -> management groups -> subscriptions (grid per group: environment colour, resources, 30-day cost); per group its policy assignments - deny, allowed locations, allowed / not allowed types, DeployIfNotExists / Modify, initiatives; a badge for assignments made on a subscription itself (Defender for Cloud's own *ASC ...* assignments left out) |
| Subscription | Management-group path; effective policy - what is allowed, what is not, deny policies and what in use violates them; VNets with peerings (a peered VNet in another subscription opens that one); every resource group with its services, counts and cost |

A second layer, **Network** (`network.py`, `network_diagram.py`), uses the same refresh: subnets with NSG, route
table (and the 0.0.0.0/0 next hop), NAT gateway, delegation and service endpoints; private endpoints and their
targets; which VM sits in which subnet and whether it has a public IP; gateways, firewalls, Bastion, App Gateway,
load balancers, AKS, Container Apps, API Management and flexible databases; public IPs; and the network exposure of
21 PaaS and app types (public network access, firewall default action and rules, private endpoints, VNet
integration).

| View | Shows |
|---|---|
| Tenant network | Hubs (gateway / firewall subnet with peerings, or 3+ peerings) with their spokes, peerings without a hub, isolated VNets; peering state; address-space overlaps between connected VNets (and isolated VNets that reuse ranges); the VNet hosting the default-route NVA / firewall |
| Subscription network | Internet and on-premises entry points; each VNet with its subnets and what runs in them - VMs coloured by power state (amber deallocated, red stopped but billed), private endpoints, gateways and platform services - with NSG / route / NAT / service-endpoint / delegation badges; every PaaS service and app grouped by exposure, with lines from private endpoints to their services and from apps to their VNet-integration subnets |

Service Bus, Event Hubs and Redis keep their firewall rules in child resources Resource Graph does not return; they
are shown as *rules not in Resource Graph* rather than as open.

Local portal: **Architecture** (Resources & policy / Network). Docker UI: **Architecture** (admins),
`GET /estate/architecture.svg[?subscription=][&view=network]`. The overview pages (local home page, Docker
*Overview* for admins, `GET /estate/telemetry`) chart the same inventory: spend by category, service and
subscription, VM power state and CPU bands, data services and apps by exposure, VMs with public IPs, private
endpoints, tag coverage and suggestions by severity.
Both: wheel or buttons to zoom, drag to pan, search, click a subscription to open it, *Export SVG* / *Export PNG*
(PNG up to 2x, at most 16,000 px on the long side), and *draw.io (all)*: every diagram - the tenant's resources and
network, the landing zone, then each subscription's resources and network - as one editable `.drawio` file, a tab
each, with the Azure icons embedded (`GET /api/architecture.drawio` locally, `GET /estate/architecture.drawio` in
Docker, admins only). Boxes, text and lines stay editable shapes; links to the portal are left out. Each report folder
also has `architecture.drawio`: its regions, resource groups and services as nested containers. Effects inside initiatives are not resolved in these two views:
an initiative is shown by name, and deny counts only include assignments whose own `effect` parameter is a deny (the
Landing zone view below resolves them).

### Landing zone view

A third layer, **Landing zone** (`landing_zone.py`, `landing_zone_diagram.py`, `policy_catalog.py`), compares the
tenant with Microsoft's **Azure Landing Zones** reference - the
[Azure Landing Zones Library](https://github.com/Azure/Azure-Landing-Zones-Library) (MIT), one pinned release kept
unchanged in `scripts/subscription_analysis/alz_library` (`SOURCE.md` names it; update with
`python -m scripts.update_alz_library [release]` and review the diff). It answers what AzAdvertizer / Azure Governance
Visualizer answer, for this tenant:

| Part | What it shows |
|---|---|
| Structure | Every management group with its ALZ archetype (intermediate root, platform, connectivity, identity, management, security, landing zones, corp, online, local, sandbox, decommissioned), next to the ALZ reference tree; which archetypes are missing; subscriptions outside the intermediate root (no root guardrail reaches them); environment-split landing zones; where the hub networks live |
| Controls | Each ALZ policy assignment of an archetype at the groups mapped to it: **in place**, **audit only** (ALZ denies or remediates, the tenant audits or does not enforce), **on every / some subscriptions** (assigned per subscription, e.g. Defender's default initiative), **similar** (one of your policies reads most of the same distinctive resource properties - named, to confirm), **disabled**, **missing**. ALZ initiatives are compared policy by policy |
| Policy depth | Per management group: each assignment (initiative or policy, number of policies, built-in / custom, effects, enforcement), non-compliant resources, exemptions; deprecated policies in force; exemptions without an end date or expired; assignments made on subscriptions directly |
| Connectivity | Hubs - Azure Firewall or NVA firewall VMs, firewall policy, gateways / Route Server, Bastion, DNS resolver (hub or peered), DDoS - and per spoke: peered to a hub, default route (route tables, or learned over BGP from the hub's Route Server / gateway), DNS that resolves private endpoints, DDoS, subnets without NSG |

How the archetype is chosen: the `landing_zone_mapping` setting (one `management group = archetype` per line,
display name or ID; Settings > Analysis settings), else the group's name, else its position - the tenant root's
child holding most subscriptions is the intermediate root, its children with subscriptions are landing zones, groups
below take their parent's. Name your corp (private, hub-connected) and online (Internet-facing) groups in the setting -
ALZ gives them different policies.

What is collected (read-only, with the estate refresh): every policy assignment, custom definition and initiative,
exemption and compliance state through Resource Graph; the built-in definitions and initiatives in one paged ARM
list each (Resource Graph does not return them; about 7 s, cached 12 h). Every assignment is resolved to its policies
with the effect each runs with (assignment parameter > initiative default > definition default). Stored compactly -
assignments with the same definition and parameters share one profile, only referenced definitions are kept -
locally in `reports/_estate/policy.json` (about 1 MB for 200 assignments) and in the Docker snapshot (left out of
`GET /estate`). Routes: local `/architecture?view=landing`, `/api/landing-zone.html`, `/api/landing-zone.md`; Docker
`GET /estate/architecture.svg?view=landing`, `GET /estate/landing-zone`.

### Compute view

**Compute** (local portal `/compute`, Docker UI *Compute*, admins) lists every VM and Azure Arc server with what it
runs and how well it is looked after, plus the language runtime and hostnames of every App Service app and every
container the estate runs. It is collected with the
estate refresh (`scripts/subscription_analysis/compute.py`, `scanners/compute/machine_inventory.py`; about 15 s of
read-only Resource Graph queries) and stored as `reports/_estate/compute.json` / under the Docker snapshot's
`compute` key (`GET /estate/compute`).

| Column | Source |
|---|---|
| Operating system and version | What the machine reports (VM guest agent `osName` / `osVersion`, Arc `osSku` / `osVersion`); the marketplace image for deallocated VMs |
| Support / support ends | `scanners/base/lifecycle.py`: vendor end of (extended) support per OS and SQL Server version, the ESU route and, for Arc, whether an ESU licence is assigned. **Ending** = within 180 days |
| Public IP | A public IP on the VM's network interfaces (Arc servers: on-premises, n/a) |
| Vulnerability scanner | **Covered**: CVE results, the Qualys extension, Defender's *vulnerability assessment solution* assessment healthy, or Defender for Endpoint with Defender for Servers P1 / P2. **None**: that assessment unhealthy, or Defender for Servers off and no scanner agent |
| Security updates | Azure Update Manager assessment: pending security / critical updates with their names (VMs with periodic assessment only) |
| Outdated packages | Defender's per-package *Update ‹package›* recommendations on the machine |
| CVEs | Defender vulnerability-assessment sub-assessments, when a scanner reports them |
| SQL Server | Arc-enabled SQL Server instances and SQL IaaS VMs: version, edition, build, end of support, ESU on the Arc extension |

**Critical path** = running, a public IP and a known weakness (OS past end of support, pending security updates,
outdated packages Defender rates high, critical / high CVEs). The search box matches names, OS and version, image,
agents, pending update and package names, CVE IDs and SQL Server versions; the *App runtimes* view matches runtime,
version and hostnames (`php`, `node 18`, `portal.example.com`). A CVE ID only matches machines whose scanner reports CVEs - without Defender vulnerability
assessment, search the affected product and version instead. Installed software and running services need Change
Tracking (Azure Monitor agent); the view counts where it is deployed.

**Containers** (Compute > Containers): one row per container of every Container App, Container Apps job, Container
Instance and App Service custom container (init containers included) - workload, image, registry (Azure Container
Registry, Docker Hub, MCR, GitHub, ...), tag or digest, the network exposure of the workload (the Web endpoints
verdict above), state and the packages Defender reports outdated in exactly that image (registry, repository and tag
or digest). Defender scan status: **outdated packages**; **no findings for this tag** (other tags of the repository
have findings, so Defender scans it); **no Defender findings** (an Azure Container Registry image without findings:
up to date or not scanned - Defender reports only unhealthy images, so Resource Graph cannot tell which);
**not in Azure Container Registry** (Defender does not scan it). Click a row for the image, URL, scan note and
packages.

**CVE check** (Compute > CVE check, `scripts/subscription_analysis/cve.py`): enter a CVE ID to see which VMs, Arc
servers, SQL Server instances, App Service apps and containers it concerns, with the URL of each app and container. Two public sources, read-only and cached - a full CVE
database mirror is deliberately not kept (about 250,000 records behind a rate-limited API, and ARG rarely knows exact
patch levels, so it would add load, not precision):

| Source | Used for | Load |
|---|---|---|
| NVD CVE API 2.0, one CVE per request | the affected products and version ranges (CPE) of the CVE checked | one request per check, cached a day |
| CISA Known Exploited Vulnerabilities catalog | the CVE's exploited-in-the-wild flag, and the list of recently exploited CVEs for products this estate runs (30 / 90 / 365 days) | one ~1.7 MB JSON a day |

Matched against the Compute inventory: the Windows build each machine reports (compared exactly with the fixed build NVD
lists), Linux distribution releases and the kernel, FortiOS / FortiWeb / PAN-OS firmware, SQL Server version and build, App Service
runtimes (branch only - App Service patches them; the check names the command that shows the patch level), the product
and tag of official container images (`php:8.3-apache` = PHP branch 8.3, `php:8.3.12-fpm` = exactly 8.3.12,
`wordpress:6.5-php8.3` = WordPress 6.5 and PHP 8.3; a branch tag moves with every release, so the version is the one
pulled at the last deployment) and packages with a pending security update or a Defender finding (machines and
container images). Verdicts: **impacted** (exact version in an affected range),
**potentially impacted** (product and branch match, patch level not known), **not affected**. A CVE NVD has not analysed
yet is matched by the products its description names. Only the CVE ID is sent. Routes: local `/api/cve/<id>`,
`/api/cve/kev`; Docker `GET /estate/cve/<id>`, `GET /estate/cve/kev` (admins).

Each result has a **why** (`reason`: a few words on what the verdict rests on) and an **action** (`action`: the next
step), e.g.

| Why | Action |
|---|---|
| Version in affected range | Install the latest cumulative update |
| Branch affected; App Service hides patch level | Run php -v in Kudu SSH |
| Version not reported; never patch-assessed | Turn on Update Manager assessment |
| 4 security update(s) pending | Install updates and reboot |
| Stopped; version not reported | Patch before the next start |

A Linux kernel or Windows build the machine does not report is triaged with Update Manager's last assessment (kernel
update pending, pending security updates, pending reboot, never assessed). Windows Server 2008 / 2012 **R2** is matched
by release (`windows_server_2012:r2`). Where Defender's vulnerability scan lists the CVE on a machine, that machine is
**impacted** ("Defender reports this CVE here") and its version guesses are dropped; the exploited-in-the-wild list
counts these confirmations too (`confirmed`), also for products the vendor / product matching does not know. The
response's `steps` groups the results by verdict and action, with how many resources each covers and how many of them
are internet-facing.

Hosting: cache `reports/_estate/cve-cache/` locally; in memory in Docker; on Azure App Service
`%HOME%/data/arg/cve-cache` (shared by every instance, written atomically, kept across restarts) - or `CVE_CACHE_DIR`.
A failed download is retried after 10 minutes and a stale copy is served meanwhile. Set `NVD_API_KEY` (free) on App
Service: its outbound IPs are shared, so NVD's anonymous limit of 5 requests per 30 s is reached quickly. Outbound
HTTPS to `services.nvd.nist.gov` and `www.cisa.gov` must be allowed (`HTTPS_PROXY` is honoured).

The same data drives three findings per subscription (`machine_security_scanner`):
`internet_facing_machine_unpatched`, `machine_vulnerability_scan_missing` (one per subscription, with the Defender for
Servers Plan 1 cost) and `sql_server_end_of_support`. `vm_unsupported_os` now reads the reported OS, covers Arc
servers, and also warns 120 days before the date (medium) and for machines on ESU (low).

### Policy analyzer

**Policy** (local portal `/policy`, Docker UI *Policy*, admins; `scripts/subscription_analysis/policy_analyzer.py`)
shows what Azure Policy is in force across the tenant and where it falls short. It reads the policy collection of the
estate refresh (the same one the Landing zone view uses) and the management-group hierarchy - no extra Azure calls.

| View | What it shows |
|---|---|
| Issues | Assignments not enforced (DoNotEnforce with Deny / remediating policies); DeployIfNotExists / Modify without a managed identity (remediation cannot run); deprecated policies in force; preview policies enforcing; exemptions without an end date or expired; redundant assignments (same definition and parameters already assigned above); assignments with every policy disabled; Deny policies with non-compliant resources; subscriptions without a Deny guardrail or the Microsoft cloud security benchmark; custom definitions nobody assigns - each with the fix |
| Tree | The management-group hierarchy down to subscriptions and resource groups, with Microsoft's management group / subscription / resource group icons: each scope with the assignments made on it (and their effects), how many reach it from above (excluded scopes left out), subscriptions and assignments below. Searching an assignment or policy marks where it is assigned and where it is in effect; a scope opens its own and its inherited assignments, grouped by the scope they come from |
| Graph | One picture of how policy works (`policy_graph.py`, drawn as SVG with the Azure icons like the architecture diagrams; zoom, SVG export). *Scope view*: the chain of parent scopes of a management group, subscription or resource group, every initiative / policy hanging off the scope it is assigned on, inheritance down to the scope in focus, exclusions (notScopes) red and dashed to where they stop, and what is in effect there (enforced policies by effect, compliance, exemptions, the scopes below). *Initiative view*: every assignment of one initiative or policy and what each reaches (subscriptions in effect, excluded scopes). Any initiative or policy node opens in place: assignment facts (scope, enforcement, managed identity, compliance, excluded scopes, exemptions, issues) and every policy it holds grouped by the effect it runs with, with non-compliant resources. Click a scope to focus it; "where else is it assigned?" switches to the initiative view |
| Assignments | Every assignment (management group, subscription, resource group): definition, policies, effects (deny / remediate / audit / disabled), enforcement, managed identity, non-compliant resources and compliance %, exemptions, excluded scopes; a row opens its policies with the effect each runs with and its non-compliant count |
| Subscriptions | The policy in effect on each subscription - inherited through its management groups and assigned directly, minus excluded scopes; the strongest effect per policy; compliance |
| Policies | Every policy in force once: category, source, effects, where it is assigned, non-compliant resources |
| Exemptions | Category, scope, assignment, expiry and status |

Collected with the estate refresh: assignments with their excluded scopes, managed identity and creation date;
distinct non-compliant / evaluated resources per subscription and per policy of each assignment (Resource Graph
`policystates`); custom definitions and initiatives no assignment uses. Resource Graph also returns built-in,
static and capability definitions from `policyresources`; only `policyType == Custom` ones are read as custom (the
built-ins come from the ARM catalogue). Routes: local `/api/policy-analysis`, `/api/policy.md`; Docker
`GET /estate/policy`, `GET /estate/policy.md`.

---

### Cheaper region (`cheaper_region_available`)

For every running VM (not Spot, not an AKS node) and every Premium v2 / v3 App Service plan, the pay-as-you-go list
price of the same size is compared across the regions of its **geography** - Europe (West / North Europe, Sweden
Central, Germany West Central, France Central, Switzerland North, UK South, Norway East, Italy North, Poland Central,
Spain Central), North America and Asia Pacific - so data residency and latency stay comparable. A region is
suggested when it is **at least 10 % cheaper** and the difference is **at least USD 20/month**, valued at the
resource's own amortized price (5a-2). If an **"Allowed locations"** Azure Policy applies to the subscription (directly
or from a management group, enforced), only its regions are compared.

The finding lists up to three cheaper regions with their hourly price and difference, and says what a move involves:
data residency and compliance, latency to users and to dependent services (which may have to move too), inter-region
egress, zones and quota for the size, and region-bound reservations (savings plans are not). It is a **wave 3
(structural)** suggestion - for new deployments, rebuilds and disaster-recovery placement - so its saving is shown on
the finding but not added to the headline wave 1 + 2 savings; in the Docker UI it is marked **Region move** and kept
out of the potential-savings total. Tag a resource `arg-region-fixed` to skip it (e.g. pinned by data residency).
Settings: `region_min_saving_pct` (10), `region_min_saving_usd` (20), `region_excluded` (list), `region_groups`
(replace the geographies). It appears in the report (README savings, `findings.md` FinOps area), in the Estate
**Suggestions** view of the local portal and on the Docker UI's Findings and Cost Savings pages.

## 6. What it analyses

76 scanners across network, compute/App Service, database, storage, security, identity, governance/observability
and cost. See [scanner-catalog.md](./scanner-catalog.md). The five Microsoft Graph (Entra ID) scanners are **skipped**
locally; they need the Docker stack with a service principal and Graph consent. Terraform drift is skipped unless state
was imported into the Docker stack.

---

## 7. Tuning thresholds

Pass a JSON file with `--config`. Keys apply to every scanner that reads them:

```json
{
  "required_tags": ["owner", "environment", "cost-center", "application"],
  "cpu_avg_threshold": 60, "cpu_max_threshold": 95,
  "saturated_max": 95, "saturated_min_avg": 10,
  "idle_transactions_7d": 50, "hot_transactions_7d": 50000000, "min_family_size": 10,
  "management_ports": [22, 3389, 5985, 5986],
  "max_owners": 3, "secure_score_target": 0.8, "defender_severities": ["High"],
  "min_daily_cap_gb": 0.5, "max_workspaces": 2, "max_workloads_per_subscription": 2,
  "overrun_months": 3, "ai_min_monthly_usd": 100, "max_ai_accounts": 2,
  "ai_gateway_sku": "Basic v2", "ai_gateway_saving_ratio": 0.15,
  "naming_convention_enabled": true, "defender_plan_recommendations": false, "defender_plan_coverage": false,
  "report_unused_providers": true, "blocked_resource_providers": ["Microsoft.ClassicCompute"],
  "engineering_hourly_rate_usd": 100,
  "arm_concurrency": 8, "timeout_seconds": 900
}
```

The settings in [5a-5](#5a-5-settings) can be kept in `<reports-dir>/settings.json` (the portal's Settings page)
instead; `--config` wins for a single run.

---

## 8. Troubleshooting

| Symptom | Fix |
|---|---|
| Browser shows `ERR_CONNECTION_REFUSED` on `http://127.0.0.1:8765` | The portal isn't running. It only runs while `Start-LocalPortal.ps1` (or `python -m scripts.local_portal`) is running in a terminal. Start it and keep that terminal open. Ctrl+C or closing the terminal stops it. |
| "The Azure CLI is not signed in", or `AADSTS70043 … sign-in frequency checks by conditional access` | Your tenant's Conditional Access requires re-authentication (for example every hour). Run `az login` in a terminal, then click **Refresh** (portal) or re-run. Start long `--all` runs right after signing in. |
| A subscription isn't listed | It belongs to another tenant: `az login --tenant <id>`, then Refresh. Or it's disabled. |
| Cost sections empty / `cost query … 403` warning | Grant *Cost Management Reader* on the subscription. |
| Defender sections empty | Grant *Security Reader*. |
| Slow run, "429 … retrying" in the log | Normal. Cost Management allows a few calls per minute and the client waits for `Retry-After`. |
| `No module named scripts` | You ran `python -m …` outside the repo root. `cd` to the repo, or use the `.ps1` / `.sh` launchers. |
| Diagrams show as code | The browser couldn't load mermaid from the CDN (offline / proxy). The content is still there. |
| Port already in use | `-Port 9000` / `--port 9000`. |

---

## 9. Security notes

- The portal binds to **127.0.0.1 only** and rejects other Host headers (DNS rebinding) and cross-origin POSTs.
  It uses an HttpOnly, SameSite=Strict session cookie and a strict Content-Security-Policy.
- Rendered reports have raw HTML neutralised, because tag values and names come from Azure.
- The tools are **read-only** against Azure. Remediation commands in the reports are for review and are never executed.
- Reports contain resource IDs, IP addresses and principal IDs. Keep `reports/` out of source control; it's git-ignored.

## Local UI and deployment updates (2026-09-26)

The local portal now includes a workspace overview, responsive table containers, keyboard focus/skip navigation,
selection counts across filters, and visible analysis/network errors. In Estate, Resources/Suggestions controls
announce the selected view; resource rows expand with Enter or Space. Simultaneous inventory refresh requests
share one collection. An interrupted browser connection does not imply the server-side analysis stopped.

Launchers reuse an unchanged dependency environment based on the requirements SHA-256. To force verification
after manually changing packages, remove `.venv-local/.requirements-local.sha256` before the next launch.

See [local setup](local-development.md), [architecture](architecture.md), [Docker deployment](docker-deployment.md),
and the [merge/validation record](merge-validation.md) for the two execution modes and tested boundaries.
