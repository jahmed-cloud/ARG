# Deploy ARG on Azure App Service

The [Deploy to Azure button](../README.md#deploy-to-azure-app-service) opens the
[ARM template](../deploy/app-service.json) in the Azure Portal.

## Deploy

1. Pick a subscription, a new resource group and a region.
2. Enter an **Admin Password** (16 to 64 characters). Leave every other field as generated.
3. Select **Review + create**. The deployment takes about 10 minutes, mostly for PostgreSQL.
4. Open the **url** output and sign in as `admin`. Then [connect your subscriptions](connect-azure.md). For the
   connector, use `--url https://YOUR-APP.azurewebsites.net --user admin`.

## What it creates

| Resource | Size | Approx. cost |
|---|---|---|
| App Service plan (Linux) | B1, 1.75 GB | ~$13 / month |
| PostgreSQL Flexible Server | Burstable B1ms, 32 GB, 7-day backups | ~$16 / month |

US list prices; other regions differ. On B1 the API runs one process and the worker one scan at a time, so scans
of several subscriptions queue. Choose **B2** (~$26) to run two of each. B1ms with 32 GB is the smallest managed
PostgreSQL. To pay nothing for it, enter an existing server under **Database Url**: an Azure free account includes
750 hours of B1ms for 12 months. Don't run PostgreSQL as a sidecar: the only persistent storage is the `/home`
network share, which PostgreSQL doesn't support.

The web app runs nginx as the main container. The API, scan worker, scheduler and Redis run alongside it as
[sidecars](https://learn.microsoft.com/azure/app-service/configure-sidecar) on one shared network. Only the
app's outbound IP addresses can reach the database, and connections require TLS. The template doesn't add the
`0.0.0.0` "allow all Azure services" rule, which ARG reports as a finding.

## Existing database

Enter **Database Url** (`postgresql+asyncpg://user:password@host:5432/db`, URL-safe credentials) to skip creating a
server. Allow the app's outbound IPs (**Networking** on the web app) through your firewall.

## Redeploy and update

- **New images:** change the image tag on the four ARG containers (**Deployment Center > Containers**), then
  restart. The template pins one tag for all of them (default `latest`).
- **The button again on the same resource group:** this generates new keys. Users sign in again, and tenant
  secrets must be re-entered under **Settings > Tenants** unless you paste the current `ENCRYPTION_KEY`
  (**Environment variables**) into the form.
- **Plan size:** keep one instance. Scaling out duplicates schedules. Moving to another tier can change the
  outbound IPs; run the button again or add the new IPs to the database firewall.

Redis queues and report files live in the containers and are lost on restart. Export reports you want to keep.

## Troubleshoot

**`SkuNotAvailable` on the PostgreSQL server:** the region doesn't offer that database size, or has no capacity
for it right now (Microsoft: [Resolve capacity errors](https://learn.microsoft.com/azure/postgresql/troubleshoot/how-to-resolve-capacity-errors)).
Central India offers no Burstable size at all ([region table](https://learn.microsoft.com/azure/postgresql/overview#azure-regions)).
Run the button again and set **Database Location**, for example `uaenorth` from India; the app stays in its region
and only the database moves. B1ms there is about $15 a month. **Database Sku** also offers the newer Basv2 sizes
(`_v2`), which fewer regions have and which cost more: B2ats_v2 (2 vCores, 1 GB) is about $38 a month.
`az postgres flexible-server list-skus -l <region>` lists the sizes a region offers, but not whether it has
capacity today.

**Log stream** on the web app shows every container. A backend that restarts usually means the database is
unreachable (firewall or URL) or the migration failed.

## Remove

Delete the resource group. A database you supplied yourself isn't touched.

To change the template, edit [app-service.bicep](../deploy/app-service.bicep) and run
`az bicep build --file deploy/app-service.bicep`.
