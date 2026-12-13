# Deploy ARG on Azure App Service

Use the [Deploy to Azure button](../README.md#deploy-to-azure-app-service) to open the
[ARM template](../deploy/app-service.json) in Azure Portal. Review the estimated plan cost before selecting Create.

## Prepare

1. Use a dedicated resource group for ARG. The template creates a paid Linux Basic B2 plan and one HTTPS web app.
2. Prepare an empty PostgreSQL database and a dedicated login that can create and migrate tables. Require TLS on
   the server. Allow the web app outbound addresses through your firewall. If the database is private, configure
   network integration and DNS before expecting the app to start. The template leaves database networking to you.
3. Enter a **Database URL** such as `postgresql+asyncpg://arg:URL_SAFE_PASSWORD@server.postgres.database.azure.com:5432/arg`.
   Use URL-safe credentials without percent escapes for compatibility with the migration engine.
4. Supply a unique **Admin Password** (16 to 64 characters). Generate a signing key and encryption key locally.
   Save each output in your secret manager. Use the same keys when updating the deployment.

```powershell
python -c "import secrets; print(secrets.token_hex(32))" # Secret Key
python -c "import secrets,base64; print(base64.b64encode(secrets.token_bytes(32)).decode())" # Encryption Key
```

The deployment accepts these four inputs as secure strings. App settings hold the runtime values.
Limit access to app configuration. Preserve the encryption key with database backups.

## Start and check

Select the region and a globally unique app name. Review and create. Open the URL in deployment outputs.
Check `/api/v1/health`, sign in as `admin` with the password you supplied, and follow the
[Azure connection guide](connect-azure.md) to register subscriptions. For the connector use
`--url https://YOUR-APP.azurewebsites.net --user admin` to prompt for the deployed password.

The main nginx container proxies requests to the API over localhost. Redis, the API, worker and Beat run as
[App Service sidecars](https://learn.microsoft.com/azure/app-service/configure-sidecar).
Keep one instance. Scaling out duplicates schedules and creates separate queues.
Redis and container-local report files are temporary. Save exports before restarting and check pending jobs afterwards.
For startup failures check the container logs, PostgreSQL reachability and migration permissions.

The form defaults to `latest` for every ARG container. To pin this build, enter `b48b040` for Image Tag.
The [jahmed-cloud/ARG source](https://github.com/jahmed-cloud/ARG/tree/b48b040) is published under
`jahmed22/azure-resource-guardian-*` on Docker Hub. Changing this template affects new deployments.
For existing apps, update the image tag across the four ARG containers and restart the app.
Use a matching published tag for frontend, backend and worker. To update the template, edit
[app-service.bicep](../deploy/app-service.bicep) and run `az bicep build --file deploy/app-service.bicep`.

Delete the app and its dedicated plan to stop hosting charges. The external database remains in place.
