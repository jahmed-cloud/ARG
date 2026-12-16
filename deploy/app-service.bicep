// One-click ARG on App Service: web app (nginx + API + worker + scheduler + Redis as sidecars) and, unless an
// existing database is supplied, an Azure Database for PostgreSQL Flexible Server reachable only from the app.
// Build the portal template with: az bicep build --file deploy/app-service.bicep

@description('Globally unique name. ARG opens at https://<name>.azurewebsites.net.')
@minLength(3)
@maxLength(40)
param appName string = 'arg-${uniqueString(resourceGroup().id)}'

param location string = resourceGroup().location

@description('Password for the ARG sign-in "admin", 16 to 64 characters.')
@secure()
@minLength(16)
@maxLength(64)
param adminPassword string

@description('B1 (1.75 GB, ~$13/month) runs everything with one API process and one scan at a time. B2 (3.5 GB, ~$26/month) runs two of each.')
@allowed([
  'B1'
  'B2'
  'B3'
  'S2'
  'P1v3'
])
param appServiceSku string = 'B1'

@description('Leave empty to create a PostgreSQL Flexible Server (Database Sku, Database Location). To use an existing server, enter postgresql+asyncpg://user:password@host:5432/db with URL-safe credentials and allow the app\'s outbound IPs.')
@secure()
param databaseUrl string = ''

@description('Size of the new PostgreSQL server. B1ms (1 vCore, 2 GB, ~$15/month) is enough. The _v2 sizes are the newer Basv2 series, offered in fewer regions (for example UAE North, East Asia) and dearer: B2ats_v2 (2 vCores, 1 GB) ~$38/month. SkuNotAvailable means the region doesn\'t offer the size: pick another size or Database Location.')
@allowed([
  'Standard_B1ms'
  'Standard_B2s'
  'Standard_B2ms'
  'Standard_B2ats_v2'
  'Standard_B2als_v2'
  'Standard_B2as_v2'
])
param databaseSku string = 'Standard_B1ms'

@description('Region of the new PostgreSQL server. Leave empty for the app\'s region. Central India offers no Burstable size: use uaenorth (nearest from India) or eastasia.')
param databaseLocation string = ''

@description('Generated. Signs sign-in tokens. Redeploying generates a new one, which signs everyone out.')
@secure()
@minLength(32)
param secretKey string = '${newGuid()}${newGuid()}'

@description('Generated. Encrypts stored Azure credentials. When redeploying over an existing ARG, enter its current ENCRYPTION_KEY (App Service > Environment variables) or re-enter tenant secrets afterwards.')
@secure()
@minLength(32)
param encryptionKey string = '${newGuid()}${newGuid()}'

@description('Generated password of the new PostgreSQL server. Not used with an existing database.')
@secure()
param databasePassword string = 'Pg-${newGuid()}'

@description('Image tag shared by the ARG images on ghcr.io/jahmed-cloud.')
param imageTag string = 'latest'

var createDatabase = empty(databaseUrl)
var dbLocation = empty(databaseLocation) ? location : databaseLocation
var databaseLogin = 'argadmin'
var origin = 'https://${appName}.azurewebsites.net'
var repo = 'ghcr.io/jahmed-cloud/azure-resource-guardian'
// API processes and parallel scans: one each on B1 (1.75 GB), two on the larger plans
var processes = appServiceSku == 'B1' ? 1 : 2

resource postgres 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' = if (createDatabase) {
  name: '${appName}-db'
  location: dbLocation
  sku: {
    name: databaseSku
    tier: 'Burstable'
  }
  properties: {
    version: '16'
    administratorLogin: databaseLogin
    administratorLoginPassword: databasePassword
    storage: {
      storageSizeGB: 32
    }
    backup: {
      backupRetentionDays: 7
      geoRedundantBackup: 'Disabled'
    }
    highAvailability: {
      mode: 'Disabled'
    }
    network: {
      publicNetworkAccess: 'Enabled'
    }
  }
}

resource database 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2024-08-01' = if (createDatabase) {
  parent: postgres
  name: 'arg'
  properties: {
    charset: 'UTF8'
    collation: 'en_US.utf8'
  }
}

resource plan 'Microsoft.Web/serverfarms@2024-11-01' = {
  name: '${appName}-plan'
  location: location
  kind: 'linux'
  sku: {
    name: appServiceSku
    capacity: 1
  }
  properties: {
    reserved: true
  }
}

resource app 'Microsoft.Web/sites@2024-11-01' = {
  name: appName
  location: location
  kind: 'app,linux,container'
  tags: {
    source: 'https://github.com/jahmed-cloud/ARG'
    imageTag: imageTag
  }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    siteConfig: {
      linuxFxVersion: 'sitecontainers'
      alwaysOn: true
      ftpsState: 'Disabled'
      minTlsVersion: '1.2'
      http20Enabled: true
      appSettings: [
        { name: 'APP_ENV', value: 'production' }
        { name: 'DOCS_ENABLED', value: 'false' }
        { name: 'LOG_PASSWORD_RESET_LINKS', value: 'false' }
        { name: 'ADMIN_PASSWORD', value: adminPassword }
        { name: 'SECRET_KEY', value: secretKey }
        { name: 'ENCRYPTION_KEY', value: encryptionKey }
        {
          name: 'DATABASE_URL'
          value: createDatabase
            ? 'postgresql+asyncpg://${databaseLogin}:${databasePassword}@${postgres!.properties.fullyQualifiedDomainName}:5432/arg'
            : databaseUrl
        }
        { name: 'PGSSLMODE', value: 'require' }
        // B1ms PostgreSQL allows ~50 connections; the API default (20 + 40 per process) could exhaust it
        { name: 'DATABASE_POOL_SIZE', value: '5' }
        { name: 'DATABASE_MAX_OVERFLOW', value: '5' }
        { name: 'ALLOWED_ORIGINS', value: origin }
        { name: 'FRONTEND_BASE_URL', value: origin }
        { name: 'REDIS_URL', value: 'redis://127.0.0.1:6379/0' }
        { name: 'CELERY_BROKER_URL', value: 'redis://127.0.0.1:6379/1' }
        { name: 'CELERY_RESULT_BACKEND', value: 'redis://127.0.0.1:6379/2' }
        { name: 'UVICORN_WORKERS', value: string(processes) }
        // containers share one network: nginx reaches the API on localhost, and only the API gets PORT 8000
        { name: 'ARG_API_UPSTREAM', value: '127.0.0.1:8000' }
        { name: 'ARG_API_PORT', value: '8000' }
        { name: 'WEBSITE_WARMUP_PATH', value: '/api/v1/health' }
        { name: 'WEBSITE_WARMUP_STATUSES', value: '200' }
        { name: 'WEBSITES_CONTAINER_START_TIME_LIMIT', value: '600' }
      ]
    }
  }
}

module databaseFirewall 'modules/postgres-firewall.bicep' = if (createDatabase) {
  name: '${appName}-db-firewall'
  params: {
    serverName: postgres.name
    addresses: app.properties.outboundIpAddresses
  }
}

// Main container first; the sidecars start after the database accepts the app's connections.
var containers = [
  {
    name: 'frontend'
    image: '${repo}-frontend:${imageTag}'
    port: '80'
    command: ''
    env: []
  }
  {
    name: 'broker'
    image: 'docker.io/library/redis:7-alpine'
    port: '6379'
    command: 'redis-server --bind 127.0.0.1'
    env: []
  }
  {
    name: 'backend'
    image: '${repo}-backend:${imageTag}'
    port: '8000'
    command: ''
    env: [
      { name: 'PORT', value: 'ARG_API_PORT' }
    ]
  }
  {
    name: 'worker'
    image: '${repo}-worker:${imageTag}'
    port: ''
    command: 'celery -A workers.scan_worker worker --loglevel=info --concurrency=${processes} -Q celery,scans,scanners,reports'
    env: []
  }
  {
    name: 'beat'
    image: '${repo}-worker:${imageTag}'
    port: ''
    command: 'celery -A workers.scan_worker beat --loglevel=info --schedule=/tmp/arg-beat'
    env: []
  }
]

@batchSize(1)
resource services 'Microsoft.Web/sites/sitecontainers@2024-11-01' = [for container in containers: {
  parent: app
  name: container.name
  properties: {
    image: container.image
    authType: 'Anonymous'
    isMain: container.name == 'frontend'
    targetPort: empty(container.port) ? null : container.port
    startUpCommand: empty(container.command) ? null : container.command
    environmentVariables: container.env
  }
  dependsOn: [
    databaseFirewall
    database
  ]
}]

output url string = 'https://${app.properties.defaultHostName}'
output signIn string = 'admin'
