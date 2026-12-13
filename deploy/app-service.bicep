@description('Globally unique Linux web app name.')
@minLength(3)
@maxLength(52)
param appName string = 'arg-${uniqueString(resourceGroup().id)}'
param location string = resourceGroup().location

@description('Existing reachable PostgreSQL database. Supply postgresql+asyncpg://user:password@hostname:5432/dbname with URL-safe credentials.')
@secure()
param databaseUrl string

@secure()
@minLength(16)
@maxLength(64)
param adminPassword string

@description('Random JWT signing secret. Preserve across updates.')
@secure()
@minLength(32)
param secretKey string

@description('Base64 of 32 random bytes. Preserve with database backups.')
@secure()
@minLength(44)
@maxLength(44)
param encryptionKey string

@description('Published Docker Hub tag shared by all three ARG images.')
param imageTag string = 'latest'

resource plan 'Microsoft.Web/serverfarms@2024-11-01' = {
  name: '${appName}-plan'
  location: location
  kind: 'linux'
  sku: {
    name: 'B2'
    capacity: 1
  }
  properties: {
    reserved: true
  }
}

var origin = 'https://${appName}.azurewebsites.net'
var config = {
  APP_ENV: 'production'
  DOCS_ENABLED: 'false'
  LOG_PASSWORD_RESET_LINKS: 'false'
  ADMIN_PASSWORD: adminPassword
  SECRET_KEY: secretKey
  ENCRYPTION_KEY: encryptionKey
  DATABASE_URL: databaseUrl
  PGSSLMODE: 'require'
  ALLOWED_ORIGINS: origin
  FRONTEND_BASE_URL: origin
  REDIS_URL: 'redis://127.0.0.1:6379/0'
  CELERY_BROKER_URL: 'redis://127.0.0.1:6379/1'
  CELERY_RESULT_BACKEND: 'redis://127.0.0.1:6379/2'
  UVICORN_WORKERS: '2'
  PORT: '8000'
  WEBSITE_WARMUP_PATH: '/api/v1/health'
  WEBSITE_WARMUP_STATUSES: '200'
  WEBSITES_CONTAINER_START_TIME_LIMIT: '600'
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
      appSettings: [for setting in items(config): {
        name: setting.key
        value: setting.value
      }]
    }
  }
}

var repo = 'docker.io/jahmed22/azure-resource-guardian'
var containers = [
  {
    name: 'broker'
    image: 'docker.io/library/redis:7-alpine'
    port: '6379'
    command: 'redis-server --bind 127.0.0.1'
  }
  {
    name: 'backend'
    image: '${repo}-backend:${imageTag}'
    port: '8000'
    command: ''
  }
  {
    name: 'worker'
    image: '${repo}-worker:${imageTag}'
    port: ''
    command: 'celery -A workers.scan_worker worker --concurrency=2 -Q celery,scans,scanners,reports'
  }
  {
    name: 'beat'
    image: '${repo}-worker:${imageTag}'
    port: ''
    command: 'celery -A workers.scan_worker beat --schedule=/tmp/arg-beat'
  }
  {
    name: 'frontend'
    image: '${repo}-frontend:${imageTag}'
    port: '80'
    command: 'sh -c "sed -i s/backend:8000/127.0.0.1:8000/g /etc/nginx/conf.d/default.conf && exec nginx -g \'daemon off;\'"'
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
  }
}]

output url string = 'https://${app.properties.defaultHostName}'
