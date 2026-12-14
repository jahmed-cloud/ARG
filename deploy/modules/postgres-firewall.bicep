// Lets only the web app's outbound addresses reach PostgreSQL, instead of the 0.0.0.0 "allow all Azure services"
// rule that ARG itself reports as a finding.
param serverName string

@description('Comma-separated outbound IP addresses of the web app.')
param addresses string

resource server 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' existing = {
  name: serverName
}

@batchSize(1) // the server rejects concurrent firewall changes
resource rules 'Microsoft.DBforPostgreSQL/flexibleServers/firewallRules@2024-08-01' = [for (ip, i) in split(addresses, ','): {
  parent: server
  name: 'arg-app-${i}'
  properties: {
    startIpAddress: trim(ip)
    endIpAddress: trim(ip)
  }
}]
