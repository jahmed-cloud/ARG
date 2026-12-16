"""Keep the documented Compose stack and Azure deployment pointed at the published ARG images."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = "https://github.com/jahmed-cloud/ARG"


def test_compose_example_tracks_hub_file():
    readme = (ROOT / "README.md").read_text(encoding="utf8")
    example = readme.split("### Example docker-compose.yml", 1)[1].split("```yaml\n", 1)[1].split("```", 1)[0]
    hub = (ROOT / "docker-compose.hub.yml").read_text(encoding="utf8")
    assert hub.endswith(example) and SOURCE in example
    assert example.count("labels: *arg-labels") == 4
    assert example.count(":${ARG_IMAGE_TAG:-latest}") == 4


def test_app_service_shares_one_tag_across_all_arg_images():
    template = json.loads((ROOT / "deploy/app-service.json").read_text(encoding="utf8"))
    assert template["parameters"]["imageTag"]["defaultValue"] == "latest"
    assert template["variables"]["repo"] == "ghcr.io/jahmed-cloud/azure-resource-guardian"
    containers = {item["name"]: item["image"] for item in template["variables"]["containers"]}
    for name in ("backend", "frontend", "worker", "beat"):
        assert "parameters('imageTag')" in containers[name]
    assert containers["beat"] == containers["worker"]
    site = next(r for r in template["resources"] if r["type"] == "Microsoft.Web/sites")
    assert site["tags"]["source"] == SOURCE


def _app_service():
    template = json.loads((ROOT / "deploy/app-service.json").read_text(encoding="utf8"))
    site = next(r for r in template["resources"] if r["type"] == "Microsoft.Web/sites")
    settings = {s["name"]: s["value"] for s in site["properties"]["siteConfig"]["appSettings"]}
    return template, {c["name"]: c for c in template["variables"]["containers"]}, settings


def _command(container, processes=1):
    """A container's start command as App Service runs it (ARM keeps a format() expression in the JSON)."""
    command = container["command"]
    if command.startswith("[format('"):
        command = command[len("[format('"):].split("', variables('processes'))]")[0].replace("{0}", str(processes))
    return command


def test_app_service_deploys_with_only_an_admin_password():
    """The button used to need an existing database URL and two hand-made keys; nobody got past the form."""
    template, _, settings = _app_service()
    required = [n for n, p in template["parameters"].items() if "defaultValue" not in p]
    assert required == ["adminPassword"]
    for generated in ("secretKey", "encryptionKey", "databasePassword"):
        assert "newGuid()" in template["parameters"][generated]["defaultValue"]
    assert "createDatabase" in settings["DATABASE_URL"]
    assert int(settings["DATABASE_POOL_SIZE"]) + int(settings["DATABASE_MAX_OVERFLOW"]) <= 10  # B1ms: ~50 connections


def test_app_service_containers_share_one_network_without_startup_hacks():
    """nginx gets the API address from a setting, and only the API takes port 8000 (all containers share PORT)."""
    _, containers, settings = _app_service()
    assert settings["ARG_API_UPSTREAM"] == "127.0.0.1:8000"
    assert containers["frontend"]["command"] == "" and containers["frontend"]["port"] == "80"
    assert containers["backend"]["env"] == [{"name": "PORT", "value": "ARG_API_PORT"}]
    assert settings["ARG_API_PORT"] == "8000"
    assert all('"' not in _command(c) and "'" not in _command(c) for c in containers.values())
    nginx = (ROOT / "docker/nginx.conf").read_text(encoding="utf8")
    dockerfile = (ROOT / "docker/Dockerfile.frontend").read_text(encoding="utf8")
    proxies = [line.strip() for line in nginx.splitlines() if line.strip().startswith("proxy_pass")]
    assert len(proxies) == 2 and all("http://${ARG_API_UPSTREAM}/" in p for p in proxies)
    assert "ARG_API_UPSTREAM=backend:8000" in dockerfile and "/etc/nginx/templates/default.conf.template" in dockerfile


def test_app_service_database_admits_only_the_app():
    """ARG reports the 0.0.0.0 'allow all Azure services' rule as a finding; its own template must not use it."""
    template, _, _ = _app_service()
    firewall = next(r for r in template["resources"] if r["type"] == "Microsoft.Resources/deployments")
    assert "outboundIpAddresses" in firewall["properties"]["parameters"]["addresses"]["value"]
    assert "0.0.0.0" not in json.dumps(template)


def test_app_service_defaults_to_b1_with_one_process_each():
    """B1 (1.75 GB) is half the price of B2: one API process and one scan at a time keep it inside the memory."""
    template, containers, settings = _app_service()
    sku = template["parameters"]["appServiceSku"]
    assert sku["defaultValue"] == "B1" and sku["allowedValues"][:2] == ["B1", "B2"]
    assert template["variables"]["processes"] == "[if(equals(parameters('appServiceSku'), 'B1'), 1, 2)]"
    assert settings["UVICORN_WORKERS"] == "[string(variables('processes'))]"
    assert "--concurrency=1 " in _command(containers["worker"]) and "--concurrency=2 " in _command(containers["worker"], 2)


def test_app_service_database_size_and_region_can_change_when_azure_has_no_capacity():
    """Central India offers no Burstable size (SkuNotAvailable): the form offers other sizes, Basv2 included, and regions."""
    template, _, _ = _app_service()
    params = template["parameters"]
    assert params["databaseSku"]["defaultValue"] == "Standard_B1ms"
    assert params["databaseSku"]["allowedValues"] == ["Standard_B1ms", "Standard_B2s", "Standard_B2ms", "Standard_B2ats_v2",
                                                      "Standard_B2als_v2", "Standard_B2as_v2"]
    assert params["databaseLocation"]["defaultValue"] == ""
    server = next(r for r in template["resources"] if r["type"] == "Microsoft.DBforPostgreSQL/flexibleServers")
    assert server["location"] == "[variables('dbLocation')]" and server["sku"]["name"] == "[parameters('databaseSku')]"
    assert template["variables"]["dbLocation"] == \
        "[if(empty(parameters('databaseLocation')), parameters('location'), parameters('databaseLocation'))]"
