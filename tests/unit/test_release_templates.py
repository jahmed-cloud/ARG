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
    assert template["variables"]["repo"] == "docker.io/jahmed22/azure-resource-guardian"
    containers = {item["name"]: item["image"] for item in template["variables"]["containers"]}
    for name in ("backend", "frontend", "worker", "beat"):
        assert "parameters('imageTag')" in containers[name]
    assert containers["beat"] == containers["worker"]
    site = next(r for r in template["resources"] if r["type"] == "Microsoft.Web/sites")
    assert site["tags"]["source"] == SOURCE
