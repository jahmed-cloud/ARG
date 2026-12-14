"""Architecture diagrams as draw.io files: the estate SVGs converted shape by shape, the report's as-built diagram with
real containers, and the routes / files that offer them."""
import xml.etree.ElementTree as ET

from test_architecture import _docker_client, _snapshot, estate

from scripts.subscription_analysis import drawio

SVG = ('<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="400" height="300">'
       '<defs><symbol id="ic-vm" viewBox="0 0 18 18"><image href="data:image/svg+xml;base64,PHN2Zy8+" '
       'width="18" height="18"/></symbol></defs><title>t</title>'
       '<rect width="100%" height="100%" fill="#FFFFFF"/>'
       '<a href="/architecture?subscription=x"><rect x="10" y="20" width="100" height="40" rx="6" fill="#F3F8FD" '
       'stroke="#0078D4" stroke-dasharray="5,4"/></a>'
       '<a href="https://portal.azure.com/x"><text x="60" y="50" font-size="12" font-weight="700" '
       'text-anchor="middle">vm-1 <tspan fill="#C50F1F">open</tspan></text></a>'
       '<text x="10" y="90" class="muted small">a &amp; b &lt;c&gt;</text>'
       '<use href="#ic-vm" x="12" y="22" width="18" height="18"/>'
       '<line x1="0" y1="0" x2="50" y2="0" stroke="#C8D3DE"/>'
       '<path d="M10,10 H40 V60 C70,60 80,80 90,90 Z" fill="none" stroke="#107C10" opacity="0.5"/>'
       '<circle cx="200" cy="200" r="5" fill="#107C10"/></svg>')


def _cells(xml_text):
    root = ET.fromstring(xml_text)
    return root, [c for c in root.iter("mxCell") if c.get("id") not in ("0", "1")]


def test_svg_shapes_become_editable_draw_io_cells():
    page = drawio.svg_page("Test", SVG)
    root, cells = _cells(drawio.drawio_file([page]))
    assert root.tag == "mxfile" and root.find("diagram").get("name") == "Test"
    styles = [c.get("style") for c in cells]
    assert not any("width=\"100%\"" in s for s in styles)                       # the background is not a shape
    box = next(s for s in styles if s.startswith("rounded=1"))
    assert "arcSize=12" in box and "dashed=1;dashPattern=5 4" in box and "strokeColor=#0078D4" in box
    icon = next(s for s in styles if "shape=image" in s)
    assert "image=data:image/svg+xml,PHN2Zy8+" in icon and ";base64" not in icon   # ';' would break the style
    edges = [c for c in cells if c.get("edge")]
    assert len(edges) == 2 and len(edges[1].findall(".//Array/mxPoint")) >= 5       # the curve as steps
    assert any(s.startswith("ellipse") for s in styles)
    links = list(root.iter("UserObject"))
    assert [u.get("link") for u in links] == ["https://portal.azure.com/x"]         # portal-relative links dropped
    assert "vm-1" in links[0].get("label") and "color:#C50F1F" in links[0].get("label")
    muted = next(c for c in cells if "a &amp; b &lt;c&gt;" in (c.get("value") or ""))
    assert "fontColor=#5F6B7A" in muted.get("style") and "fontSize=10.5" in muted.get("style")


def test_path_points_reads_the_commands_the_diagrams_use():
    assert drawio._path_points("M0,0 H10 V20 Z") == [(0, 0), (10, 0), (10, 20), (0, 0)]
    assert drawio._path_points("M0,0 A5,5 0 0 1 10,10") is None


def test_every_estate_diagram_is_a_tab_and_names_are_text():
    text = drawio.drawio_file(drawio.estate_pages(estate()))
    root, cells = _cells(text)
    names = [d.get("name") for d in root.findall("diagram")]
    assert names[:3] == ["Tenant - resources", "Tenant - network", "Landing zone"]
    assert "corp-app-<script>-dev - resources" in names and "corp-app-<script>-dev - network" in names
    assert "<script>" not in text                       # escaped in the XML; draw.io shows it as text
    assert len(cells) > 20


def test_report_diagram_nests_services_in_groups_in_regions():
    resources = [
        {"id": "/subscriptions/s/resourceGroups/rg-app/providers/Microsoft.Storage/storageAccounts/st1",
         "name": "st1", "type": "microsoft.storage/storageaccounts", "location": "westeurope"},
        {"id": "/subscriptions/s/resourceGroups/rg-app/providers/Microsoft.Storage/storageAccounts/st2",
         "name": "st2", "type": "microsoft.storage/storageaccounts", "location": "westeurope"},
        {"id": "/subscriptions/s/resourceGroups/rg-app/providers/Microsoft.Contoso/widgets/w1",
         "name": "w1", "type": "microsoft.contoso/widgets", "location": "westeurope"},
        {"id": "/subscriptions/s/resourceGroups/rg-app/providers/Microsoft.EventGrid/systemTopics/t1",
         "name": "t1", "type": "microsoft.eventgrid/systemtopics", "location": "westeurope"}]
    root, cells = _cells(drawio.drawio_file([drawio.resources_page("sub - as built", resources)]))
    by_id = {c.get("id"): c for c in cells}
    lane = next(c for c in cells if (c.get("style") or "").startswith("swimlane"))
    group = next(c for c in cells if c.get("value") == "rg-app")
    assert lane.get("value") == "westeurope" and lane.get("parent") == "1" and group.get("parent") == lane.get("id")
    services = [c for c in cells if c.get("parent") == group.get("id")]
    assert len(services) == 2                                              # system topics left out
    storage = next(c for c in services if "×2" in c.get("value"))
    assert "shape=image" in storage.get("style") and "st1, st2" in storage.get("value")
    assert "shape=image" not in next(c for c in services if c is not storage).get("style")   # no icon: a plain tile
    assert all(by_id.get(c.get("parent")) is not None or c.get("parent") == "1" for c in cells)


def test_report_folder_has_the_as_built_diagram(tmp_path):
    from test_subscription_report import _analysis

    from scripts.subscription_analysis.report import write_report

    write_report(_analysis(), tmp_path)
    root, cells = _cells((tmp_path / "architecture.drawio").read_text(encoding="utf-8"))
    assert root.find("diagram").get("name") == "sub-demo - as built" and cells
    assert "(architecture.drawio)" in (tmp_path / "appendix.md").read_text(encoding="utf-8")


def test_docker_route_downloads_every_diagram_for_admins_only():
    client = _docker_client(_snapshot(estate()))
    response = client.get("/estate/architecture.drawio")
    assert response.status_code == 200 and response.headers["content-type"].startswith(drawio.MEDIA_TYPE)
    assert 'filename="arg-architecture-2026-10-06.drawio"' in response.headers["content-disposition"]
    names = [d.get("name") for d in ET.fromstring(response.text).findall("diagram")]
    assert len(names) == 3 + 2 * len(estate()["subscriptions"])
    assert _docker_client(_snapshot(estate()), role="viewer").get("/estate/architecture.drawio").status_code == 403
    assert _docker_client(None).get("/estate/architecture.drawio").status_code == 404
