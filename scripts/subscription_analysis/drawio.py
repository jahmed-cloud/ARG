"""
Architecture diagrams as draw.io (diagrams.net) files - editable, one tab per diagram.

Two sources:
- the estate diagrams (tenant or subscription; resources, network, landing zone): the SVG the portal and the web app
  show, converted shape by shape, so boxes, text, icons and lines look the same and stay editable;
- a subscription report's "Architecture (as built)": regions > resource groups > services with Azure icons, as
  real containers (moving a resource group moves its services).

Icons are embedded, so the file opens offline in draw.io / diagrams.net, the VS Code extension or Confluence.
"""

from __future__ import annotations

import math
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Tuple

SVG_NS = "{http://www.w3.org/2000/svg}"
XLINK_HREF = "{http://www.w3.org/1999/xlink}href"
FONT = "Segoe UI"
INK, MUTED = "#1B2A3A", "#5F6B7A"
SMALL = 10.5
BASELINE = 0.41   # em from a centred line's middle to its baseline (Segoe UI, line-height 1.2)
MEDIA_TYPE = "application/vnd.jgraph.mxfile"


def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(str(value).replace("px", ""))
    except (TypeError, ValueError):
        return default


def _drawio_image(data_uri: str) -> str:
    """draw.io keeps embedded images as 'data:image/svg+xml,<base64>' - ';' separates its style keys."""
    return data_uri.replace(";base64,", ",", 1)


class Page:
    """One draw.io tab: cells in drawing order (later cells on top)."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.cells: List[ET.Element] = []
        self.width = self.height = 0.0
        self._next = 2

    def _id(self) -> str:
        self._next += 1
        return f"c{self._next}"

    def vertex(self, style: str, x: float, y: float, w: float, h: float, label: str = "", parent: str = "1",
               link: Optional[str] = None) -> str:
        cid = self._id()
        cell = ET.Element("mxCell", {"style": style, "vertex": "1", "parent": parent})
        ET.SubElement(cell, "mxGeometry", {"x": f"{x:.1f}", "y": f"{y:.1f}", "width": f"{w:.1f}",
                                           "height": f"{h:.1f}", "as": "geometry"})
        if link:   # a clickable shape is a UserObject around the cell
            outer = ET.Element("UserObject", {"id": cid, "label": label, "link": link})
            outer.append(cell)
            self.cells.append(outer)
        else:
            cell.set("id", cid)
            cell.set("value", label)
            self.cells.append(cell)
        if parent == "1":
            self.width, self.height = max(self.width, x + w), max(self.height, y + h)
        return cid

    def line(self, style: str, points: List[Tuple[float, float]]) -> None:
        if len(points) < 2:
            return
        cell = ET.Element("mxCell", {"id": self._id(), "style": style, "edge": "1", "parent": "1"})
        geometry = ET.SubElement(cell, "mxGeometry", {"relative": "1", "as": "geometry"})
        ET.SubElement(geometry, "mxPoint", {"x": f"{points[0][0]:.1f}", "y": f"{points[0][1]:.1f}",
                                            "as": "sourcePoint"})
        ET.SubElement(geometry, "mxPoint", {"x": f"{points[-1][0]:.1f}", "y": f"{points[-1][1]:.1f}",
                                            "as": "targetPoint"})
        if len(points) > 2:
            waypoints = ET.SubElement(geometry, "Array", {"as": "points"})
            for x, y in points[1:-1]:
                ET.SubElement(waypoints, "mxPoint", {"x": f"{x:.1f}", "y": f"{y:.1f}"})
        self.cells.append(cell)

    def element(self, index: int) -> ET.Element:
        diagram = ET.Element("diagram", {"id": f"arg-{index}", "name": self.name[:100]})
        model = ET.SubElement(diagram, "mxGraphModel", {
            "dx": "0", "dy": "0", "grid": "0", "gridSize": "10", "guides": "1", "tooltips": "1", "connect": "1",
            "arrows": "1", "fold": "1", "page": "1", "pageScale": "1", "pageWidth": f"{max(self.width, 850):.0f}",
            "pageHeight": f"{max(self.height, 1100):.0f}", "background": "#FFFFFF", "math": "0", "shadow": "0"})
        root = ET.SubElement(model, "root")
        ET.SubElement(root, "mxCell", {"id": "0"})
        ET.SubElement(root, "mxCell", {"id": "1", "parent": "0"})
        root.extend(self.cells)
        return diagram


def drawio_file(pages: Iterable[Page]) -> str:
    """The .drawio document: one tab per page (uncompressed XML, which every draw.io version reads)."""
    mxfile = ET.Element("mxfile", {"host": "ARG", "type": "device"})
    for i, page in enumerate(pages, 1):
        mxfile.append(page.element(i))
    return ET.tostring(mxfile, encoding="unicode")


# ---------------------------------------------------------------------------
# SVG (the estate diagrams) -> draw.io shapes
# ---------------------------------------------------------------------------

def _stroke_style(el: ET.Element) -> str:
    stroke = el.get("stroke") or "none"
    style = f"strokeColor={stroke};" if stroke != "none" else "strokeColor=none;"
    if el.get("stroke-width"):
        style += f"strokeWidth={_num(el.get('stroke-width'), 1):g};"
    dash = (el.get("stroke-dasharray") or "").replace(",", " ").strip()
    if dash:
        style += f"dashed=1;dashPattern={dash};"
    if el.get("opacity"):
        style += f"opacity={_num(el.get('opacity'), 1) * 100:.0f};"
    return style


def _path_points(d: str) -> Optional[List[Tuple[float, float]]]:
    """Points of an absolute M/L/H/V/C/Z path (curves sampled); None for anything else."""
    tokens = re.findall(r"[A-Za-z]|-?\d*\.?\d+(?:e-?\d+)?", d or "")
    points: List[Tuple[float, float]] = []
    x = y = 0.0
    i, command = 0, ""
    while i < len(tokens):
        if tokens[i].isalpha():
            command = tokens[i]
            i += 1
            if command in "Zz":
                if points:
                    points.append(points[0])
                continue
        try:
            if command in "ML":
                x, y = float(tokens[i]), float(tokens[i + 1])
                i += 2
            elif command == "H":
                x = float(tokens[i])
                i += 1
            elif command == "V":
                y = float(tokens[i])
                i += 1
            elif command == "C":
                c = [float(t) for t in tokens[i:i + 6]]
                i += 6
                x0, y0 = x, y
                for t in (0.2, 0.4, 0.6, 0.8):   # the curve as a few straight steps
                    s = 1 - t
                    points.append((s ** 3 * x0 + 3 * s * s * t * c[0] + 3 * s * t * t * c[2] + t ** 3 * c[4],
                                   s ** 3 * y0 + 3 * s * s * t * c[1] + 3 * s * t * t * c[3] + t ** 3 * c[5]))
                x, y = c[4], c[5]
            else:
                return None
        except (IndexError, ValueError):
            return None
        points.append((x, y))
    return points


def _text(page: Page, el: ET.Element, link: Optional[str]) -> None:
    classes = (el.get("class") or "").split()
    size = _num(el.get("font-size"), SMALL if "small" in classes else 16)
    colour = el.get("fill") or (MUTED if "muted" in classes else INK)
    bold = (el.get("font-weight") or "") in ("600", "700", "bold")
    parts, plain = [], ""
    if el.text:
        parts.append(_html(el.text))
        plain += el.text
    for span in el:
        if span.tag == f"{SVG_NS}tspan":
            text = span.text or ""
            styles = [f"color:{span.get('fill')}"] if span.get("fill") else []
            if span.get("font-weight") in ("600", "700", "bold"):
                styles.append("font-weight:bold")
            parts.append(f'<span style="{";".join(styles)}">{_html(text)}</span>' if styles else _html(text))
            plain += text
        if span.tail:
            parts.append(_html(span.tail))
            plain += span.tail
    if not plain.strip():
        return
    width = len(plain) * size * 0.56 + 4
    anchor = el.get("text-anchor") or "start"
    x = _num(el.get("x"))
    left = x - width / 2 if anchor == "middle" else x - width if anchor == "end" else x
    align = {"middle": "center", "end": "right"}.get(anchor, "left")
    style = (f"text;html=1;strokeColor=none;fillColor=none;align={align};verticalAlign=middle;spacing=0;"
             f"whiteSpace=nowrap;overflow=visible;fontFamily={FONT};fontSize={size:g};fontColor={colour};"
             + ("fontStyle=1;" if bold else ""))
    # SVG places text by its baseline; draw.io centres a 1.2-em line box, whose baseline sits 0.41 em below centre
    height = size * 1.3
    page.vertex(style, left, _num(el.get("y")) - BASELINE * size - height / 2, width, height, "".join(parts), link=link)


def _html(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def svg_page(name: str, svg: str) -> Page:
    """An estate diagram's SVG as a draw.io page: rect / circle / ellipse -> shapes, text -> labels, icons ->
    embedded images, line / path -> lines. Links to the portal are dropped (they only work inside it)."""
    page = Page(name)
    root = ET.fromstring(svg)
    symbols = {}
    for symbol in root.iter(f"{SVG_NS}symbol"):
        image = symbol.find(f"{SVG_NS}image")
        if image is not None:
            symbols[symbol.get("id")] = image.get("href") or image.get(XLINK_HREF) or ""

    def walk(el: ET.Element, link: Optional[str]) -> None:
        tag = el.tag.replace(SVG_NS, "")
        if tag in ("defs", "title", "style", "symbol"):
            return
        if tag == "a":
            href = el.get("href") or el.get(XLINK_HREF) or ""
            link = href if href.startswith(("https://", "http://")) else link
        elif tag == "rect" and el.get("width") != "100%":
            fill = el.get("fill") or "none"
            rx = _num(el.get("rx"))
            style = (f"rounded={1 if rx else 0};" + (f"absoluteArcSize=1;arcSize={rx * 2:g};" if rx else "")
                     + f"fillColor={fill};" + _stroke_style(el) + "html=1;")
            if el.get("fill-opacity"):
                style += f"fillOpacity={_num(el.get('fill-opacity'), 1) * 100:.0f};"
            page.vertex(style, _num(el.get("x")), _num(el.get("y")), _num(el.get("width")),
                        _num(el.get("height")), link=link)
        elif tag in ("circle", "ellipse"):
            rx = _num(el.get("r") or el.get("rx"))
            ry = _num(el.get("r") or el.get("ry"))
            page.vertex(f"ellipse;fillColor={el.get('fill') or 'none'};" + _stroke_style(el) + "html=1;",
                        _num(el.get("cx")) - rx, _num(el.get("cy")) - ry, rx * 2, ry * 2, link=link)
        elif tag == "text":
            _text(page, el, link)
            return
        elif tag == "use":
            data = symbols.get((el.get("href") or el.get(XLINK_HREF) or "").lstrip("#"))
            if data:
                page.vertex(f"shape=image;html=1;imageAspect=0;aspect=fixed;image={_drawio_image(data)};",
                            _num(el.get("x")), _num(el.get("y")), _num(el.get("width"), 18),
                            _num(el.get("height"), 18), link=link)
        elif tag == "image":
            data = el.get("href") or el.get(XLINK_HREF) or ""
            if data.startswith("data:"):
                page.vertex(f"shape=image;html=1;imageAspect=0;image={_drawio_image(data)};", _num(el.get("x")),
                            _num(el.get("y")), _num(el.get("width"), 18), _num(el.get("height"), 18), link=link)
        elif tag == "line":
            page.line("endArrow=none;html=1;rounded=0;" + _stroke_style(el),
                      [(_num(el.get("x1")), _num(el.get("y1"))), (_num(el.get("x2")), _num(el.get("y2")))])
        elif tag == "path":
            points = _path_points(el.get("d") or "")
            if points:
                page.line("endArrow=none;html=1;rounded=0;" + _stroke_style(el), points)
        for child in el:
            walk(child, link)

    walk(root, None)
    page.width = max(page.width, _num(root.get("width")))
    page.height = max(page.height, _num(root.get("height")))
    return page


def estate_pages(data: Dict[str, Any], policy: Optional[Dict[str, Any]] = None, mapping: Any = None,
                 convert: Any = None) -> List[Page]:
    """Every estate diagram: the tenant's resources and network, the landing zone, then each subscription's
    resources and network. convert(svg) -> svg lets the caller localise amounts first."""
    from scripts.subscription_analysis.network_diagram import architecture_svg

    def render(name: str, subscription: str, view: str, **extra: Any) -> Optional[Page]:
        try:
            svg = architecture_svg(data, subscription, view, None, **extra)
        except KeyError:
            return None
        return svg_page(name, convert(svg) if convert else svg)

    wanted = [("Tenant - resources", "", "resources", {}), ("Tenant - network", "", "network", {}),
              ("Landing zone", "", "landing", {"policy": policy, "mapping": mapping})]
    for s in sorted(data.get("subscriptions") or [], key=lambda s: (s.get("name") or s.get("id") or "").lower()):
        label = s.get("name") or s["id"]
        wanted += [(f"{label} - resources", s["id"].lower(), "resources", {}),
                   (f"{label} - network", s["id"].lower(), "network", {})]
    return [p for p in (render(n, sub, view, **extra) for n, sub, view, extra in wanted) if p]


# ---------------------------------------------------------------------------
# A subscription report's resources: regions > resource groups > services
# ---------------------------------------------------------------------------

NODE_W, NODE_H, ICON = 132.0, 96.0, 40.0
REGION_STYLE = ("swimlane;html=1;startSize=28;container=1;collapsible=0;fontStyle=1;fontSize=13;fontFamily=Segoe UI;"
                "fillColor=#F3F8FD;swimlaneFillColor=#FFFFFF;strokeColor=#0078D4;rounded=1;arcSize=4;")
GROUP_STYLE = ("rounded=1;absoluteArcSize=1;arcSize=10;container=1;collapsible=0;html=1;whiteSpace=wrap;"
               "fillColor=#F7F9FB;strokeColor=#C8D3DE;verticalAlign=top;align=left;spacingLeft=10;spacingTop=4;"
               "fontStyle=1;fontSize=12;fontFamily=Segoe UI;")


def resources_page(title: str, resources: List[Dict[str, Any]]) -> Page:
    """Regions (swimlanes) > resource groups (containers) > one icon per service with its count and names."""
    from scripts.subscription_analysis.diagram import _icon_data
    from scripts.subscription_analysis.diagram_icons import icon_for

    tree: Dict[str, Dict[str, Dict[Tuple[str, str], List[str]]]] = defaultdict(lambda: defaultdict(dict))
    for r in resources:
        rid = r.get("id") or ""
        rtype = (r.get("type") or "").lower()
        if rtype == "microsoft.eventgrid/systemtopics" or "/resourcegroups/" not in rid.lower():
            continue
        group = rid.split("/")[4]
        tree[(r.get("location") or "global").lower()][group].setdefault((rtype, (r.get("kind") or "").lower()),
                                                                         []).append(r.get("name") or "")
    page = Page(title)
    page.vertex(f"text;html=1;fontSize=18;fontStyle=1;fontFamily={FONT};fontColor={INK};align=left;"
                "verticalAlign=top;strokeColor=none;fillColor=none;", 20, 10, 900, 30, _html(title))
    y = 56.0
    for region in sorted(tree):
        groups = sorted(tree[region].items(), key=lambda kv: -sum(len(v) for v in kv[1].values()))
        boxes = []
        for group, services in groups:
            cols = min(4, len(services))
            rows = math.ceil(len(services) / cols)
            boxes.append((group, services, cols, cols * NODE_W + 20, rows * NODE_H + 40))
        rows_of: List[List[Any]] = [boxes[i:i + 3] for i in range(0, len(boxes), 3)]
        width = max(sum(b[3] for b in row) + 20 * (len(row) + 1) for row in rows_of)
        height = 28 + sum(max(b[4] for b in row) + 20 for row in rows_of) + 10
        lane = page.vertex(REGION_STYLE, 20, y, width, height, _html(region))
        gy = 48.0
        for row in rows_of:
            gx = 20.0
            for group, services, cols, w, h in row:
                box = page.vertex(GROUP_STYLE, gx, gy, w, h, _html(group), parent=lane)
                for i, ((rtype, kind), names) in enumerate(sorted(services.items())):
                    icon = icon_for(rtype, kind)
                    service = icon[1] if icon else rtype.split("/")[-1]
                    shown = ", ".join(n for n in names[:2] if n) + (f" +{len(names) - 2}" if len(names) > 2 else "")
                    label = (f"{_html(service)}{f' ×{len(names)}' if len(names) > 1 else ''}"
                             f"<br><font color=\"{MUTED}\" style=\"font-size:10px\">{_html(shown)}</font>")
                    nx = 10 + (i % cols) * NODE_W + (NODE_W - ICON) / 2
                    ny = 30 + (i // cols) * NODE_H
                    data = _icon_data(icon[0]) if icon else None
                    style = (f"shape=image;html=1;aspect=fixed;imageAspect=0;image={_drawio_image(data)};"
                             if data else f"rounded=1;html=1;fillColor=#E1E5EA;strokeColor=none;fontColor={MUTED};")
                    page.vertex(style + f"verticalLabelPosition=bottom;verticalAlign=top;labelWidth={NODE_W - 8:g};"
                                f"whiteSpace=wrap;fontSize=11;fontFamily={FONT};fontColor={INK};",
                                nx, ny, ICON, ICON, label, parent=box)
                gx += w + 20
            gy += max(b[4] for b in row) + 20
        y += height + 24
    if not tree:
        page.vertex("text;html=1;strokeColor=none;fillColor=none;align=left;", 20, 56, 400, 20,
                    "No resources in resource groups.")
    return page
