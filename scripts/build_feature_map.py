"""Sync the offline comparison from the Markdown table and GateAegis icon."""

import argparse
import base64
import json
import re
from pathlib import Path

DOCS = Path(__file__).resolve().parents[1] / "docs"
ICON = DOCS.parent / "assets" / "gateaegis.png"
SOURCE = DOCS / "feature-map_ja.md"
OUTPUT = SOURCE.with_suffix(".html")
BEGIN = '<script id="matrix" type="application/json">'
END = "</script>"


def dataset(text):
    entries = re.findall(r"^\[([\w-]+)\]: (https://\S+)$", text, re.M)
    refs = dict(entries)
    if len({key.lower() for key, _ in entries}) != len(entries):
        raise ValueError("Duplicate Markdown reference")
    areas, products, rows = {}, [], {}
    area = None

    def ref(key):
        if key not in refs:
            raise ValueError(f"Missing reference [{key}]")
        return key

    def status(cell):
        if cell == "×":
            return None
        match = re.fullmatch(r"\[([○×])\]\[([\w-]+)\]", cell)
        if not match:
            raise ValueError(f"Invalid cell {cell}")
        mark, key = match.groups()
        return ("-" if mark == "×" else "") + ref(key)

    for line in text.splitlines():
        heading = re.fullmatch(r"## ([A-Z0-9]+)\s+(.+)", line)
        if heading:
            area, title = heading.groups()
            areas[area] = title
        if not line.startswith("| "):
            continue
        cols = [cell.strip() for cell in line.strip("|").split("|")]
        product = re.fullmatch(r"\[(.+?)\]\[([\w-]+)\]", cols[0])
        if product and len(cols) == 3:
            products.append([product[1], cols[1], ref(product[2]), cols[2]])
        elif cols[0] == "ID":
            if len(cols) != len(products) + 3 or not all(
                col in product[0].split() for product, col in zip(products, cols[2:-1])
            ):
                raise ValueError("Unexpected product order")
        elif area:
            key = cols[0]
            if key in rows or not re.fullmatch(area + r"-\d+", key) or len(cols) != len(products) + 3:
                raise ValueError(f"Check row {key} under {area}")
            cells = [status(c) for c in cols[2:-1]]
            if not all((cols[1], cols[-1])) or not any(c and not c.startswith("-") for c in cells):
                raise ValueError(f"Incomplete comparison for {key}")
            rows[key] = [cols[1], cells, cols[-1]]
    if len(products) < 2 or products[0][0] != "GateAegis" or not rows or not areas:
        raise ValueError("No complete comparison table found")
    date = re.search(r"\d{4}-\d\d-\d\d", text)[0]
    if f"と {len(products) - 1} 製品を、**{len(areas)} 分野・{len(rows)} 項目**" not in text:
        raise ValueError("Update the Markdown overview counts")
    for tag, title in areas.items():
        count = sum(key.startswith(tag + "-") for key in rows)
        if not count or f"| [{title}](#{tag.lower()}) | {count} |" not in text:
            raise ValueError(f"Update the Markdown index for {tag}")
    return dict(date=date, areas=areas, products=products, rows=rows, refs=refs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check without writing")
    args = parser.parse_args()
    data = dataset(SOURCE.read_text(encoding="utf-8"))
    data["icon"] = "data:image/png;base64," + base64.b64encode(ICON.read_bytes()).decode("ascii")
    old = OUTPUT.read_text(encoding="utf-8")
    # Keep the UI and its embedded, offline dataset in a single downloadable file.
    before, after = old.split(BEGIN)
    _, tail = after.split(END, 1)
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("<", r"\u003c")
    new = before + BEGIN + payload + END + tail
    if new != old:
        if args.check:
            raise SystemExit("Out of date. Run python scripts/build_feature_map.py")
        OUTPUT.write_text(new, encoding="utf-8", newline="\n")
    print(f"{len(data['areas'])} sections, {len(data['rows'])} rows, {len(data['refs'])} links")


if __name__ == "__main__":
    main()
