"""Draw the ATT&CK coverage matrix of the shipped rules as docs/coverage_matrix.svg."""

from collections import defaultdict
from pathlib import Path
from xml.sax.saxutils import escape

from chaukas_sarthi.detect.sigma_loader import RULES_DIR, TACTICS, load_rule_file

OUTPUT = Path(__file__).resolve().parents[1] / "docs" / "coverage_matrix.svg"

# Technique names from ATT&CK v18.
NAMES = {
    "T1003.001": "LSASS Memory",
    "T1021.002": "SMB Admin Shares",
    "T1047": "WMI",
    "T1053.005": "Scheduled Task",
    "T1055": "Process Injection",
    "T1059": "Script Interpreter",
    "T1059.001": "PowerShell",
    "T1070.001": "Clear Event Logs",
    "T1098": "Account Manipulation",
    "T1105": "Tool Transfer",
    "T1110": "Brute Force",
    "T1136.001": "Create Local Account",
    "T1204.002": "Malicious File",
    "T1218.005": "Mshta",
    "T1218.010": "Regsvr32",
    "T1218.011": "Rundll32",
    "T1490": "Inhibit Recovery",
    "T1543.003": "Windows Service",
    "T1546.015": "COM Hijacking",
    "T1547.001": "Run Keys",
    "T1562.001": "Disable Tools",
    "T1569.002": "Service Execution",
    "T1574.001": "DLL Hijacking",
}
# One hue, darker for more rules. The last step also stands for any higher count.
STEPS = ("#cce3fd", "#9dc8f7", "#6aabf1")
INK, MUTED, GRID, SURFACE = "#191919", "#666666", "#e3e3e3", "#ffffff"

MARGIN, LABEL_WIDTH, TOP = 24, 170, 92
CELL_WIDTH, CELL_HEIGHT, GAP, ROW_HEIGHT = 146, 40, 2, 48


def coverage() -> dict[str, dict[str, list[str]]]:
    """Tactic -> technique -> rule titles."""
    matrix: dict[str, dict[str, list[str]]] = {tactic: defaultdict(list) for tactic in TACTICS}
    for path in sorted(RULES_DIR.glob("*.yml")):
        for rule in load_rule_file(path):
            for tactic in rule.tactics:
                matrix[tactic][rule.techniques[0]].append(rule.title)
    return matrix


def _text(x: float, y: float, text: str, size: int, color: str = INK, extra: str = "") -> str:
    return f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}"{extra}>{escape(text)}</text>'


def _cell(x: float, y: float, technique: str, rules: list[str]) -> list[str]:
    color = STEPS[min(len(rules), len(STEPS)) - 1]
    noun = "rule" if len(rules) == 1 else "rules"
    tooltip = escape(f"{technique} {NAMES[technique]}: " + "; ".join(rules))
    return [
        f"<g><title>{tooltip}</title>",
        f'<rect x="{x}" y="{y}" width="{CELL_WIDTH}" height="{CELL_HEIGHT}" rx="4"'
        f' fill="{color}"/>',
        _text(x + 8, y + 17, NAMES[technique], 12, extra=' font-weight="600"'),
        _text(x + 8, y + 32, f"{technique} · {len(rules)} {noun}", 11),
        "</g>",
    ]


def render(matrix: dict[str, dict[str, list[str]]]) -> str:
    techniques = {technique for row in matrix.values() for technique in row}
    rules = {title for row in matrix.values() for titles in row.values() for title in titles}
    covered = sum(bool(row) for row in matrix.values())
    columns = max(len(row) for row in matrix.values())
    width = MARGIN * 2 + LABEL_WIDTH + columns * (CELL_WIDTH + GAP)
    height = TOP + len(matrix) * ROW_HEIGHT + MARGIN + 20
    summary = (
        f"{len(rules)} rules, {len(techniques)} techniques, "
        f"{covered} of {len(matrix)} tactics (ATT&CK v18)"
    )
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}"'
        f' height="{height}" font-family="system-ui, Segoe UI, Arial, sans-serif" role="img"'
        f' aria-label="{escape(f"ATT&CK coverage: {summary}")}">',
        f'<rect width="{width}" height="{height}" fill="{SURFACE}"/>',
        _text(MARGIN, 36, "ATT&CK coverage of the detection rules", 18, extra=' font-weight="600"'),
        _text(MARGIN, 58, summary, 13, MUTED),
    ]
    legend = width - MARGIN - 230
    parts.append(_text(legend, 58, "Rules per technique", 12, MUTED))
    for index, color in enumerate(STEPS):
        x = legend + 122 + index * 38
        label = f"{index + 1}+" if index == len(STEPS) - 1 else str(index + 1)
        parts.append(f'<rect x="{x}" y="47" width="14" height="14" rx="3" fill="{color}"/>')
        parts.append(_text(x + 18, 58, label, 12, MUTED))

    for row, (tactic, cells) in enumerate(matrix.items()):
        y = TOP + row * ROW_HEIGHT
        parts.append(
            f'<line x1="{MARGIN}" x2="{width - MARGIN}" y1="{y - 4}" y2="{y - 4}" stroke="{GRID}"/>'
        )
        name = tactic.replace("-", " ").title().replace(" And ", " and ")
        parts.append(_text(MARGIN, y + 25, name, 13, INK if cells else MUTED))
        if not cells:
            parts.append(_text(MARGIN + LABEL_WIDTH, y + 25, "No rules", 12, MUTED))
        for column, (technique, titles) in enumerate(sorted(cells.items())):
            x = MARGIN + LABEL_WIDTH + column * (CELL_WIDTH + GAP)
            parts += _cell(x, y, technique, titles)
    note = "Colour shows how many rules exist, not how well they detect. Techniques can repeat."
    parts.append(_text(MARGIN, height - 18, note, 12, MUTED))
    return "\n".join([*parts, "</svg>", ""])


def main() -> int:
    OUTPUT.write_text(render(coverage()), encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
