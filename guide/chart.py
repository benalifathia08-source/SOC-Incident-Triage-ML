"""Draw docs/official-test.svg from the saved result.   python guide/chart.py"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODEL, RULE, INK, SOFT, GRID = "#257de0", "#f47230", "#191919", "#666666", "#e4e4e4"


def bar(x, y, width, height, color):   # square at the baseline, round at the end
    r = 4
    return f'<path d="M{x} {y}h{width - r:.1f}a{r} {r} 0 0 1 {r} {r}v{height - 2 * r}a{r} {r} 0 0 1 -{r} {r}h-{width - r:.1f}z" fill="{color}"/>'


def main():
    d = json.loads((ROOT / "results/guide/official_test.json").read_text(encoding="utf-8"))
    g = d["groups"]
    rows = [("All incidents", "100%", d["simple rule"]["macro_f1"], d["model"]["macro_f1"])]
    rows += [(title, f"{g[key]['share']:.0%}", g[key]["simple rule"], g[key]["model"]) for title, key in
             (("Clear history", "clear history"), ("Mixed or short history", "mixed or short history"), ("No history", "no history"))]
    left, wide, top, step = 210, 460, 92, 62
    text = lambda x, y, s, size=13, color=INK, more="": f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" {more}>{s}</text>'
    out = [text(20, 30, "The model helps most where past labels cannot answer", 17, INK, 'font-weight="600"'),
           text(20, 51, f"Macro F1 on the official GUIDE test, {d['scored']:,} incidents, 1 = perfect", 13, SOFT)]
    for i, (name, color) in enumerate((("Model", MODEL), ("Simple rule: copy the usual past label", RULE))):
        x = left + i * 80
        out += [f'<rect x="{x}" y="64" width="11" height="11" rx="2" fill="{color}"/>', text(x + 17, 74, name, 12, SOFT)]
    bottom = top + step * len(rows)
    for v in (0, 0.25, 0.5, 0.75, 1):
        x = left + v * wide
        out += [f'<path d="M{x} {top - 4}V{bottom - 8}" stroke="{GRID if v else SOFT}"/>', text(x, bottom + 8, f"{v:g}", 12, SOFT, 'text-anchor="middle"')]
    for i, (title, share, rule, model) in enumerate(rows):
        y = top + i * step + 4
        out += [text(left - 12, y + 18, title, 13, INK, 'text-anchor="end"'), text(left - 12, y + 34, f"{share} of incidents", 11, SOFT, 'text-anchor="end"')]
        for k, (value, color) in enumerate(((model, MODEL), (rule, RULE))):
            out += [bar(left, y + k * 21, value * wide, 19, color), text(left + value * wide + 7, y + k * 21 + 14, f"{value:.2f}", 12)]
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 730 {bottom + 24}" width="730" role="img" aria-label="Macro F1 of the model and of the simple rule, per group" font-family="Segoe UI, Helvetica, Arial, sans-serif"><rect width="100%" height="100%" fill="#ffffff"/>' + "".join(out) + "</svg>\n"
    (ROOT / "docs/official-test.svg").write_text(svg, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
