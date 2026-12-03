#!/usr/bin/env python3
"""Behavioral checks for the process model and both diagram outputs."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills/process-discovery-map/scripts/render_process.py"
spec = importlib.util.spec_from_file_location("renderer", SCRIPT)
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


def example(name="to-be"):
    return json.loads((ROOT / "examples/purchase-request" / (name + ".json")).read_text(encoding="utf-8"))


class RendererTest(unittest.TestCase):
    def test_examples_round_trip_graph_and_readable_svg(self):
        for name in ("as-is", "to-be"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as output:
                source = ROOT / "examples/purchase-request" / (name + ".json")
                result = subprocess.run([sys.executable, str(SCRIPT), str(source), "--out", output], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                model = example(name)
                graph = ET.parse(Path(output) / (name + ".drawio")).getroot()
                edges = [cell for cell in graph.iter("mxCell") if cell.get("edge") == "1"]
                got = {(e.get("source").removeprefix("node-"), e.get("target").removeprefix("node-"), e.get("value")) for e in edges}
                want = {(e["from"], e["to"], e.get("label", "")) for e in model["edges"]}
                self.assertEqual(got, want)
                shapes = {cell.get("id") for cell in graph.iter("mxCell")}
                self.assertTrue(all("node-" + n["id"] in shapes for n in model["nodes"]))
                svg = ET.parse(Path(output) / (name + ".svg")).getroot()
                self.assertEqual(svg.get("aria-label"), model["title"])
                self.assertEqual(sum(1 for _ in svg.iter("{http://www.w3.org/2000/svg}polyline")), len(model["edges"]))

    def test_invalid_branch_is_rejected(self):
        model = example()
        for edge in model["edges"]:
            if edge["from"] == "gate":
                edge.pop("label", None)
                break
        with self.assertRaisesRegex(ValueError, "развилке"):
            r.validate(model)

    def test_duplicate_position_and_dangling_edge_are_rejected(self):
        model = example()
        model["nodes"][1]["col"] = model["nodes"][0]["col"]
        with self.assertRaisesRegex(ValueError, "уже есть узел"):
            r.validate(model)
        model = example()
        model["edges"][0]["to"] = "missing"
        with self.assertRaisesRegex(ValueError, "неизвестный узел"):
            r.validate(model)

    def test_missing_path_to_end_is_rejected(self):
        model = example()
        model["nodes"].append({"id":"orphan", "type":"end", "lane":"owner", "col":10, "label":"Результат"})
        with self.assertRaisesRegex(ValueError, "Недостижимые"):
            r.validate(model)

    def test_labels_are_escaped_as_data(self):
        model = example()
        model["nodes"][1]["label"] = "Текст < & тест"
        lanes, nodes = r.validate(model)
        svg = ET.fromstring(r.render_svg(model, lanes, nodes, 2000, 800))
        xml = ET.fromstring(r.render_drawio(model, lanes, nodes, 2000, 800))
        texts = " ".join(svg.itertext())
        self.assertIn("Текст < & тест", texts)
        self.assertTrue(any(c.get("value") == "Текст < & тест" for c in xml.iter("mxCell")))

    def test_rejection_does_not_create_output(self):
        model = example()
        model["edges"][0]["to"] = "absent"
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "bad.json"
            source.write_text(json.dumps(model), encoding="utf-8")
            target = Path(temp) / "not-created"
            result = subprocess.run([sys.executable, str(SCRIPT), str(source), "--out", str(target)], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
