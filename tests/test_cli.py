import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from beaconhunt.cli import main
from beaconhunt.generate import generate, render_csv


def run_cli(argv, stdin_text=None):
    stdout, stderr = io.StringIO(), io.StringIO()
    stdin = io.StringIO(stdin_text) if stdin_text is not None else None
    with redirect_stdout(stdout), redirect_stderr(stderr):
        if stdin is not None:
            with mock.patch("sys.stdin", stdin):
                code = main(argv)
        else:
            code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class TestCliAnalyze(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        records, _ = generate("mixed", seed=42, hours=6)
        cls.csv_text = render_csv(records)

    def test_analyze_stdin_text(self):
        code, out, _ = run_cli(["analyze", "-"], self.csv_text)
        self.assertEqual(code, 0)
        self.assertIn("beaconhunt report", out)
        self.assertIn("185.220.101.4", out)
        self.assertIn("likely beacon", out)

    def test_analyze_json(self):
        code, out, _ = run_cli(["analyze", "-", "--json"],
                               self.csv_text)
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["meta"]["format"], "csv")
        self.assertTrue(payload["flows"])
        top = payload["flows"][0]
        for key in ("src", "dst", "port", "score", "verdict",
                    "components", "evidence", "interval_cv",
                    "phase_coherence", "jitter_estimate"):
            self.assertIn(key, top)

    def test_min_score_and_top_filters(self):
        code, out, _ = run_cli(
            ["analyze", "-", "--json", "--min-score", "55"],
            self.csv_text)
        payload = json.loads(out)
        self.assertTrue(all(flow["score"] >= 55
                            for flow in payload["flows"]))
        code, out, _ = run_cli(
            ["analyze", "-", "--json", "--top", "1"], self.csv_text)
        self.assertEqual(len(json.loads(out)["flows"]), 1)

    def test_fail_on_exit_code(self):
        code, _, _ = run_cli(["analyze", "-", "--fail-on", "75"],
                             self.csv_text)
        self.assertEqual(code, 1)
        records, _ = generate("clean", seed=8, hours=6)
        code, _, _ = run_cli(["analyze", "-", "--fail-on", "75"],
                             render_csv(records))
        self.assertEqual(code, 0)

    def test_missing_file_friendly_error(self):
        code, _, err = run_cli(["analyze", "/nonexistent/flows.csv"])
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err)
        self.assertNotIn("Traceback", err)

    def test_garbage_input_friendly_error(self):
        code, _, err = run_cli(["analyze", "-"], "hello world\n")
        self.assertEqual(code, 1)
        self.assertIn("beaconhunt:", err)
        self.assertNotIn("Traceback", err)

    def test_analyze_file_path(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".csv", delete=False) as handle:
            handle.write(self.csv_text)
            path = handle.name
        try:
            code, out, _ = run_cli(["analyze", path, "--top", "2"])
            self.assertEqual(code, 0)
            self.assertIn("flows scored", out)
        finally:
            os.unlink(path)


class TestCliGen(unittest.TestCase):
    def test_gen_stdout_csv(self):
        code, out, err = run_cli(["gen", "--kind", "fixed",
                                  "--hours", "1"])
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("timestamp,src,dst,port,bytes"))
        self.assertIn("generated", err)

    def test_gen_json_shortcut(self):
        code, out, _ = run_cli(["gen", "--kind", "clean",
                                "--hours", "1", "--json"])
        self.assertEqual(code, 0)
        first = json.loads(out.splitlines()[0])
        self.assertIn("timestamp", first)

    def test_gen_zeek_pipes_into_analyze(self):
        code, dataset, _ = run_cli(["gen", "--format", "zeek"])
        self.assertEqual(code, 0)
        code, out, _ = run_cli(["analyze", "-", "--json"], dataset)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["meta"]["format"], "zeek")

    def test_gen_out_and_labels_files(self):
        with tempfile.TemporaryDirectory() as directory:
            dataset_path = os.path.join(directory, "dataset.csv")
            labels_path = os.path.join(directory, "labels.json")
            code, _, _ = run_cli(["gen", "--out", dataset_path,
                                  "--labels", labels_path])
            self.assertEqual(code, 0)
            with open(labels_path) as handle:
                labels = json.load(handle)
            self.assertTrue(any("beacon" in item["label"]
                                for item in labels))
            code, out, _ = run_cli(["analyze", dataset_path,
                                    "--json"])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out)["flows"])


class TestCliMeta(unittest.TestCase):
    def test_no_command_is_usage_error(self):
        code, _, err = run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("usage:", err)

    def test_version(self):
        with self.assertRaises(SystemExit) as caught:
            with redirect_stdout(io.StringIO()) as out:
                main(["--version"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("beaconhunt", out.getvalue())

    def test_bad_flag_value_is_usage_error(self):
        with self.assertRaises(SystemExit) as caught:
            with redirect_stderr(io.StringIO()):
                main(["analyze", "-", "--min-events", "1"])
        self.assertEqual(caught.exception.code, 2)

    def test_help_has_examples(self):
        with self.assertRaises(SystemExit):
            with redirect_stdout(io.StringIO()) as out:
                main(["--help"])
        self.assertIn("examples:", out.getvalue())
        self.assertIn("beaconhunt analyze", out.getvalue())


if __name__ == "__main__":
    unittest.main()
