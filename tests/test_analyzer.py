# test_analyzer.py
"""Offline regression tests. No HTTP calls or production cache writes."""

import argparse
import json
import sys
import time
import unittest
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from openpyxl import Workbook, load_workbook
from requests import Response

from analyzer import cli, pipeline
from analyzer.analysis import ExploitData, SourceData
from analyzer.batches import MetadataBatch
from analyzer.cache import SqliteCache
from analyzer.circl import CirclResult, _circl_extract_all
from analyzer.config import Config, Secrets, SourceFlags
from analyzer.detail import HEADERS
from analyzer.files import batch_size, output_paths
from analyzer.inputs import extract_cves
from analyzer.msrc import MsrcResult
from analyzer.nvd import NvdResult
from analyzer.osv import OsvResult
from analyzer.summary import SHORT_HEADERS, cvss3, presence
from analyzer.traffic import Traffic, retry_delay

A = "CVE-2023-20892"
B = "CVE-2023-21000"


def response(payload, status=200, **headers):
    r = Response()
    r.status_code = status
    r._content = json.dumps(payload).encode()
    r.headers.update(headers)
    return r


def record(cid, score=9.8):
    return {
        "cve": {
            "id": cid,
            "published": "2023-06-22T01:02:03.000",
            "metrics": {
                "cvssMetricV31": [{"cvssData": {"version": "3.1", "baseScore": score}}]
            },
        }
    }


def source(path, rows):
    w = Workbook()
    w.active.title = "Details"
    w.active.append(["CVE ID", "Host", "Vendor", "Severity", "Application name"])
    for row in rows:
        w.active.append(row)
    w.save(path)
    w.close()


class AnalyzerTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(TemporaryDirectory()))
        for key in (
            "PROGRESS_DB",
            "MSRC_CACHE_DB",
            "NVD_CACHE_DB",
            "OSV_CACHE_DB",
            "CIRCL_CACHE_DB",
        ):
            stack.enter_context(patch.object(pipeline, key, str(self.root / key)))
        stack.enter_context(
            patch(
                "requests.Session.request",
                side_effect=AssertionError("unexpected network"),
            )
        )
        stack.enter_context(patch("rich.console.Console.print"))
        stack.enter_context(patch("analyzer.pipeline.Live"))
        self.inputs = self.root / "reports"
        self.inputs.mkdir()
        (self.inputs / "sub").mkdir()
        source(
            self.inputs / "one.xlsx",
            [(A, "z", "Example", "High", "App"), (A, "z", "Example", "Low", "App")],
        )
        source(
            self.inputs / "sub" / "two.xlsx",
            [
                (A.lower(), "a", "Example", "Critical", "App"),
                (B, "b", "Microsoft", "High", "Office"),
            ],
        )
        self.cfg = Config(
            str(self.inputs),
            mode="all",
            disabled_sources={"MSRC"},
            flags=SourceFlags(osv=False, circl=False, cisa=False, exploit_check=False),
        )
        self.output = self.root / "reports_all.xlsx"
        self.short = self.root / "reports_all_summary.xlsx"

    def read_rows(self, path):
        w = load_workbook(path)
        try:
            return list(w.active.values)
        finally:
            w.close()

    def test_vendor_aliases_in_excel(self):
        path = self.root / "mixed.xlsx"
        w = Workbook()
        w.active.append(
            [
                "CVE ID",
                "CVE",
                "Vendor name",
                "Vendor",
                "Device name",
                "Device",
                "Severity level",
                "Severity",
            ]
        )
        w.active.append(
            [
                A,
                A,
                "Microsoft Corporation",
                "123",
                "win-host",
                "device-id",
                "High",
                "Low",
            ]
        )
        w.active.append([None, B, "   ", "Example", None, "app-host", None, "Critical"])
        w.active.append([A, B, None, None, "other", None, "High", None])
        w.save(path)
        w.close()
        self.cfg.input_file = str(path)
        self.cfg.disabled_sources.add("NVD")
        for mode, expected in [
            ("microsoft", {A: "win-host"}),
            ("third-party", {A: "other", B: "app-host, other"}),
            ("all", {A: "other, win-host", B: "app-host, other"}),
        ]:
            self.cfg.mode = mode
            stats, _ = pipeline.run_pipeline(self.cfg)
            self.assertEqual(stats["errors"], 0)
            for book in [self.cfg.output_file, self.cfg.summary_file]:
                rows = self.read_rows(book)[1:]
                self.assertEqual({r[1]: r[0] for r in rows}, expected)
                self.assertEqual(len(rows), len(expected))

    def test_duplicate_headers_and_mixed_folder(self):
        w = Workbook()
        w.active.append(["CVE ID", "Vendor", "Vendor", "Device", "Device", "Severity"])
        w.active.append([A, None, "Microsoft Corporation", None, "extra", "High"])
        w.save(self.inputs / "duplicate.xlsx")
        w.close()
        self.cfg.mode = "microsoft"
        self.cfg.disabled_sources.add("NVD")
        pipeline.run_pipeline(self.cfg)
        rows = self.read_rows(self.cfg.summary_file)[1:]
        self.assertEqual({r[1]: r[0] for r in rows}, {A: "extra", B: "b"})

    def test_header_normalization_by_position(self):
        import pandas as pd

        from analyzer.inputs import _canonicalize_columns

        frame = pd.DataFrame(
            [[None, "Microsoft", "x", A, B, "a", "b"]],
            columns=["Vendor", "Vendor", " Вендор ", "CVE", "CVE ID", "Device", "Узел"],
        )
        out = _canonicalize_columns(frame)
        self.assertTrue(out.columns.is_unique)
        self.assertEqual(out.loc[0, "Vendor"], "Microsoft")
        self.assertEqual(set(extract_cves(out.loc[0, "CVE"])), {A, B})
        self.assertEqual(out.loc[0, "Device"], "a")

    def test_vulners_402_healthcheck(self):
        from unittest.mock import Mock

        from analyzer.health import _hc_vulners

        session = Mock()
        session.request.return_value = response({}, 402)
        self.cfg.secrets = Secrets(vulners_api_key="test")
        probe = _hc_vulners(session, self.cfg)
        self.assertFalse(probe.ok)
        self.assertIn("402", probe.detail)
        self.assertIn("баланс", probe.detail)
        session.request.assert_called_once()

    def test_vulners_402_during_analysis(self):
        self.cfg.batch_size = 1
        self.cfg.secrets = Secrets(vulners_api_key="test")
        self.cfg.disabled_sources.add("NVD")
        with (
            patch("analyzer.batches.http_post", return_value=response({}, 402)) as post,
            self.assertLogs("EXPLOIT", level="WARNING"),
        ):
            stats, _ = pipeline.run_pipeline(self.cfg)
        self.assertEqual(stats["errors"], 0)
        self.assertIn("Vulners", self.cfg.disabled_sources)
        post.assert_called_once()
        for book in (self.output, self.short):
            self.assertEqual(len(self.read_rows(book)), 3)

    def test_no_vulners_flag(self):
        with (
            patch.object(
                sys, "argv", ["cve_analyzer.py", "--no-vulners", "--diagnose"]
            ),
            patch.object(cli, "run_diagnostics") as diag,
            patch.object(cli.traffic, "report"),
            patch.object(cli, "setup_logging"),
        ):
            cli.main()
        diag.assert_called_once_with(insecure=False, skip_vulners=True)

    def test_interactive(self):
        with (
            patch.object(sys, "argv", ["cve_analyzer.py"]),
            patch("builtins.input", side_effect=[f'"{self.inputs}"', "3", "1", "да"]),
            patch.object(cli, "PROGRESS_DB", str(self.inputs)),
            patch.object(cli, "setup_logging"),
            patch.object(cli, "run_healthcheck"),
            patch.object(cli, "_load_secret", return_value=None),
            patch.object(cli, "run_pipeline", return_value=({"errors": 0}, [])) as run,
            patch.object(cli, "print_final_report"),
            patch.object(cli.traffic, "report"),
        ):
            cli.main()
        config = run.call_args.args[0]
        self.assertEqual(config.mode, "all")
        self.assertTrue(config.resume)
        self.assertEqual(config.profile, "fast")
        self.assertEqual(config.output_file, str(self.output))
        self.assertEqual(config.summary_file, str(self.short))

    def test_cli_and_diagnose(self):
        for args in (
            ["--diagnose"],
            [
                "--input",
                "src",
                "--output",
                "f.xlsx",
                "--mode",
                "all",
                "--no-resume",
                "--secure",
                "--no-osv",
                "--no-msrc-legacy",
                "--no-circl",
                "--min-cvss3",
                "--force-all",
            ],
        ):
            with patch.object(sys, "argv", ["tool", *args]):
                parsed = cli.parse_args()
            self.assertEqual(parsed.diagnose, args == ["--diagnose"])

    def test_two_books(self):
        data = response({"vulnerabilities": [record(B, 4.0), record(A)]})
        with patch("analyzer.batches.http_get", return_value=data) as get:
            stats, _ = pipeline.run_pipeline(self.cfg)
        self.assertEqual(stats["errors"], 0)
        self.assertEqual(get.call_count, 1)
        self.assertIn("cveIds=" + A + "," + B, get.call_args.args[1])
        full = self.read_rows(self.output)
        short = self.read_rows(self.short)
        self.assertEqual(full[0], tuple(HEADERS))
        self.assertEqual(len(full[0]), 41)
        self.assertEqual(short[0], SHORT_HEADERS)
        self.assertEqual(len(short), 3)
        self.assertEqual(
            short[1][:7],
            (
                "a, z",
                A,
                datetime(2023, 6, 22),
                9.8,
                "Critical",
                "Critical",
                "Не проверено",
            ),
        )
        self.assertIsInstance(short[1][7], datetime)
        self.assertEqual(short[1][8:], (None, "App"))
        self.assertEqual(short[2][8:], (None, "Office"))
        w = load_workbook(self.short)
        self.assertTrue(all(cell.fill.patternType is None for row in w.active for cell in row))
        w.close()
        self.assertEqual(short[2][3], 4)
        w = load_workbook(self.output)
        self.assertEqual(w.sheetnames, ["CVE Report", "ПО-Хосты"])
        self.assertEqual(w.active["O2"].fill.patternType, "solid")
        w.close()

    def test_interruption_and_resume(self):
        # Simulate Ctrl+C in the console after the first event.
        from queue import SimpleQueue
        class InterruptQueue(SimpleQueue):
            interrupted = False
            def get(self, *args, **kwargs):
                if self.interrupted:
                    raise KeyboardInterrupt
                self.interrupted = True
                return super().get(*args, **kwargs)

        with (
            patch("analyzer.batches.http_get",
                  return_value=response({"vulnerabilities": [record(A), record(B)]})),
            patch.object(pipeline, "SimpleQueue", InterruptQueue),
        ):
            stats, _ = pipeline.run_pipeline(self.cfg)
        self.assertTrue(stats["interrupted"])
        self.assertEqual(len(self.read_rows(self.short)), 3)
        self.cfg.resume = True
        with patch("analyzer.batches.http_get",
                   return_value=response({"vulnerabilities": [record(A), record(B)]})):
            stats, _ = pipeline.run_pipeline(self.cfg)
        self.assertEqual(stats["critical"], 2)
        for path in (self.output, self.short):
            self.assertEqual([r[1] for r in self.read_rows(path)[1:]], [A, B])
        self.assertGreaterEqual(stats["source_progress"]["NVD"]["restored"], 0)

    def test_filters_and_new_host_after_resume(self):
        self.cfg.disabled_sources.add("NVD")
        for mode, expected in [("third-party", A), ("microsoft", B)]:
            self.cfg.mode = mode
            pipeline.run_pipeline(self.cfg)
            self.assertEqual(
                [r[1] for r in self.read_rows(self.cfg.output_file)[1:]], [expected]
            )
        self.cfg.resume = True
        source(self.inputs / "three.xlsx", [(B, "d", "Microsoft", "Low", "Office")])
        pipeline.run_pipeline(self.cfg)
        self.assertEqual(self.read_rows(self.cfg.summary_file)[1][0], "b, d")

    def test_fast_profile_concurrent_with_live_excel(self):
        import threading
        from analyzer import workers
        from analyzer.summary import write_summary

        self.cfg.profile = "fast"
        self.cfg.flags = SourceFlags()
        self.cfg.disabled_sources.clear()
        self.cfg.secrets = Secrets(vulners_api_key="test", github_token="test")
        self.cfg.snapshot_seconds = .05
        snapshot_ready = threading.Event()
        observed = []

        def nvd(*args, **kwargs):
            if not snapshot_ready.wait(4):
                raise AssertionError("NVD blocked the other providers or summary")
            return response({"vulnerabilities": [record(A), record(B)]})

        def circl(cid, *args, **kwargs):
            return CirclResult(base_score=6.2, score_v3=6.2, version_v3="3.1",
                               has_data=True, severity="Medium")

        def vulners(batch, ids, ctx):
            batch.vulners.update({cid: {"epss": .25} for cid in ids})

        def write(path, rows):
            write_summary(path, rows)
            if any(row[3] == 6.2 for row in rows):
                observed.extend(rows)
                snapshot_ready.set()

        with (
            patch("analyzer.batches.http_get", side_effect=nvd),
            patch.object(MetadataBatch, "_circl", autospec=True, side_effect=lambda batch, ids, ctx:
                         batch.circl.update({cid: {"metrics": [{"cvssV3_1": {"baseScore": 6.2}}]} for cid in ids})),
            patch.object(MetadataBatch, "_vulners", autospec=True, side_effect=vulners),
            patch.object(workers, "circl_lookup", side_effect=AssertionError("no GET in fast mode")),
            patch.object(workers, "load_cisa_kev", return_value={A: {"due_date": "2025-01-01"}}),
            patch.object(workers, "osv_lookup", side_effect=AssertionError("OSV forbidden in fast")),
            patch.object(workers, "msrc_lookup", side_effect=AssertionError("MSRC forbidden in fast")),
            patch.object(workers, "_check_one_source", side_effect=AssertionError("extra forbidden in fast")),
            patch.object(pipeline, "write_summary", side_effect=write),
        ):
            stats, _ = pipeline.run_pipeline(self.cfg)
        self.assertTrue(snapshot_ready.is_set())
        self.assertEqual({row[1]: row[9] for row in observed}, {A: "App", B: "Office"})
        progress = stats["source_progress"]
        self.assertEqual(set(progress), {"NVD", "CISA KEV", "CIRCL", "Vulners ID"})
        self.assertEqual(progress["CISA KEV"]["checked"], 2)
        self.assertEqual(progress["CISA KEV"]["data"], 1)
        self.assertEqual(progress["NVD"]["data"], 2)
        self.assertEqual(self.read_rows(self.short)[1][3], 9.8)
        self.assertEqual(self.read_rows(self.short)[1][8:], (None, "App"))

    def test_resume_only_missing_sources(self):
        self.cfg.flags = SourceFlags(osv=True, circl=False, cisa=False, exploit_check=False)
        from analyzer import workers
        with (
            patch("analyzer.batches.http_get", return_value=response(
                {"vulnerabilities": [record(A), record(B)]})) as nvd,
            patch.object(workers, "osv_lookup", side_effect=RuntimeError("test error")),
        ):
            stats, _ = pipeline.run_pipeline(self.cfg)
        self.assertEqual(stats["source_progress"]["OSV"]["errors"], 2)
        self.cfg.resume = True
        with (
            patch("analyzer.batches.http_get", side_effect=AssertionError("already received")),
            patch.object(workers, "osv_lookup", return_value=OsvResult(
                has_data=True, base_score=6.0, severity="Medium")) as osv,
        ):
            stats, _ = pipeline.run_pipeline(self.cfg)
        self.assertEqual(osv.call_count, 2)
        self.assertEqual(stats["source_progress"]["NVD"]["restored"], 2)
        self.assertEqual(stats["source_progress"]["OSV"]["data"], 2)

    def test_full_job_selection(self):
        from analyzer.workers import make_jobs
        self.cfg.profile = "full"
        self.cfg.flags = SourceFlags(enable_0day=True)
        self.cfg.disabled_sources.clear()
        self.cfg.secrets = Secrets(github_token="test", vulners_api_key="test")
        jobs = {j.name: j for j in make_jobs(self.cfg, {
            A: {"is_microsoft": False}, B: {"is_microsoft": True}
        })}
        self.assertEqual(jobs["MSRC"].ids, [B])
        self.assertTrue(all(jobs[n].enabled for n in [
            "OSV", "CISA KEV", "CIRCL", "NVD", "Vulners ID", "vulners.com",
            "github.com (repos)", "nuclei-templates", "metasploit",
            "exploit-db.com", "packetstormsecurity.com", "0day.today",
        ]))

    def test_wait_cancelled(self):
        import threading
        from analyzer.traffic import WorkCancelled
        t = Traffic()
        t.until["NVD"] = time.monotonic() + 3600
        stop = threading.Event()
        stop.set()
        with self.assertRaises(WorkCancelled):
            t.wait("NVD", 6.1, stop)

    def test_no_v2_or_v4_as_v3(self):
        s = SourceData(
            NvdResult(version="2.0", base_score=8.5),
            OsvResult(),
            CirclResult(version="4.0", base_score=9.9),
            MsrcResult(),
            {},
        )
        self.assertIsNone(cvss3(s))
        s.circl = _circl_extract_all(
            {
                "metrics": [
                    {"cvssV3_1": {"baseScore": 6.2}},
                    {"cvssV4_0": {"baseScore": 9.9}},
                ]
            }
        )
        self.assertEqual(cvss3(s), 6.2)
        self.assertEqual(s.circl.base_score, 9.9)
        s.nvd = NvdResult(version="3.1", base_score=0)
        self.assertEqual(cvss3(s), 0)

    def test_status(self):
        s = SourceData(
            NvdResult(tags=("Patch",)), OsvResult(), CirclResult(), MsrcResult(), {}
        )
        d = SimpleNamespace(is_kev=False, has_exploit=False)
        e = ExploitData("", [], [], ["source"], [])
        self.assertEqual(presence(s, e, d), "Не выявлен")
        e.errors = ["source"]
        self.assertEqual(presence(s, e, d), "Нет данных")
        s.nvd.tags = ("Workaround",)
        self.assertIn("обходное", presence(s, None, d))

    def test_ids_paths_and_limits(self):
        self.assertEqual(extract_cves(f"{A}, {B.lower()}\n{A}"), [A, B])
        self.assertEqual(batch_size("100"), 100)
        for size in ["0", "101"]:
            with self.assertRaises(argparse.ArgumentTypeError):
                batch_size(size)
        with self.assertRaises(SystemExit):
            output_paths(self.output, "all", self.output, self.short)
        with self.assertRaises(SystemExit):
            output_paths(self.inputs, "all", self.output, self.output)

    def test_rate_headers(self):
        t = Traffic()
        t.observe(
            "CIRCL",
            0.125,
            response({}, 200, **{"X-RateLimit-Remaining": "19", "Retry-After": "60"}),
        )
        self.assertEqual(t.until["CIRCL"], 0)
        t.observe("CIRCL", 0.250, response({}, 429, **{"Retry-After": "60"}))
        self.assertGreater(t.until["CIRCL"], time.monotonic() + 59)
        data = t.snapshot()["sources"]["CIRCL"]
        self.assertEqual((data["http_429"], data["p95_ms"]), (1, 250))
        self.assertEqual(retry_delay({"Retry-After": "120"}), 120)

    def test_last_batch_and_cache(self):
        ids = [f"CVE-2025-{n}" for n in range(1000, 1101)]
        source(
            self.root / "ids.xlsx", [(i, "node", "vendor", "High", "app") for i in ids]
        )
        self.cfg.input_file = str(self.root / "ids.xlsx")
        sizes = []

        def get(session, url, **kwargs):
            requested = url.split("=")[-1].split(",")
            sizes.append(len(requested))
            return response(
                {"vulnerabilities": [record(i) for i in reversed(requested)]}
            )

        with patch("analyzer.batches.http_get", side_effect=get):
            for _ in range(2):
                pipeline.run_pipeline(self.cfg)
        self.assertEqual(sizes, [100, 1])

    def test_fast_circl_3398_no_single_requests(self):
        import threading
        from analyzer import workers
        from analyzer.traffic import MeasuredSession, traffic
        from analyzer.config import Secrets

        cfg = self.cfg
        cfg.profile = "fast"
        cfg.secrets = Secrets(circl_api_key="not-a-real-key")
        ids = [f"CVE-2025-{n}" for n in range(1000, 4398)]
        cache = SqliteCache(":memory:", 3600)
        self.addCleanup(cache.close)
        ctx = SimpleNamespace(config=cfg, nvd_cache=cache, circl_cache=cache)
        session = MeasuredSession()
        self.addCleanup(session.close)
        traffic.reset()
        sizes = []

        def post(method, url, **kw):
            self.assertEqual(method, "POST")
            self.assertTrue(url.endswith("/bulk"))
            self.assertEqual(kw["headers"]["X-API-KEY"], "not-a-real-key")
            group = kw["json"]["ids"]
            sizes.append(len(group))
            # Deliberately omit CVSS from every returned card.
            return response({"data": [
                {"id": cid, "vulnerability": {"cveMetadata": {"datePublished": "2025-01-01"}}}
                if i % 2 == 0 else {"id": cid, "vulnerability": None}
                for i, cid in enumerate(group)
            ]}, **{"X-RateLimit-Limit": "40", "X-RateLimit-Remaining": "39"})

        with (
            patch("requests.Session.request", side_effect=post),
            patch.object(traffic, "wait"),
            patch.object(workers, "circl_lookup", side_effect=AssertionError("no legacy GET")),
        ):
            results = list(workers.produce(workers.Job("CIRCL", ids, "circl"), ids, ctx,
                                          session, threading.Event()))
        self.assertEqual(sizes, [100] * 33 + [98])
        self.assertEqual(len(results), 3398)
        self.assertEqual(sum(status == "data" for _, status, _ in results), 1699)
        self.assertEqual(sum(status == "empty" for _, status, _ in results), 1699)
        metrics = traffic.snapshot()["sources"]["CIRCL"]
        self.assertEqual(metrics["batch_requests"], 34)
        self.assertEqual(metrics["single_requests"], 0)
        self.assertEqual(metrics["batch_ids_requested"], 3398)
        self.assertEqual(metrics["headers"]["X-RateLimit-Limit"], "40")
        self.assertTrue(metrics["auth_header_sent"])

    def test_fast_circl_omitted_and_missing(self):
        self.cfg.profile = "fast"
        ctx = SimpleNamespace(config=self.cfg, session=SimpleNamespace())
        batch = MetadataBatch()
        with patch("analyzer.batches.http_post", side_effect=[
            response({"data": [
                {"id": A, "vulnerability": None},
                {"id": B, "vulnerability": None, "omitted": "size_limit"}
            ]}),
            response({"data": [{"id": B, "vulnerability": {"cveMetadata": {"datePublished": "2025-01-01"}}}]}),
        ]) as post:
            batch._circl([A, B], ctx)
        self.assertEqual(post.call_count, 2)
        self.assertIsNone(batch.circl[A])
        self.assertIsInstance(batch.circl[B], dict)
        self.assertFalse(batch.circl_errors)

    def test_fast_no_fanout_nvd_and_vulners(self):
        self.cfg.profile = "fast"
        self.cfg.secrets = Secrets(vulners_api_key="test")
        cache = SqliteCache(":memory:", 3600)
        self.addCleanup(cache.close)
        ctx = SimpleNamespace(config=self.cfg, session=SimpleNamespace(), nvd_cache=cache)
        batch = MetadataBatch()
        with (
            patch("analyzer.batches.http_get", return_value=response({"vulnerabilities": [record(A)]})) as get,
            patch("analyzer.batches.http_post", return_value=response({"data": {"documents": {A: {"epss": [{"epss": .2}]}}}})) as post,
        ):
            batch._nvd([A, B], ctx)
            batch._vulners([A, B], ctx)
        self.assertEqual(get.call_count, 1)
        self.assertEqual(post.call_count, 1)
        self.assertTrue(batch.nvd[B].empty_200)
        self.assertNotIn(B, batch.vulners)

    def test_healthcheck_circl_authorized_bulk(self):
        from analyzer.health import _hc_circl
        self.cfg.secrets = Secrets(circl_api_key="not-a-real-key")
        session = SimpleNamespace(request=lambda *args, **kwargs: response({
            "data": [{"id": A, "vulnerability": {"metrics": [{"cvssV3_1": {"baseScore": 8.5}}]}}]
        }, **{"X-RateLimit-Limit": "40"}))
        from unittest.mock import Mock
        session.request = Mock(wraps=session.request)
        result = _hc_circl(session, self.cfg)
        self.assertTrue(result.ok)
        self.assertIn("quota/min=40", result.detail)
        self.assertEqual(session.request.call_args.args[0], "POST")
        self.assertTrue(session.request.call_args.args[1].endswith("/bulk"))
        self.assertEqual(session.request.call_args.kwargs["headers"]["X-API-KEY"], "not-a-real-key")

    def test_key_txt_utf16_and_precedence(self):
        from analyzer import config
        root = self.root / "keydir"
        root.mkdir()
        (root / "CIRCL_API_KEY").write_text("", encoding="utf-8")
        (root / "CIRCL_API_KEY.txt").write_text("CIRCL_API_KEY=sample-value", encoding="utf-16")
        with patch.object(config, "SECRETS_DIRS", (root,)), patch.dict("os.environ", {}, clear=True):
            self.assertEqual(config._load_secret("CIRCL_API_KEY"), "sample-value")
            self.assertTrue(config.KEY_ORIGINS["CIRCL_API_KEY"].endswith(".txt"))
            with patch.dict("os.environ", {"CIRCL_API_KEY": "env-value"}):
                self.assertEqual(config._load_secret("CIRCL_API_KEY"), "env-value")

    def test_partial_nvd_and_vulners_and_circl(self):
        self.cfg.flags = SourceFlags()
        self.cfg.secrets = Secrets(vulners_api_key="test")
        db = SqliteCache(":memory:", 3600)
        self.addCleanup(db.close)
        circ = SqliteCache(":memory:", 3600)
        self.addCleanup(circ.close)
        ctx = SimpleNamespace(
            config=self.cfg, session=None, nvd_cache=db, circl_cache=circ
        )
        posts = [
            response(
                {
                    "data": [
                        {"id": A, "vulnerability": {"id": A}},
                        {"id": B, "omitted": "size_limit", "vulnerability": None},
                    ]
                }
            ),
            response(
                {
                    "result": "OK",
                    "data": {
                        "documents": {
                            B: {"epss": [{"epss": 0.2}]},
                            A: {"epss": [{"epss": 0.1}]},
                        }
                    },
                },
                206,
            ),
        ]
        gets = [
            response({"vulnerabilities": [record(B)]}),
            response({"vulnerabilities": [record(A, 3.8)]}),
        ]
        batch = MetadataBatch()
        with (
            patch("analyzer.batches.http_get", side_effect=gets),
            patch("analyzer.batches.http_post", side_effect=posts) as post,
        ):
            batch.fetch([A, B], ctx)
        self.assertEqual(batch.nvd[A].base_score, 3.8)
        self.assertEqual(batch.vulners[A]["epss"], 0.1)
        self.assertEqual(batch.vulners[B]["epss"], 0.2)
        self.assertIn(A, batch.circl)
        self.assertNotIn(B, batch.circl)
        self.assertEqual(post.call_count, 2)


if __name__ == "__main__":
    unittest.main()
