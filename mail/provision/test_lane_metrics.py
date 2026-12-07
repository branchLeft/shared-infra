"""Tests for lane_metrics: PromQL shape, absent-versus-zero, refusals. No network."""

from __future__ import annotations

import io
import unittest
import urllib.parse
from collections.abc import Mapping
from typing import Any
from unittest import mock

import lane_metrics


def _vector(value: str) -> Mapping[str, Any]:
    return {"status": "success", "data": {"resultType": "vector", "result": [{"value": [1, value]}]}}


EMPTY: Mapping[str, Any] = {"status": "success", "data": {"resultType": "vector", "result": []}}


class QueryExpressionTests(unittest.TestCase):
    def test_sums_increase_over_window(self) -> None:
        self.assertEqual(
            lane_metrics.query_expression("queue_rescheduled", "6h"),
            "sum(increase(queue_rescheduled[6h]))",
        )

    def test_refuses_a_window_that_is_not_a_duration(self) -> None:
        for bad in ("", "6", "6 h", "6h) or vector(1", "0h", "-1h"):
            with self.subTest(window=bad), self.assertRaises(ValueError):
                lane_metrics.query_expression("queue_rescheduled", bad)


class ParseTests(unittest.TestCase):
    def test_reads_single_value(self) -> None:
        self.assertEqual(lane_metrics.parse_instant_value(_vector("7")), 7.0)

    def test_absent_series_is_none_not_zero(self) -> None:
        self.assertIsNone(lane_metrics.parse_instant_value(EMPTY))

    def test_failed_status_raises(self) -> None:
        with self.assertRaises(ValueError):
            lane_metrics.parse_instant_value({"status": "error", "data": {}})

    def test_more_than_one_series_raises(self) -> None:
        payload: Mapping[str, Any] = {
            "status": "success",
            "data": {"result": [{"value": [1, "1"]}, {"value": [1, "2"]}]},
        }
        with self.assertRaises(ValueError):
            lane_metrics.parse_instant_value(payload)


class FetchCountsTests(unittest.TestCase):
    def test_maps_each_kind_to_its_counter(self) -> None:
        seen: list[str] = []

        def fake_get(url: str) -> Mapping[str, Any]:
            seen.append(urllib.parse.unquote_plus(url))
            return _vector(str(len(seen)))

        counts = lane_metrics.fetch_counts("https://edge1.example:9090/", "6h", fake_get)

        self.assertEqual(counts.lane, "mx1")
        self.assertEqual(counts.window, "6h")
        self.assertEqual((counts.deferral, counts.bounce, counts.rejection), (1.0, 2.0, 3.0))
        self.assertTrue(seen[0].startswith("https://edge1.example:9090/api/v1/query?"))
        self.assertIn("sum(increase(queue_rescheduled[6h]))", seen[0])
        self.assertIn("sum(increase(delivery_dsn_perm_fail[6h]))", seen[1])
        self.assertIn("sum(increase(delivery_rcpt_to_rejected[6h]))", seen[2])

    def test_absent_counter_stays_none(self) -> None:
        def fake_get(url: str) -> Mapping[str, Any]:
            return EMPTY if "queue_rescheduled" in url else _vector("0")

        counts = lane_metrics.fetch_counts("http://edge1.example:9090", "6h", fake_get)
        self.assertIsNone(counts.deferral)
        self.assertEqual(counts.bounce, 0.0)

    def test_refuses_a_non_http_origin(self) -> None:
        with self.assertRaises(ValueError):
            lane_metrics.fetch_counts("file:///etc/passwd", "6h", lambda _url: EMPTY)


class MainTests(unittest.TestCase):
    def test_prints_json_for_the_window(self) -> None:
        out = io.StringIO()
        with mock.patch.object(lane_metrics, "_http_get_json", side_effect=lambda _u: _vector("4")):
            with mock.patch("sys.stdout", out):
                self.assertEqual(lane_metrics.main(["--prometheus-url", "http://edge1:9090"]), 0)
        self.assertIn('"lane": "mx1"', out.getvalue())
        self.assertIn('"deferral": 4.0', out.getvalue())


if __name__ == "__main__":
    unittest.main()
