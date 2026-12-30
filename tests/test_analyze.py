import unittest

from beaconhunt.analyze import analyze, verdict_for
from beaconhunt.generate import generate
from beaconhunt.parsers import Connection


def by_dst(results):
    return {item["dst"]: item for item in results}


class TestScoringOnGeneratedData(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        records, cls.labels = generate("mixed", seed=42, hours=6)
        cls.results, cls.skipped = analyze(records)
        cls.flows = by_dst(cls.results)

    def test_fixed_beacon_scores_likely(self):
        flow = self.flows["185.220.101.4"]
        self.assertGreaterEqual(flow["score"], 85)
        self.assertEqual(flow["verdict"], "likely beacon")
        self.assertAlmostEqual(
            flow["median_interval_seconds"], 60.0, delta=2.0)

    def test_jittered_beacon_scores_suspicious_or_higher(self):
        flow = self.flows["45.155.204.17"]
        self.assertGreaterEqual(flow["score"], 55)
        self.assertGreater(flow["jitter_estimate"], 0.1)
        self.assertLess(flow["jitter_estimate"], 0.45)

    def test_browsing_scores_unlikely(self):
        for dst in ("93.184.216.34", "140.82.121.6", "151.101.1.69",
                    "142.250.74.14", "104.16.132.229"):
            if dst in self.flows:
                self.assertLess(self.flows[dst]["score"], 35, dst)
                self.assertEqual(self.flows[dst]["verdict"],
                                 "unlikely")

    def test_ntp_scores_high_but_annotated(self):
        flow = self.flows["129.6.15.28"]
        self.assertGreaterEqual(flow["score"], 90)
        self.assertIsNotNone(flow["known_periodic_service"])
        self.assertTrue(any("NTP" in note
                            for note in flow["evidence"]))

    def test_ranking_order(self):
        scores = [item["score"] for item in self.results]
        self.assertEqual(scores, sorted(scores, reverse=True))
        # The two beacons and NTP occupy the top three.
        top_dsts = {item["dst"] for item in self.results[:3]}
        self.assertEqual(top_dsts, {"185.220.101.4", "45.155.204.17",
                                    "129.6.15.28"})

    def test_components_sum_to_score(self):
        for item in self.results:
            self.assertAlmostEqual(
                sum(item["components"].values()), item["score"],
                delta=0.15)
            self.assertGreaterEqual(item["score"], 0)
            self.assertLessEqual(item["score"], 100)

    def test_update_check_below_min_events(self):
        # Hourly check over 6h = ~6 connections < 8 minimum.
        self.assertNotIn("52.168.117.60", self.flows)
        self.assertGreaterEqual(self.skipped, 1)


class TestScoringEdgeCases(unittest.TestCase):
    def test_clean_only_dataset_no_likely(self):
        records, _ = generate("clean", seed=8, hours=6)
        results, _ = analyze(records)
        for item in results:
            self.assertLess(item["score"], 55)

    def test_min_events_filter(self):
        records = [Connection(1000.0 + 60 * i, "10.0.0.1",
                              "1.2.3.4", 443, 512)
                   for i in range(5)]
        results, skipped = analyze(records, min_events=8)
        self.assertEqual(results, [])
        self.assertEqual(skipped, 1)
        results, skipped = analyze(records, min_events=3)
        self.assertEqual(len(results), 1)

    def test_same_dst_different_ports_split(self):
        records = []
        for port in (443, 8443):
            records += [Connection(1000.0 + 60 * i, "10.0.0.1",
                                   "1.2.3.4", port, 512)
                        for i in range(20)]
        results, _ = analyze(records)
        self.assertEqual(len(results), 2)
        self.assertEqual({item["port"] for item in results},
                         {443, 8443})

    def test_verdict_bands(self):
        self.assertEqual(verdict_for(100), "likely beacon")
        self.assertEqual(verdict_for(75), "likely beacon")
        self.assertEqual(verdict_for(74.9),
                         "suspicious periodicity")
        self.assertEqual(verdict_for(55), "suspicious periodicity")
        self.assertEqual(verdict_for(35), "weak periodicity")
        self.assertEqual(verdict_for(0), "unlikely")

    def test_evidence_present(self):
        records, _ = generate("fixed", seed=2, hours=2)
        results, _ = analyze(records)
        self.assertTrue(results[0]["evidence"])
        self.assertTrue(any("CV" in note
                            for note in results[0]["evidence"]))


class TestGenerator(unittest.TestCase):
    def test_deterministic_for_seed(self):
        first, labels_a = generate("mixed", seed=42, hours=2)
        second, labels_b = generate("mixed", seed=42, hours=2)
        self.assertEqual(first, second)
        self.assertEqual(labels_a, labels_b)

    def test_different_seed_differs(self):
        first, _ = generate("mixed", seed=1, hours=2)
        second, _ = generate("mixed", seed=2, hours=2)
        self.assertNotEqual(first, second)

    def test_labels_cover_flows(self):
        records, labels = generate("mixed", seed=42, hours=2)
        labelled = {(item["src"], item["dst"], item["port"])
                    for item in labels}
        present = {(r.src, r.dst, r.port) for r in records}
        self.assertEqual(labelled, present)

    def test_unknown_kind_raises(self):
        with self.assertRaises(ValueError):
            generate("nope")


if __name__ == "__main__":
    unittest.main()
