import random
import unittest

from beaconhunt import stats


class TestBasicStats(unittest.TestCase):
    def test_mean_median(self):
        self.assertEqual(stats.mean([1, 2, 3, 4]), 2.5)
        self.assertEqual(stats.median([3, 1, 2]), 2)
        self.assertEqual(stats.median([1, 2, 3, 4]), 2.5)
        self.assertEqual(stats.median([]), 0.0)

    def test_percentile_interpolation(self):
        values = list(range(101))
        self.assertAlmostEqual(stats.percentile(values, 0.25), 25.0)
        self.assertAlmostEqual(stats.percentile(values, 0.75), 75.0)
        self.assertEqual(stats.percentile([7], 0.9), 7)

    def test_mad(self):
        self.assertEqual(stats.mad([1, 1, 2, 2, 4, 6, 9]), 1)
        self.assertEqual(stats.mad([5, 5, 5]), 0.0)

    def test_cv_metronome_vs_poisson(self):
        self.assertEqual(stats.coefficient_of_variation([60] * 50), 0.0)
        rng = random.Random(11)
        poisson = [rng.expovariate(1 / 60.0) for _ in range(4000)]
        self.assertAlmostEqual(
            stats.coefficient_of_variation(poisson), 1.0, delta=0.08)

    def test_robust_cv_resists_outliers(self):
        values = [60.0] * 99 + [60000.0]
        self.assertGreater(stats.coefficient_of_variation(values), 1.0)
        self.assertLess(stats.robust_cv(values), 0.01)

    def test_inter_arrival_times(self):
        self.assertEqual(
            stats.inter_arrival_times([10, 0, 25, 25]),
            [10, 15, 0])


class TestAutocorrelation(unittest.TestCase):
    def test_constant_series_is_one(self):
        self.assertEqual(stats.autocorrelation([60.0] * 30, 1), 1.0)

    def test_alternating_series_negative_lag1(self):
        values = [30.0, 90.0] * 25
        self.assertLess(stats.autocorrelation(values, 1), -0.9)
        value, lag = stats.max_autocorrelation(values)
        self.assertGreater(abs(value), 0.9)
        self.assertIn(lag, (1, 2))

    def test_random_series_low_autocorrelation(self):
        rng = random.Random(4)
        values = [rng.expovariate(1 / 60.0) for _ in range(500)]
        value, _ = stats.max_autocorrelation(values)
        self.assertLess(abs(value), 0.2)

    def test_too_short_series(self):
        self.assertEqual(stats.autocorrelation([1.0, 2.0], 1), 0.0)
        self.assertEqual(stats.max_autocorrelation([1.0]), (0.0, 0))


class TestPhaseCoherence(unittest.TestCase):
    def test_perfect_metronome(self):
        stamps = [1000.0 + 60 * i for i in range(50)]
        self.assertAlmostEqual(
            stats.phase_coherence(stamps, 60.0), 1.0, places=6)

    def test_uniform_phases_low(self):
        rng = random.Random(9)
        stamps = sorted(rng.uniform(0, 3600) for _ in range(200))
        self.assertLess(stats.phase_coherence(stamps, 60.0), 0.25)

    def test_segmented_handles_phase_drift(self):
        # Jittered sleep: phase random-walks, whole-window coherence
        # decays but segmented coherence stays high.
        rng = random.Random(21)
        stamps = [0.0]
        for _ in range(300):
            stamps.append(stamps[-1]
                          + 60.0 * (1 + rng.uniform(-0.3, 0.3)))
        whole = stats.phase_coherence(stamps, 60.0)
        segmented = stats.segmented_phase_coherence(stamps)
        self.assertGreater(segmented, whole)
        self.assertGreater(segmented, 0.45)

    def test_invalid_period(self):
        self.assertEqual(stats.phase_coherence([1, 2, 3], 0), 0.0)
        self.assertEqual(stats.segmented_phase_coherence([1, 2]), 0.0)


class TestJitterAndModal(unittest.TestCase):
    def test_jitter_estimate_recovers_configured_jitter(self):
        rng = random.Random(1)
        for configured in (0.1, 0.3, 0.5):
            values = [300.0 * (1 + rng.uniform(-configured, configured))
                      for _ in range(8000)]
            self.assertAlmostEqual(
                stats.jitter_estimate(values), configured, delta=0.03)

    def test_jitter_zero_for_fixed(self):
        self.assertEqual(stats.jitter_estimate([60.0] * 20), 0.0)

    def test_modal_fraction(self):
        self.assertEqual(stats.modal_fraction([96] * 10), 1.0)
        self.assertAlmostEqual(
            stats.modal_fraction([1, 1, 2, 3]), 0.5)
        self.assertEqual(stats.modal_fraction([]), 0.0)


if __name__ == "__main__":
    unittest.main()
