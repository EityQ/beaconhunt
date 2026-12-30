"""Descriptive statistics for inter-arrival timing analysis.

Everything here is implemented directly on lists of floats with the
standard library only.  The estimators are chosen for robustness:
beacon intervals are contaminated by retransmissions, clock skew,
missed log lines and occasional operator-driven connections, so
median/MAD-based measures sit alongside the classical mean/variance
ones and the scoring layer cross-checks them against each other.
"""

import math


def mean(values):
    return sum(values) / len(values) if values else 0.0


def variance(values):
    """Population variance."""
    if not values:
        return 0.0
    centre = mean(values)
    return sum((value - centre) ** 2 for value in values) / len(values)


def stdev(values):
    return math.sqrt(variance(values))


def median(values):
    if not values:
        return 0.0
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def percentile(values, fraction):
    """Linear-interpolation percentile, ``fraction`` in [0, 1]."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = fraction * (len(ordered) - 1)
    low = int(math.floor(rank))
    high = min(low + 1, len(ordered) - 1)
    weight = rank - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def mad(values):
    """Median absolute deviation from the median (unscaled)."""
    if not values:
        return 0.0
    centre = median(values)
    return median([abs(value - centre) for value in values])


def coefficient_of_variation(values):
    """Stdev / mean.  ~0 for a metronome, ~1 for a Poisson process."""
    centre = mean(values)
    if centre <= 0:
        return 0.0
    return stdev(values) / centre


def robust_cv(values):
    """MAD-based coefficient of variation.

    1.4826 * MAD is a consistent estimator of the standard deviation
    for normally distributed data, so this ratio is directly
    comparable to the classical CV while resisting outliers.
    """
    centre = median(values)
    if centre <= 0:
        return 0.0
    return 1.4826 * mad(values) / centre


def inter_arrival_times(timestamps):
    """Successive differences of a sorted timestamp list."""
    ordered = sorted(timestamps)
    return [later - earlier
            for earlier, later in zip(ordered, ordered[1:])]


def autocorrelation(values, lag):
    """Pearson autocorrelation of a series at the given lag.

    A constant series (perfectly fixed intervals) is defined as
    autocorrelation 1.0: it is the limiting case of perfect
    predictability, and the Pearson denominator would be zero.
    """
    if lag < 1 or len(values) <= lag + 1:
        return 0.0
    head = values[:-lag]
    tail = values[lag:]
    mean_head, mean_tail = mean(head), mean(tail)
    numerator = sum((a - mean_head) * (b - mean_tail)
                    for a, b in zip(head, tail))
    denom_head = math.sqrt(sum((a - mean_head) ** 2 for a in head))
    denom_tail = math.sqrt(sum((b - mean_tail) ** 2 for b in tail))
    if denom_head == 0.0 or denom_tail == 0.0:
        return 1.0 if denom_head == denom_tail else 0.0
    return numerator / (denom_head * denom_tail)


def max_autocorrelation(values, max_lag=10):
    """Strongest absolute autocorrelation over lags 1..max_lag.

    Returns ``(value, lag)``.  Alternating long/short sleep patterns
    (a known jitter-avoidance trick) show up as strong negative
    lag-1 autocorrelation, hence the absolute value.
    """
    best_value, best_lag = 0.0, 0
    upper = min(max_lag, max(0, len(values) // 2))
    for lag in range(1, upper + 1):
        value = autocorrelation(values, lag)
        # Prefer the smallest lag on a near-tie: a period-2 pattern
        # also correlates at lags 4, 6, 8..., but lag 2 is the
        # parsimonious explanation.
        if abs(value) > abs(best_value) + 0.01:
            best_value, best_lag = value, lag
    return best_value, best_lag


def phase_coherence(timestamps, period):
    """Rayleigh mean resultant length R of event phases mod period.

    Each event time maps to a phase angle ``2*pi*(t mod period) /
    period``; R is the length of the mean unit vector, in [0, 1].
    R near 1 means events land at a consistent phase of the cycle
    (a metronome); R near 0 means phases are uniformly scattered
    (no alignment to that period).  Under a uniform-phase null the
    expected R is roughly ``1/sqrt(n)``, which the scoring layer
    uses as the noise floor.
    """
    if not timestamps or period <= 0:
        return 0.0
    sum_cos = sum_sin = 0.0
    for stamp in timestamps:
        angle = 2.0 * math.pi * ((stamp % period) / period)
        sum_cos += math.cos(angle)
        sum_sin += math.sin(angle)
    count = len(timestamps)
    return math.hypot(sum_cos / count, sum_sin / count)


def segmented_phase_coherence(timestamps, segment_size=12):
    """Mean phase coherence over consecutive segments of events.

    A jittered sleep timer performs a random walk in phase: each
    interval is the base period scaled by ``1 + U(-j, j)``, so the
    absolute phase drifts without bound and whole-window coherence
    decays even though the process is perfectly periodic locally.
    Scoring coherence per segment (with the segment's own median
    inter-arrival time as the period) measures the local regularity
    the operator actually configured, immune to cumulative drift.
    """
    ordered = sorted(timestamps)
    if len(ordered) < 4:
        return 0.0
    if len(ordered) <= segment_size:
        period = median(inter_arrival_times(ordered))
        return phase_coherence(ordered, period)
    scores = []
    for start in range(0, len(ordered) - 3, segment_size):
        segment = ordered[start:start + segment_size]
        if len(segment) < 4:
            break
        period = median(inter_arrival_times(segment))
        if period > 0:
            scores.append(phase_coherence(segment, period))
    return mean(scores) if scores else 0.0


def jitter_estimate(intervals):
    """Estimated symmetric jitter as a fraction of the base period.

    If intervals are ``period * (1 + U(-j, j))`` then the
    interquartile range is ``period * j`` exactly (the IQR of a
    uniform distribution spans half its width), so ``IQR / median``
    is a direct, robust estimator of the configured jitter ``j``.
    """
    centre = median(intervals)
    if centre <= 0 or len(intervals) < 4:
        return 0.0
    iqr = percentile(intervals, 0.75) - percentile(intervals, 0.25)
    return iqr / centre


def modal_fraction(values):
    """Fraction of values equal to the most common value."""
    if not values:
        return 0.0
    counts = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return max(counts.values()) / len(values)


def clamp(value, low=0.0, high=1.0):
    return max(low, min(high, value))
