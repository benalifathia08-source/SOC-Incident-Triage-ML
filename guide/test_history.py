"""The history must never look into the future: compared with a slow, obvious version on random data."""
import numpy as np

from history import burst, known


def test_matches_the_slow_version():
    rng = np.random.default_rng(1)
    n, m = 400, 300
    key, at, label = rng.integers(0, 12, n), rng.integers(0, 60, n), rng.integers(-1, 3, n)
    ask, when = rng.integers(0, 14, m), rng.integers(0, 60, m)
    counts, newest, age = known(key, at * 10**12, label, ask, when * 10**12)
    for q in range(m):
        hit = (key == ask[q]) & (at <= when[q]) & (label >= 0)
        assert counts[q].tolist() == [((label == i) & hit).sum() for i in range(3)]
        if hit.any():
            latest = at[hit].max()
            assert newest[q] in label[hit & (at == latest)]
            assert abs(age[q] - (when[q] - latest) * 10**12 / 3.6e12) < 1e-3
        else:
            assert newest[q] == -1 and np.isnan(age[q])


def test_a_later_label_changes_nothing():
    key, at = np.array([5, 5]), np.array([10, 30])
    a = known(key, at, np.array([0, 2]), np.array([5]), np.array([20]))[0]
    b = known(key, at, np.array([0, 1]), np.array([5]), np.array([20]))[0]
    assert a.tolist() == b.tolist() == [[1, 0, 0]]


def test_burst_matches_the_slow_version():
    rng = np.random.default_rng(2)
    key, start = rng.integers(0, 9, 300), rng.integers(0, 200, 300) * 1800 * 10**9
    out = {}
    burst(out, "x", key, start)
    for i in range(300):
        earlier = start[(key == key[i]) & (start < start[i])]
        for hours in (1, 24):
            assert round(np.expm1(out[f"x_started_{hours}h"][i])) == (earlier >= start[i] - hours * 3600 * 10**9).sum()
        assert np.isnan(out["x_gap"][i]) if not len(earlier) else abs(out["x_gap"][i] - (start[i] - earlier.max()) / 3.6e12) < 1e-3
