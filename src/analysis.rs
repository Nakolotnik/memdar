#[cfg(test)]
use std::collections::HashMap;

pub struct LeakInfo {
    pub comm: String,
    pub pid: u32,
    pub start_mb: f64,
    pub end_mb: f64,
    pub growth_mb: f64,
    pub duration_min: f64,
    pub r: f64,
}

pub fn linreg(xs: &[f64], ys: &[f64]) -> (f64, f64, f64) {
    let n = xs.len() as f64;
    if n < 2.0 {
        return (0.0, ys.first().cloned().unwrap_or(0.0), 0.0);
    }
    let mx = xs.iter().sum::<f64>() / n;
    let my = ys.iter().sum::<f64>() / n;
    let mut sxy = 0.0;
    let mut sxx = 0.0;
    let mut syy = 0.0;
    for (&x, &y) in xs.iter().zip(ys) {
        let dx = x - mx;
        let dy = y - my;
        sxy += dx * dy;
        sxx += dx * dx;
        syy += dy * dy;
    }
    if sxx == 0.0 || syy == 0.0 {
        return (0.0, my, 0.0);
    }
    let slope = sxy / sxx;
    let intercept = my - slope * mx;
    let r = sxy / (sxx * syy).sqrt();
    (slope, intercept, r)
}

pub struct LeakParams {
    pub min_points: usize,
    pub min_minutes: f64,
    pub min_growth_mb: f64,
    pub min_r: f64,
}

impl Default for LeakParams {
    fn default() -> Self {
        Self {
            min_points: 6,
            min_minutes: 10.0,
            min_growth_mb: 20.0,
            min_r: 0.6,
        }
    }
}

pub struct Series {
    pub comm: String,
    pub points: Vec<(f64, f64)>,
}

pub fn detect_leaks(
    series: impl IntoIterator<Item = (u32, Series)>,
    params: &LeakParams,
) -> Vec<LeakInfo> {
    let mut results = Vec::new();
    for (pid, Series { comm, points }) in series {
        if points.len() < params.min_points.max(2) {
            continue;
        }
        let t0 = points[0].0;
        let duration_min = (points[points.len() - 1].0 - t0) / 60.0;
        if duration_min < params.min_minutes || duration_min <= 0.0 {
            continue;
        }

        let xs: Vec<f64> = points.iter().map(|(t, _)| (t - t0) / 60.0).collect();
        let ys: Vec<f64> = points.iter().map(|(_, p)| *p).collect();
        let (slope, _, r) = linreg(&xs, &ys);
        let growth_mb = slope * duration_min / 1024.0;

        if slope > 0.0 && growth_mb >= params.min_growth_mb && r >= params.min_r {
            results.push(LeakInfo {
                comm,
                pid,
                start_mb: points[0].1 / 1024.0,
                end_mb: points[points.len() - 1].1 / 1024.0,
                growth_mb,
                duration_min,
                r,
            });
        }
    }
    results.sort_by(|a, b| b.growth_mb.total_cmp(&a.growth_mb));
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    fn series(comm: &str, points: Vec<(f64, f64)>) -> Series {
        Series {
            comm: comm.to_string(),
            points,
        }
    }

    #[test]
    fn linreg_perfect_line() {
        let (slope, intercept, r) = linreg(&[0.0, 1.0, 2.0, 3.0], &[1.0, 3.0, 5.0, 7.0]);
        assert!((slope - 2.0).abs() < 1e-9);
        assert!((intercept - 1.0).abs() < 1e-9);
        assert!((r - 1.0).abs() < 1e-9);
    }

    #[test]
    fn linreg_degenerate_inputs() {
        assert_eq!(linreg(&[], &[]), (0.0, 0.0, 0.0));
        assert_eq!(linreg(&[1.0], &[5.0]), (0.0, 5.0, 0.0));
        assert_eq!(linreg(&[0.0, 1.0, 2.0], &[4.0, 4.0, 4.0]), (0.0, 4.0, 0.0));
    }

    #[test]
    fn detects_steady_growth_and_ignores_flat() {
        let growing: Vec<_> = (0..20)
            .map(|i| (i as f64 * 60.0, 100_000.0 + i as f64 * 5_000.0))
            .collect();
        let flat: Vec<_> = (0..20).map(|i| (i as f64 * 60.0, 100_000.0)).collect();
        let mut map = HashMap::new();
        map.insert(10, series("leaky", growing));
        map.insert(20, series("steady", flat));

        let leaks = detect_leaks(map, &LeakParams::default());
        assert_eq!(leaks.len(), 1);
        assert_eq!(leaks[0].pid, 10);
        assert_eq!(leaks[0].comm, "leaky");
        assert!((leaks[0].growth_mb - 95_000.0 / 1024.0).abs() < 1e-6);
        assert!(leaks[0].r > 0.99);
    }

    #[test]
    fn respects_thresholds() {
        let short: Vec<_> = (0..20)
            .map(|i| (i as f64 * 10.0, 100_000.0 + i as f64 * 50_000.0))
            .collect();
        let few: Vec<_> = (0..3)
            .map(|i| (i as f64 * 600.0, 100_000.0 + i as f64 * 50_000.0))
            .collect();
        let mut map = HashMap::new();
        map.insert(1, series("short", short));
        map.insert(2, series("few", few));
        assert!(detect_leaks(map, &LeakParams::default()).is_empty());
    }

    #[test]
    fn sorted_by_growth_desc() {
        let mk = |step: f64| -> Vec<(f64, f64)> {
            (0..20)
                .map(|i| (i as f64 * 60.0, i as f64 * step))
                .collect()
        };
        let mut map = HashMap::new();
        map.insert(1, series("small", mk(2_000.0)));
        map.insert(2, series("big", mk(8_000.0)));
        let leaks = detect_leaks(map, &LeakParams::default());
        let pids: Vec<u32> = leaks.iter().map(|l| l.pid).collect();
        assert_eq!(pids, vec![2, 1]);
    }
}
