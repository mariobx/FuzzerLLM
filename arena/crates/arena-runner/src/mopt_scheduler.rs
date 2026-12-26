#![forbid(unsafe_code)]
use serde::{Deserialize, Serialize};

/// Supported mutator operators that the scheduler selects among.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MutatorOp {
    Bitflip,
    Havoc,
    Splice,
    Dict,
    I2s,
    Grammar,
}

/// All operator variants in a fixed, canonical order.
pub const ALL_OPS: [MutatorOp; 6] = [
    MutatorOp::Bitflip,
    MutatorOp::Havoc,
    MutatorOp::Splice,
    MutatorOp::Dict,
    MutatorOp::I2s,
    MutatorOp::Grammar,
];

/// Serializable snapshot of the scheduler's learned state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MoptSnapshot {
    pub probabilities: Vec<(MutatorOp, f64)>,
    pub total_updates: u64,
    pub best_op: MutatorOp,
}

/// Lower bound on per-operator probability, guaranteeing continued exploration.
const MIN_PROB: f64 = 0.03;
/// Inertia weight for velocity updates.
const W: f64 = 0.6;
/// Cognitive component weight (toward personal best).
const C1: f64 = 1.2;
/// Social component weight (toward global best).
const C2: f64 = 1.4;

/// Deterministic xorshift64* PRNG for reproducible scheduling decisions.
struct Xorshift64Star {
    state: u64,
}

impl Xorshift64Star {
    fn new(seed: u64) -> Self {
        Xorshift64Star {
            state: seed.max(1) ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Draw a uniform float in [0, 1).
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / 9007_1992_5474_0992.0)
    }
}

/// MOpt-Style Particle Swarm Optimization mutator-operator scheduler.
///
/// Maintains five particles over the six mutator operators, each particle
/// tracking a probability distribution and velocity. The swarm collectively
/// learns high-yield operators while preserving a strict exploration floor.
pub struct MoptScheduler {
    particles: Vec<Particle>,
    global_best: [f64; 6],
    global_best_value: f64,
    global_best_op: MutatorOp,
    prng: Xorshift64Star,
    total_updates: u64,
}

struct Particle {
    position: [f64; 6],
    velocity: [f64; 6],
    personal_best: [f64; 6],
    personal_best_value: f64,
}

impl MoptScheduler {
    /// Create a new scheduler with a deterministic PRNG and uniform initial
    /// probabilities over all operators.
    pub fn new(seed: u64) -> Self {
        let uniform = [1.0 / 6.0; 6];
        let mut particles = Vec::with_capacity(5);
        for _ in 0..5 {
            particles.push(Particle {
                position: uniform,
                velocity: [0.0; 6],
                personal_best: uniform,
                personal_best_value: 0.0,
            });
        }
        let global_best = uniform;
        MoptScheduler {
            particles,
            global_best,
            global_best_value: f64::MIN,
            global_best_op: ALL_OPS[0],
            prng: Xorshift64Star::new(seed),
            total_updates: 0,
        }
    }

    /// Record an observation of an operator's yield, updating the swarm.
    ///
    /// The efficiency metric is `new_edges / execs.max(1)`. Each particle
    /// updates its personal best and the global best position, then particles
    /// adjust their velocities and positions via standard PSO updates.
    pub fn record_yield(&mut self, op: MutatorOp, execs: u64, new_edges: u64) {
        let idx = op as usize;
        let efficiency = new_edges as f64 / (execs.max(1)) as f64;

        self.total_updates += 1;

        for p in self.particles.iter_mut() {
            let value = p.position[idx] * efficiency;
            if value > p.personal_best_value {
                p.personal_best_value = value;
                p.personal_best = p.position;
            }
            if value > self.global_best_value {
                self.global_best_value = value;
                self.global_best = p.position;
                self.global_best_op = op;
            }
        }

        for p in self.particles.iter_mut() {
            for i in 0..6 {
                let r1 = self.prng.next_f64();
                let r2 = self.prng.next_f64();
                let cognitive = C1 * r1 * (p.personal_best[i] - p.position[i]);
                let social = C2 * r2 * (self.global_best[i] - p.position[i]);
                let reward = if i == idx {
                    0.04 * efficiency.ln_1p()
                } else {
                    0.0
                };
                p.velocity[i] = W * p.velocity[i] + cognitive + social + reward;
                p.position[i] += p.velocity[i];
            }
            Self::clamp_and_normalize(p);
        }
    }

    /// Clamp probabilities to `[MIN_PROB, 1]` and renormalize to sum to 1.
    fn clamp_and_normalize(p: &mut Particle) {
        for v in p.position.iter_mut() {
            *v = v.clamp(MIN_PROB, 1.0);
        }
        let sum: f64 = p.position.iter().sum();
        if sum.is_finite() && sum > 0.0 {
            for v in p.position.iter_mut() {
                *v /= sum;
            }
        }
        Self::ensure_floor(p);
    }

    /// Guarantee every operator retains at least `MIN_PROB` after renormalization.
    fn ensure_floor(p: &mut Particle) {
        let mut sum: f64 = p.position.iter().sum::<f64>();
        if sum <= 0.0 || !sum.is_finite() {
            p.position = [MIN_PROB; 6];
            return;
        }
        while p.position.iter().any(|&v| v < MIN_PROB) {
            for v in p.position.iter_mut() {
                if *v < MIN_PROB {
                    *v = MIN_PROB;
                }
            }
            sum = p.position.iter().sum::<f64>();
            if sum <= 0.0 || !sum.is_finite() {
                p.position = [MIN_PROB; 6];
                return;
            }
            for v in p.position.iter_mut() {
                *v /= sum;
            }
        }
    }

    /// Deterministically select an operator via weighted sampling.
    pub fn select_op(&mut self) -> MutatorOp {
        let target = self.prng.next_f64();
        let mut cumulative = 0.0;
        for (i, &prob) in self.particles[0].position.iter().enumerate() {
            cumulative += prob;
            if target <= cumulative {
                return ALL_OPS[i];
            }
        }
        ALL_OPS[5]
    }

    /// Return the current operator probability distribution.
    pub fn probabilities(&self) -> [f64; 6] {
        self.particles[0].position
    }

    /// Produce a serializable snapshot of the scheduler state.
    pub fn snapshot(&self) -> MoptSnapshot {
        let probabilities = ALL_OPS
            .iter()
            .map(|&op| (op, self.probabilities()[op as usize]))
            .collect();
        MoptSnapshot {
            probabilities,
            total_updates: self.total_updates,
            best_op: self.global_best_op,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probabilities_sum_to_one_and_respect_floor() {
        let mut sched = MoptScheduler::new(42);
        for _ in 0..200 {
            let op = sched.select_op();
            sched.record_yield(op, 100, 20);
        }
        let probs = sched.probabilities();
        let sum: f64 = probs.iter().sum();
        assert!((sum - 1.0).abs() < 1e-9, "probabilities must sum to 1.0, got {sum}");
        for &p in &probs {
            assert!(p >= MIN_PROB, "probability {p} below floor {MIN_PROB}");
        }
    }

    #[test]
    fn high_yield_operator_gains_most_mass() {
        let mut sched = MoptScheduler::new(7);
        let initial = sched.probabilities()[MutatorOp::I2s as usize];
        for _ in 0..300 {
            sched.record_yield(MutatorOp::I2s, 100, 100);
            sched.record_yield(MutatorOp::Bitflip, 100, 1);
        }
        let final_ = sched.probabilities()[MutatorOp::I2s as usize];
        assert!(
            final_ > initial,
            "high-yield I2s should gain probability mass: {initial} -> {final_}"
        );
        let snap = sched.snapshot();
        assert_eq!(snap.best_op, MutatorOp::I2s);
    }

    #[test]
    fn fixed_seed_produces_identical_draw_sequences() {
        let mut a = MoptScheduler::new(123);
        let mut b = MoptScheduler::new(123);
        for _ in 0..500 {
            let _ = a.select_op();
            let op_a = a.select_op();
            a.record_yield(op_a, 50, 10);
            let _ = b.select_op();
            let op_b = b.select_op();
            b.record_yield(op_b, 50, 10);
        }
        assert_eq!(a.probabilities(), b.probabilities());
        assert_eq!(a.snapshot(), b.snapshot());
    }

    #[test]
    fn zero_exec_calls_never_produce_nan_or_inf() {
        let mut sched = MoptScheduler::new(99);
        for _ in 0..100 {
            let op = sched.select_op();
            sched.record_yield(op, 0, 0);
        }
        let probs = sched.probabilities();
        for &p in &probs {
            assert!(p.is_finite(), "non-finite probability: {p}");
            assert!(p >= MIN_PROB, "probability {p} below floor");
        }
        let op = sched.select_op();
        assert!(matches!(op, MutatorOp::Bitflip | MutatorOp::Havoc | MutatorOp::Splice
            | MutatorOp::Dict | MutatorOp::I2s | MutatorOp::Grammar));
    }

    #[test]
    fn snapshot_serializes_cleanly() {
        let mut sched = MoptScheduler::new(2024);
        for _ in 0..50 {
            let op = sched.select_op();
            sched.record_yield(op, 200, 40);
        }
        let snap = sched.snapshot();
        let json = serde_json::to_string(&snap).expect("serialization failed");
        let parsed: MoptSnapshot = serde_json::from_str(&json).expect("deserialization failed");
        assert_eq!(snap, parsed);
        assert_eq!(snap.probabilities.len(), 6);
        assert_eq!(snap.total_updates, 50);
    }
}