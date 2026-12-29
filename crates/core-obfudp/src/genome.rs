//! Evolutionary obfuscation & transport genome engine (clean-room Rust).
//!
//! Inspired by Geneva genetic-algorithm censorship evasion and AmneziaWG 2.0
//! preamble randomization concepts. Evolves packet-level obfuscation parameters
//! (`junk_count`, `junk_min..=junk_max`, `pad_min..=pad_max`, `iat_jitter_ms`,
//! and `burst_count`) against measured `FitnessSample` telemetry using
//! tournament selection, uniform crossover, bounded mutation, and elitism.

use rand::RngCore;

use crate::config::{ObfConfig, PreambleMode};

pub const MIN_JUNK_COUNT: u8 = 0;
pub const MAX_JUNK_COUNT: u8 = 4;
pub const MIN_JUNK_LEN: u16 = 16;
pub const MAX_JUNK_LEN: u16 = 256;
pub const MIN_PAD_LEN: u16 = 0;
pub const MAX_PAD_LEN: u16 = 128;
pub const MIN_IAT_JITTER_MS: u16 = 0;
pub const MAX_IAT_JITTER_MS: u16 = 80;
pub const MIN_BURST_COUNT: u8 = 1;
pub const MAX_BURST_COUNT: u8 = 4;

/// Deterministic self-contained SplitMix64 PRNG implementing `RngCore`.
/// Avoids pulling extra RNG crates while ensuring reproducible evolution runs.
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_f64(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    fn gen_range_u8(&mut self, lo: u8, hi: u8) -> u8 {
        if hi <= lo {
            return lo;
        }
        let span = (hi as u64) - (lo as u64) + 1;
        lo + (self.next_u64() % span) as u8
    }

    fn gen_range_u16(&mut self, lo: u16, hi: u16) -> u16 {
        if hi <= lo {
            return lo;
        }
        let span = (hi as u64) - (lo as u64) + 1;
        lo + (self.next_u64() % span) as u16
    }

    fn gen_range_usize(&mut self, lo: usize, hi: usize) -> usize {
        if hi <= lo {
            return lo;
        }
        let span = (hi as u64) - (lo as u64) + 1;
        lo + (self.next_u64() % span) as usize
    }
}

impl RngCore for SplitMix64 {
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn next_u64(&mut self) -> u64 {
        let mut z = {
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            self.state
        };
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// Encodes handshake preamble obfuscation, payload padding shape, timing jitter,
/// and hole-punch burst parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObfGenome {
    /// Number of high-entropy junk packets before handshake initiation (`0..=4`).
    pub junk_count: u8,
    /// Minimum junk packet length in bytes (`16..=256`).
    pub junk_min: u16,
    /// Maximum junk packet length in bytes (`junk_min..=256`).
    pub junk_max: u16,
    /// Minimum trailing AEAD payload padding length (`0..=128`).
    pub pad_min: u16,
    /// Maximum trailing AEAD payload padding length (`pad_min..=128`).
    pub pad_max: u16,
    /// Inter-arrival micro-jitter ceiling in milliseconds (`0..=80`).
    pub iat_jitter_ms: u16,
    /// Hole-punch burst packet count per candidate (`1..=4`).
    pub burst_count: u8,
    /// USENIX'23 compliant preamble shaping strategy.
    pub preamble_mode: PreambleMode,
}

impl Default for ObfGenome {
    fn default() -> Self {
        Self::default_baseline()
    }
}

impl ObfGenome {
    /// Conservative baseline genome matching the initial `ObfConfig` defaults.
    pub fn default_baseline() -> Self {
        Self {
            junk_count: 3,
            junk_min: 32,
            junk_max: 128,
            pad_min: 0,
            pad_max: 48,
            iat_jitter_ms: 8,
            burst_count: 2,
            preamble_mode: PreambleMode::AdaptiveLowEntropy,
        }
    }

    /// Enforce all safe bounds in place and guarantee `min <= max`.
    pub fn clamp(&mut self) {
        self.junk_count = self.junk_count.clamp(MIN_JUNK_COUNT, MAX_JUNK_COUNT);
        self.junk_min = self.junk_min.clamp(MIN_JUNK_LEN, MAX_JUNK_LEN);
        self.junk_max = self.junk_max.clamp(self.junk_min, MAX_JUNK_LEN);
        self.pad_min = self.pad_min.clamp(MIN_PAD_LEN, MAX_PAD_LEN);
        self.pad_max = self.pad_max.clamp(self.pad_min, MAX_PAD_LEN);
        self.iat_jitter_ms = self.iat_jitter_ms.clamp(MIN_IAT_JITTER_MS, MAX_IAT_JITTER_MS);
        self.burst_count = self.burst_count.clamp(MIN_BURST_COUNT, MAX_BURST_COUNT);
    }

    /// Return a safely clamped copy of this genome.
    pub fn clamped(mut self) -> Self {
        self.clamp();
        self
    }

    /// Sample a random genome strictly within safe parameter bounds.
    pub fn random(rng: &mut impl RngCore) -> Self {
        let mut sm = SplitMix64::new(rng.next_u64());
        let junk_count = sm.gen_range_u8(MIN_JUNK_COUNT, MAX_JUNK_COUNT);
        let junk_min = sm.gen_range_u16(MIN_JUNK_LEN, MAX_JUNK_LEN);
        let junk_max = sm.gen_range_u16(junk_min, MAX_JUNK_LEN);
        let pad_min = sm.gen_range_u16(MIN_PAD_LEN, 64);
        let pad_max = sm.gen_range_u16(pad_min, MAX_PAD_LEN);
        let iat_jitter_ms = sm.gen_range_u16(MIN_IAT_JITTER_MS, MAX_IAT_JITTER_MS);
        let burst_count = sm.gen_range_u8(MIN_BURST_COUNT, MAX_BURST_COUNT);
        let preamble_mode = PreambleMode::from_u8(sm.gen_range_u8(0, 3));
        Self {
            junk_count,
            junk_min,
            junk_max,
            pad_min,
            pad_max,
            iat_jitter_ms,
            burst_count,
            preamble_mode,
        }
        .clamped()
    }

    /// Uniform gene crossover with another genome. Result is clamped.
    pub fn crossover(&self, other: &Self, rng: &mut impl RngCore) -> Self {
        let mask = rng.next_u64();
        let child = Self {
            junk_count: if (mask & (1 << 0)) == 0 { self.junk_count } else { other.junk_count },
            junk_min: if (mask & (1 << 1)) == 0 { self.junk_min } else { other.junk_min },
            junk_max: if (mask & (1 << 2)) == 0 { self.junk_max } else { other.junk_max },
            pad_min: if (mask & (1 << 3)) == 0 { self.pad_min } else { other.pad_min },
            pad_max: if (mask & (1 << 4)) == 0 { self.pad_max } else { other.pad_max },
            iat_jitter_ms: if (mask & (1 << 5)) == 0 {
                self.iat_jitter_ms
            } else {
                other.iat_jitter_ms
            },
            burst_count: if (mask & (1 << 6)) == 0 {
                self.burst_count
            } else {
                other.burst_count
            },
            preamble_mode: if (mask & (1 << 7)) == 0 {
                self.preamble_mode
            } else {
                other.preamble_mode
            },
        };
        child.clamped()
    }

    /// Mutate individual genes independently with probability `rate` (`0.0..=1.0`).
    /// Always finishes with `clamp()`.
    pub fn mutate(&mut self, rate: f64, rng: &mut impl RngCore) {
        let p = rate.clamp(0.0, 1.0);
        let mut sm = SplitMix64::new(rng.next_u64());

        if sm.next_f64() < p {
            let delta = (sm.gen_range_u8(0, 2) as i16) - 1;
            self.junk_count = ((self.junk_count as i16) + delta).max(0) as u8;
        }
        if sm.next_f64() < p {
            let delta = (sm.gen_range_u16(0, 48) as i32) - 24;
            self.junk_min = ((self.junk_min as i32) + delta).max(0) as u16;
        }
        if sm.next_f64() < p {
            let delta = (sm.gen_range_u16(0, 64) as i32) - 32;
            self.junk_max = ((self.junk_max as i32) + delta).max(0) as u16;
        }
        if sm.next_f64() < p {
            let delta = (sm.gen_range_u16(0, 32) as i32) - 16;
            self.pad_min = ((self.pad_min as i32) + delta).max(0) as u16;
        }
        if sm.next_f64() < p {
            let delta = (sm.gen_range_u16(0, 48) as i32) - 24;
            self.pad_max = ((self.pad_max as i32) + delta).max(0) as u16;
        }
        if sm.next_f64() < p {
            let delta = (sm.gen_range_u16(0, 24) as i32) - 12;
            self.iat_jitter_ms = ((self.iat_jitter_ms as i32) + delta).max(0) as u16;
        }
        if sm.next_f64() < p {
            let delta = (sm.gen_range_u8(0, 2) as i16) - 1;
            self.burst_count = ((self.burst_count as i16) + delta).max(1) as u8;
        }
        if sm.next_f64() < p {
            self.preamble_mode = PreambleMode::from_u8(sm.gen_range_u8(0, 3));
        }

        self.clamp();
    }

    /// Apply preamble junk, padding, timing jitter, burst, and preamble shaping
    /// parameters onto an existing `ObfConfig` without modifying its PSK-derived
    /// magic headers or header mask key.
    pub fn apply_to_obf_config(&self, cfg: &mut ObfConfig) {
        let safe = self.clamped();
        cfg.junk_count = safe.junk_count;
        cfg.junk_min = safe.junk_min as usize;
        cfg.junk_max = safe.junk_max as usize;
        cfg.pad_min = safe.pad_min as usize;
        cfg.pad_max = safe.pad_max as usize;
        cfg.iat_jitter_ms = safe.iat_jitter_ms;
        cfg.burst_count = safe.burst_count;
        cfg.preamble_mode = safe.preamble_mode;
    }

    /// Compact single-line diagnostic summary for logs and runtime introspection.
    pub fn summary(&self) -> String {
        let safe = self.clamped();
        format!(
            "junk={}({}..{}) pad=({}..{}) iat={}ms burst={} mode={}",
            safe.junk_count,
            safe.junk_min,
            safe.junk_max,
            safe.pad_min,
            safe.pad_max,
            safe.iat_jitter_ms,
            safe.burst_count,
            safe.preamble_mode.as_str()
        )
    }
}

/// Real-world or simulated probe telemetry evaluated for a candidate `ObfGenome`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FitnessSample {
    pub rtt_ms: u32,
    pub loss_pct: f32,
    pub jitter_ms: u32,
    pub handshake_ok: bool,
    pub blocked_signal: bool,
}

/// Compute scalar fitness balancing censorship resistance (stealth diversity,
/// handshake reliability, zero block signal) against weak-network latency and overhead.
pub fn score_fitness(genome: &ObfGenome, sample: &FitnessSample) -> f64 {
    let g = genome.clamped();
    let loss = (sample.loss_pct as f64).clamp(0.0, 100.0);
    let rtt = sample.rtt_ms as f64;
    let jitter = sample.jitter_ms as f64;

    let mut score = if sample.handshake_ok { 120.0 } else { -120.0 };
    if sample.blocked_signal {
        score -= 160.0;
    }

    // Weak-network penalties (lower RTT, loss, and jitter win).
    score -= rtt * 0.25;
    score -= loss * 2.5;
    score -= jitter * 0.6;

    // Anti-DPI shape-diversity bonus (bounded so stealth never blindly dominates latency).
    let junk_spread = (g.junk_max.saturating_sub(g.junk_min)) as f64;
    let pad_spread = (g.pad_max.saturating_sub(g.pad_min)) as f64;
    let stealth_bonus = (g.junk_count as f64) * 2.0
        + (junk_spread / 32.0).min(4.0)
        + (pad_spread / 24.0).min(4.0)
        + ((g.iat_jitter_ms as f64) / 20.0).min(2.5);

    // Mild bandwidth/latency overhead penalty for excessively heavy parameters.
    let overhead_penalty = (g.pad_max as f64) * 0.04
        + (g.iat_jitter_ms as f64) * 0.12
        + ((g.burst_count.saturating_sub(1)) as f64) * 1.2;

    score + stealth_bonus - overhead_penalty
}

/// Generational evolutionary optimizer over `ObfGenome` populations.
/// Guarantees monotonic preservation of the best-ever genome via elitism.
#[derive(Debug, Clone)]
pub struct EvolutionaryEngine {
    population: Vec<(ObfGenome, f64)>,
    generation: u32,
    elitism: usize,
    tournament_k: usize,
    mutation_rate: f64,
    rng: SplitMix64,
    best_ever: (ObfGenome, f64),
}

impl EvolutionaryEngine {
    /// Initialize a reproducible population with default genetic parameters.
    pub fn new_seeded(seed: u64, pop_size: usize) -> Self {
        Self::new_with_config(seed, pop_size, 2, 3, 0.25)
    }

    /// Initialize a reproducible population with explicit elitism, tournament size,
    /// and mutation rate.
    pub fn new_with_config(
        seed: u64,
        pop_size: usize,
        elitism: usize,
        tournament_k: usize,
        mutation_rate: f64,
    ) -> Self {
        let size = pop_size.max(4);
        let elite = elitism.clamp(1, size.saturating_sub(1));
        let k = tournament_k.clamp(2, size);
        let mut rng = SplitMix64::new(seed);
        let mut population = Vec::with_capacity(size);

        // Seed slot 0 with the known-good baseline genome for safe cold start.
        let baseline = ObfGenome::default_baseline();
        population.push((baseline, f64::NEG_INFINITY));
        for _ in 1..size {
            population.push((ObfGenome::random(&mut rng), f64::NEG_INFINITY));
        }

        Self {
            population,
            generation: 0,
            elitism: elite,
            tournament_k: k,
            mutation_rate: mutation_rate.clamp(0.0, 1.0),
            rng,
            best_ever: (baseline, f64::NEG_INFINITY),
        }
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn population(&self) -> &[(ObfGenome, f64)] {
        &self.population
    }

    /// Best evaluated genome seen so far (never regresses across generations).
    pub fn best(&self) -> (&ObfGenome, f64) {
        (&self.best_ever.0, self.best_ever.1)
    }

    pub fn best_genome(&self) -> ObfGenome {
        self.best_ever.0
    }

    /// Arithmetic mean fitness across the current evaluated population.
    pub fn avg_fitness(&self) -> f64 {
        if self.population.is_empty() {
            return f64::NEG_INFINITY;
        }
        let sum: f64 = self.population.iter().map(|(_, s)| *s).sum();
        sum / (self.population.len() as f64)
    }

    /// Evaluate every genome in the current population using `evaluator` and update `best_ever`.
    pub fn evaluate_with<F>(&mut self, mut evaluator: F)
    where
        F: FnMut(&ObfGenome) -> FitnessSample,
    {
        for (genome, fitness) in &mut self.population {
            genome.clamp();
            let sample = evaluator(genome);
            let score = score_fitness(genome, &sample);
            *fitness = score;
            if score > self.best_ever.1 {
                self.best_ever = (*genome, score);
            }
        }
    }

    fn select_tournament(&mut self) -> ObfGenome {
        let len = self.population.len();
        let mut best_idx = self.rng.gen_range_usize(0, len - 1);
        let mut best_score = self.population[best_idx].1;
        for _ in 1..self.tournament_k {
            let idx = self.rng.gen_range_usize(0, len - 1);
            let score = self.population[idx].1;
            if score > best_score {
                best_idx = idx;
                best_score = score;
            }
        }
        self.population[best_idx].0
    }

    /// Produce the next generation via elitism, tournament selection, crossover, and mutation.
    /// Does not require an immediate evaluator; call `evaluate_with` afterwards to score offspring.
    pub fn evolve_generation(&mut self) {
        self.population
            .sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

        let target_len = self.population.len();
        let mut next_pop = Vec::with_capacity(target_len);

        // Always keep the top `elitism` genomes unchanged.
        for i in 0..self.elitism.min(target_len) {
            next_pop.push(self.population[i]);
        }

        // Fill remaining slots with tournament-selected crossover + mutated offspring.
        while next_pop.len() < target_len {
            let parent_a = self.select_tournament();
            let parent_b = self.select_tournament();
            let mut child = parent_a.crossover(&parent_b, &mut self.rng);
            child.mutate(self.mutation_rate, &mut self.rng);
            next_pop.push((child, f64::NEG_INFINITY));
        }

        self.population = next_pop;
        self.generation = self.generation.saturating_add(1);
    }

    /// Convenience helper: evolve one generation and immediately evaluate it with `evaluator`.
    pub fn step_with<F>(&mut self, evaluator: F)
    where
        F: FnMut(&ObfGenome) -> FitnessSample,
    {
        self.evolve_generation();
        self.evaluate_with(evaluator);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_genome_in_bounds(g: &ObfGenome) {
        assert!(g.junk_count <= MAX_JUNK_COUNT);
        assert!(g.junk_min >= MIN_JUNK_LEN && g.junk_min <= MAX_JUNK_LEN);
        assert!(g.junk_max >= g.junk_min && g.junk_max <= MAX_JUNK_LEN);
        assert!(g.pad_min <= MAX_PAD_LEN);
        assert!(g.pad_max >= g.pad_min && g.pad_max <= MAX_PAD_LEN);
        assert!(g.iat_jitter_ms <= MAX_IAT_JITTER_MS);
        assert!(g.burst_count >= MIN_BURST_COUNT && g.burst_count <= MAX_BURST_COUNT);
    }

    #[test]
    fn clamping_enforces_safe_bounds() {
        let mut g = ObfGenome {
            junk_count: 250,
            junk_min: 999,
            junk_max: 4,
            pad_min: 500,
            pad_max: 1,
            iat_jitter_ms: 9999,
            burst_count: 0,
            preamble_mode: PreambleMode::MimicQuic,
        };
        g.clamp();
        assert_genome_in_bounds(&g);
        assert_eq!(g.junk_count, MAX_JUNK_COUNT);
        assert_eq!(g.junk_min, MAX_JUNK_LEN);
        assert_eq!(g.junk_max, MAX_JUNK_LEN);
        assert_eq!(g.pad_min, MAX_PAD_LEN);
        assert_eq!(g.pad_max, MAX_PAD_LEN);
        assert_eq!(g.iat_jitter_ms, MAX_IAT_JITTER_MS);
        assert_eq!(g.burst_count, MIN_BURST_COUNT);

        let mut g2 = ObfGenome {
            junk_min: 0,
            junk_max: 8,
            burst_count: 99,
            ..ObfGenome::default_baseline()
        };
        g2.clamp();
        assert_genome_in_bounds(&g2);
        assert_eq!(g2.junk_min, MIN_JUNK_LEN);
        assert_eq!(g2.junk_max, MIN_JUNK_LEN);
        assert_eq!(g2.burst_count, MAX_BURST_COUNT);
    }

    #[test]
    fn apply_to_obf_config_preserves_headers() {
        let psk = [0x42u8; 32];
        let mut cfg = ObfConfig::derive_from_psk(&psk);
        let original_headers = (cfg.h1, cfg.h2, cfg.h3, cfg.h4);
        let original_mask_key = cfg.header_mask_key;

        let genome = ObfGenome {
            junk_count: 4,
            junk_min: 40,
            junk_max: 160,
            pad_min: 12,
            pad_max: 64,
            iat_jitter_ms: 15,
            burst_count: 3,
            preamble_mode: PreambleMode::MimicDns,
        };
        genome.apply_to_obf_config(&mut cfg);

        assert_eq!((cfg.h1, cfg.h2, cfg.h3, cfg.h4), original_headers);
        assert_eq!(cfg.header_mask_key, original_mask_key);
        assert_eq!(cfg.junk_count, 4);
        assert_eq!(cfg.junk_min, 40);
        assert_eq!(cfg.junk_max, 160);
        assert_eq!(cfg.pad_min, 12);
        assert_eq!(cfg.pad_max, 64);
        assert_eq!(cfg.iat_jitter_ms, 15);
        assert_eq!(cfg.burst_count, 3);
        assert_eq!(cfg.preamble_mode, PreambleMode::MimicDns);
        assert!(genome.summary().contains("junk=4(40..160)"));
        assert!(genome.summary().contains("mode=dns"));
    }

    /// Simulated harsh DPI + weak-network environment:
    /// - Too little obfuscation (low junk/spread/jitter) triggers DPI blocking.
    /// - Insufficient burst count under high loss degrades handshake success.
    /// - Excessive padding and IAT jitter add extra RTT/jitter overhead.
    fn simulate_harsh_network(g: &ObfGenome) -> FitnessSample {
        let junk_spread = g.junk_max.saturating_sub(g.junk_min);
        let pad_spread = g.pad_max.saturating_sub(g.pad_min);

        let stealth_ok = g.junk_count >= 2
            && junk_spread >= 48
            && pad_spread >= 24
            && g.iat_jitter_ms >= 10
            && g.iat_jitter_ms <= 36;
        let blocked_signal = !stealth_ok;
        let handshake_ok = !blocked_signal && g.burst_count >= 2;

        let base_rtt = 65u32;
        let overhead_rtt = (g.iat_jitter_ms as u32) + (g.pad_max as u32 / 8) + (g.junk_count as u32 * 3);
        let rtt_ms = if handshake_ok {
            base_rtt + overhead_rtt
        } else {
            280 + overhead_rtt
        };

        let loss_pct = if blocked_signal {
            35.0
        } else if g.burst_count >= 3 {
            1.5
        } else if g.burst_count == 2 {
            4.0
        } else {
            14.0
        };

        let jitter_ms = if blocked_signal {
            45
        } else {
            6 + (g.iat_jitter_ms / 4) as u32
        };

        FitnessSample {
            rtt_ms,
            loss_pct,
            jitter_ms,
            handshake_ok,
            blocked_signal,
        }
    }

    #[test]
    fn multi_generation_evolution_improves_under_lossy_blocked_env() {
        let mut engine = EvolutionaryEngine::new_seeded(0xDEAD_BEEF_CAFE_2026, 24);
        engine.evaluate_with(simulate_harsh_network);

        let init_best = engine.best().1;
        let init_avg = engine.avg_fitness();
        let mut prev_best = init_best;

        for _ in 0..25 {
            engine.step_with(simulate_harsh_network);
            let cur_best = engine.best().1;
            assert!(
                cur_best >= prev_best,
                "elitism invariant violated: {cur_best} < {prev_best}"
            );
            prev_best = cur_best;
        }

        let final_best = engine.best().1;
        let final_avg = engine.avg_fitness();
        let winner = engine.best_genome();
        let winner_sample = simulate_harsh_network(&winner);

        assert_genome_in_bounds(&winner);
        assert!(winner_sample.handshake_ok, "winner must establish handshake");
        assert!(!winner_sample.blocked_signal, "winner must evade DPI block");
        assert!(
            final_best > init_best + 20.0 || init_best > 60.0,
            "expected best fitness improvement: init={init_best}, final={final_best}"
        );
        assert!(
            final_avg > init_avg + 50.0,
            "expected significant avg fitness convergence: init={init_avg}, final={final_avg}"
        );
        for (g, _) in engine.population() {
            assert_genome_in_bounds(g);
        }
    }

    #[test]
    fn deterministic_seed_reproduces_identical_evolution() {
        let mut a = EvolutionaryEngine::new_seeded(123456789, 16);
        let mut b = EvolutionaryEngine::new_seeded(123456789, 16);
        a.evaluate_with(simulate_harsh_network);
        b.evaluate_with(simulate_harsh_network);
        for _ in 0..10 {
            a.step_with(simulate_harsh_network);
            b.step_with(simulate_harsh_network);
        }
        assert_eq!(a.best_genome(), b.best_genome());
        assert!((a.best().1 - b.best().1).abs() < 1e-12);
        assert_eq!(a.generation(), 10);
    }
}
