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

pub const MAX_TREE_DEPTH: usize = 3;
pub const MAX_TREE_NODES: usize = 6;
pub const MAX_TOTAL_AMPLIFICATION: u8 = 4;
pub const MAX_MICRO_DELAY_MS: u16 = 40;
pub const MAX_DUPLICATE_CONTROL: u8 = 2;
pub const MAX_SPLIT_PREFIX: u8 = 64;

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

// ============================================================================
// P2-1: Clean-room Geneva-inspired Constrained Action Tree + Pareto Evolution
// ============================================================================

/// Primitive packet-shaping action inside a bounded `ActionTree`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionNode {
    /// Emit `0..=4` shaped preamble packets before handshake initiation.
    SendPreamble { mode: PreambleMode, count: u8 },
    /// Apply trailing AEAD payload padding in `min..=max` (`0..=128`, `min <= max`).
    PadPayload { min: u16, max: u16 },
    /// Insert bounded micro-delay jitter up to `0..=40` ms.
    MicroDelayMs(u16),
    /// Duplicate handshake/control packets only (`1..=2`).
    DuplicateControl(u8),
    /// Split or hint prefix chunk size (`0..=64` bytes).
    SplitPrefix(u8),
    /// Ordered composition of child actions.
    Sequence(Vec<ActionNode>),
}

impl ActionNode {
    /// Depth of this subtree (`1` for a leaf or empty sequence).
    pub fn depth(&self) -> usize {
        match self {
            Self::Sequence(children) if !children.is_empty() => {
                1 + children.iter().map(Self::depth).max().unwrap_or(0)
            }
            _ => 1,
        }
    }

    /// Total number of nodes in this subtree (including `self`).
    pub fn node_count(&self) -> usize {
        match self {
            Self::Sequence(children) => 1 + children.iter().map(Self::node_count).sum::<usize>(),
            _ => 1,
        }
    }

    /// Extra packet amplification introduced by this subtree:
    /// `sum(SendPreamble.count) + sum(DuplicateControl.saturating_sub(1))`.
    pub fn total_amplification(&self) -> u8 {
        match self {
            Self::SendPreamble { count, .. } => *count,
            Self::DuplicateControl(dup) => dup.saturating_sub(1),
            Self::Sequence(children) => children
                .iter()
                .map(Self::total_amplification)
                .fold(0u8, |acc, v| acc.saturating_add(v)),
            _ => 0,
        }
    }

    fn clamp_leaves(&mut self) {
        match self {
            Self::SendPreamble { count, .. } => {
                *count = (*count).clamp(MIN_JUNK_COUNT, MAX_JUNK_COUNT);
            }
            Self::PadPayload { min, max } => {
                *min = (*min).clamp(MIN_PAD_LEN, MAX_PAD_LEN);
                *max = (*max).clamp(*min, MAX_PAD_LEN);
            }
            Self::MicroDelayMs(ms) => {
                *ms = (*ms).min(MAX_MICRO_DELAY_MS);
            }
            Self::DuplicateControl(dup) => {
                *dup = (*dup).clamp(1, MAX_DUPLICATE_CONTROL);
            }
            Self::SplitPrefix(bytes) => {
                *bytes = (*bytes).min(MAX_SPLIT_PREFIX);
            }
            Self::Sequence(children) => {
                for c in children {
                    c.clamp_leaves();
                }
            }
        }
    }

    fn enforce_depth(&mut self, current_depth: usize) {
        if let Self::Sequence(children) = self {
            if current_depth >= MAX_TREE_DEPTH {
                // Collapse deeper sequence into its first leaf (or a no-op pad).
                let leaf = first_leaf(children).unwrap_or(ActionNode::PadPayload { min: 0, max: 0 });
                *self = leaf;
                return;
            }
            for child in children.iter_mut() {
                child.enforce_depth(current_depth + 1);
            }
            // Remove empty nested sequences and unwrap single-element sequences.
            children.retain(|c| !matches!(c, Self::Sequence(v) if v.is_empty()));
            if children.len() == 1 {
                if let Some(only) = children.pop() {
                    *self = only;
                }
            }
        }
    }

    fn enforce_node_budget(&mut self, budget: &mut usize) -> bool {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        if let Self::Sequence(children) = self {
            let mut kept = Vec::with_capacity(children.len());
            for mut child in children.drain(..) {
                if *budget == 0 {
                    break;
                }
                if child.enforce_node_budget(budget) {
                    kept.push(child);
                }
            }
            if kept.is_empty() {
                *self = ActionNode::PadPayload { min: 0, max: 0 };
            } else if kept.len() == 1 {
                *self = kept.pop().unwrap();
            } else {
                *children = kept;
            }
        }
        true
    }

    fn enforce_amplification(&mut self, remaining: &mut u8) {
        match self {
            Self::SendPreamble { count, .. } => {
                if *count > *remaining {
                    *count = *remaining;
                }
                *remaining = remaining.saturating_sub(*count);
            }
            Self::DuplicateControl(dup) => {
                let extra = dup.saturating_sub(1);
                if extra > *remaining {
                    *dup = 1 + *remaining;
                }
                *remaining = remaining.saturating_sub(dup.saturating_sub(1));
            }
            Self::Sequence(children) => {
                for child in children {
                    child.enforce_amplification(remaining);
                }
            }
            _ => {}
        }
    }

    fn validate_inner(&self, depth: usize) -> Result<(), String> {
        if depth > MAX_TREE_DEPTH {
            return Err(format!("tree depth {depth} exceeds MAX_TREE_DEPTH ({MAX_TREE_DEPTH})"));
        }
        match self {
            Self::SendPreamble { count, .. } => {
                if *count > MAX_JUNK_COUNT {
                    return Err(format!("SendPreamble count {count} exceeds {MAX_JUNK_COUNT}"));
                }
            }
            Self::PadPayload { min, max } => {
                if *min > MAX_PAD_LEN || *max > MAX_PAD_LEN || *min > *max {
                    return Err(format!("invalid PadPayload range ({min}..={max})"));
                }
            }
            Self::MicroDelayMs(ms) => {
                if *ms > MAX_MICRO_DELAY_MS {
                    return Err(format!("MicroDelayMs {ms} exceeds {MAX_MICRO_DELAY_MS}"));
                }
            }
            Self::DuplicateControl(dup) => {
                if *dup < 1 || *dup > MAX_DUPLICATE_CONTROL {
                    return Err(format!(
                        "DuplicateControl {dup} outside 1..={MAX_DUPLICATE_CONTROL}"
                    ));
                }
            }
            Self::SplitPrefix(bytes) => {
                if *bytes > MAX_SPLIT_PREFIX {
                    return Err(format!("SplitPrefix {bytes} exceeds {MAX_SPLIT_PREFIX}"));
                }
            }
            Self::Sequence(children) => {
                for child in children {
                    child.validate_inner(depth + 1)?;
                }
            }
        }
        Ok(())
    }

    fn random_leaf(sm: &mut SplitMix64) -> Self {
        match sm.gen_range_u8(0, 4) {
            0 => Self::SendPreamble {
                mode: PreambleMode::from_u8(sm.gen_range_u8(0, 3)),
                count: sm.gen_range_u8(MIN_JUNK_COUNT, MAX_JUNK_COUNT),
            },
            1 => {
                let min = sm.gen_range_u16(MIN_PAD_LEN, 64);
                let max = sm.gen_range_u16(min, MAX_PAD_LEN);
                Self::PadPayload { min, max }
            }
            2 => Self::MicroDelayMs(sm.gen_range_u16(0, MAX_MICRO_DELAY_MS)),
            3 => Self::DuplicateControl(sm.gen_range_u8(1, MAX_DUPLICATE_CONTROL)),
            _ => Self::SplitPrefix(sm.gen_range_u8(0, MAX_SPLIT_PREFIX)),
        }
    }

    fn mutate_leaf(&mut self, sm: &mut SplitMix64) {
        match self {
            Self::SendPreamble { mode, count } => {
                if sm.next_f64() < 0.5 {
                    *mode = PreambleMode::from_u8(sm.gen_range_u8(0, 3));
                } else {
                    let delta = (sm.gen_range_u8(0, 2) as i16) - 1;
                    *count = ((*count as i16) + delta).clamp(0, MAX_JUNK_COUNT as i16) as u8;
                }
            }
            Self::PadPayload { min, max } => {
                let dm = (sm.gen_range_u16(0, 32) as i32) - 16;
                let dx = (sm.gen_range_u16(0, 48) as i32) - 24;
                *min = ((*min as i32) + dm).clamp(0, MAX_PAD_LEN as i32) as u16;
                *max = ((*max as i32) + dx).clamp(*min as i32, MAX_PAD_LEN as i32) as u16;
            }
            Self::MicroDelayMs(ms) => {
                let delta = (sm.gen_range_u16(0, 20) as i32) - 10;
                *ms = ((*ms as i32) + delta).clamp(0, MAX_MICRO_DELAY_MS as i32) as u16;
            }
            Self::DuplicateControl(dup) => {
                *dup = if *dup == 1 { 2 } else { 1 };
            }
            Self::SplitPrefix(bytes) => {
                let delta = (sm.gen_range_u16(0, 32) as i32) - 16;
                *bytes = ((*bytes as i32) + delta).clamp(0, MAX_SPLIT_PREFIX as i32) as u8;
            }
            Self::Sequence(_) => {}
        }
    }

    fn summary(&self) -> String {
        match self {
            Self::SendPreamble { mode, count } => format!("preamble({}:{})", mode.as_str(), count),
            Self::PadPayload { min, max } => format!("pad({}..{})", min, max),
            Self::MicroDelayMs(ms) => format!("delay({}ms)", ms),
            Self::DuplicateControl(dup) => format!("dupctl({})", dup),
            Self::SplitPrefix(bytes) => format!("split({})", bytes),
            Self::Sequence(children) => {
                let inner: Vec<String> = children.iter().map(Self::summary).collect();
                format!("seq[{}]", inner.join(" -> "))
            }
        }
    }
}

fn first_leaf(nodes: &[ActionNode]) -> Option<ActionNode> {
    for n in nodes {
        match n {
            ActionNode::Sequence(children) => {
                if let Some(leaf) = first_leaf(children) {
                    return Some(leaf);
                }
            }
            leaf => return Some(leaf.clone()),
        }
    }
    None
}

fn collect_leaves<'a>(node: &'a ActionNode, out: &mut Vec<&'a ActionNode>) {
    match node {
        ActionNode::Sequence(children) => {
            for c in children {
                collect_leaves(c, out);
            }
        }
        leaf => out.push(leaf),
    }
}

/// Bounded, evolvable packet-shaping action tree.
/// Guarantees `depth <= MAX_TREE_DEPTH`, `node_count <= MAX_TREE_NODES`, and
/// `total_amplification <= MAX_TOTAL_AMPLIFICATION` after `sanitize()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionTree {
    pub root: ActionNode,
}

impl Default for ActionTree {
    fn default() -> Self {
        Self::default_baseline()
    }
}

impl ActionTree {
    /// Construct an `ActionTree` and immediately sanitize all safety bounds.
    pub fn new(root: ActionNode) -> Self {
        let mut tree = Self { root };
        tree.sanitize();
        tree
    }

    /// Safe baseline tree aligned with `ObfGenome::default_baseline()`.
    pub fn default_baseline() -> Self {
        Self::new(ActionNode::Sequence(vec![
            ActionNode::SendPreamble {
                mode: PreambleMode::AdaptiveLowEntropy,
                count: 2,
            },
            ActionNode::PadPayload { min: 0, max: 48 },
            ActionNode::MicroDelayMs(8),
        ]))
    }

    pub fn root(&self) -> &ActionNode {
        &self.root
    }

    pub fn depth(&self) -> usize {
        self.root.depth()
    }

    pub fn node_count(&self) -> usize {
        self.root.node_count()
    }

    pub fn total_amplification(&self) -> u8 {
        self.root.total_amplification()
    }

    /// Enforce all hard safety invariants in place.
    pub fn sanitize(&mut self) {
        self.root.clamp_leaves();
        self.root.enforce_depth(1);
        let mut budget = MAX_TREE_NODES;
        self.root.enforce_node_budget(&mut budget);
        self.root.enforce_depth(1);
        let mut remaining_amp = MAX_TOTAL_AMPLIFICATION;
        self.root.enforce_amplification(&mut remaining_amp);
        self.root.clamp_leaves();
    }

    /// Verify all hard safety invariants without mutating `self`.
    pub fn validate(&self) -> Result<(), String> {
        self.root.validate_inner(1)?;
        let nodes = self.node_count();
        if nodes > MAX_TREE_NODES {
            return Err(format!(
                "tree node count {nodes} exceeds MAX_TREE_NODES ({MAX_TREE_NODES})"
            ));
        }
        let amp = self.total_amplification();
        if amp > MAX_TOTAL_AMPLIFICATION {
            return Err(format!(
                "total amplification {amp} exceeds MAX_TOTAL_AMPLIFICATION ({MAX_TOTAL_AMPLIFICATION})"
            ));
        }
        Ok(())
    }

    /// Sample a random sanitized `ActionTree`.
    pub fn random(rng: &mut impl RngCore) -> Self {
        let mut sm = SplitMix64::new(rng.next_u64());
        let root = match sm.gen_range_u8(0, 3) {
            0 => ActionNode::random_leaf(&mut sm),
            1 | 2 => {
                let len = sm.gen_range_usize(2, 4);
                let children = (0..len).map(|_| ActionNode::random_leaf(&mut sm)).collect();
                ActionNode::Sequence(children)
            }
            _ => {
                // Depth-3 bounded sequence.
                let inner_len = sm.gen_range_usize(2, 3);
                let inner = ActionNode::Sequence(
                    (0..inner_len)
                        .map(|_| ActionNode::random_leaf(&mut sm))
                        .collect(),
                );
                let outer_leaf = ActionNode::random_leaf(&mut sm);
                ActionNode::Sequence(vec![inner, outer_leaf])
            }
        };
        Self::new(root)
    }

    /// Combine two trees by splicing leaves from both parents and sanitizing.
    pub fn crossover(&self, other: &Self, rng: &mut impl RngCore) -> Self {
        let mut sm = SplitMix64::new(rng.next_u64());
        let mut a_leaves = Vec::new();
        let mut b_leaves = Vec::new();
        collect_leaves(&self.root, &mut a_leaves);
        collect_leaves(&other.root, &mut b_leaves);

        if a_leaves.is_empty() && b_leaves.is_empty() {
            return Self::default_baseline();
        }
        if a_leaves.is_empty() {
            return other.clone();
        }
        if b_leaves.is_empty() {
            return self.clone();
        }

        let target_len = sm.gen_range_usize(1, 5);
        let mut children = Vec::with_capacity(target_len);
        for _ in 0..target_len {
            let pick = if sm.next_f64() < 0.5 {
                let idx = sm.gen_range_usize(0, a_leaves.len() - 1);
                a_leaves[idx].clone()
            } else {
                let idx = sm.gen_range_usize(0, b_leaves.len() - 1);
                b_leaves[idx].clone()
            };
            children.push(pick);
        }

        let root = if children.len() == 1 {
            children.pop().unwrap()
        } else if sm.next_f64() < 0.25 && children.len() >= 3 {
            let tail = children.pop().unwrap();
            ActionNode::Sequence(vec![ActionNode::Sequence(children), tail])
        } else {
            ActionNode::Sequence(children)
        };
        Self::new(root)
    }

    /// Mutate the tree in place with probability `rate`, always ending with `sanitize()`.
    pub fn mutate(&mut self, rate: f64, rng: &mut impl RngCore) {
        let p = rate.clamp(0.0, 1.0);
        let mut sm = SplitMix64::new(rng.next_u64());

        fn mutate_node(node: &mut ActionNode, p: f64, sm: &mut SplitMix64) {
            match node {
                ActionNode::Sequence(children) => {
                    for child in children.iter_mut() {
                        mutate_node(child, p, sm);
                    }
                    if sm.next_f64() < p {
                        match sm.gen_range_u8(0, 3) {
                            0 if children.len() < 4 => {
                                children.push(ActionNode::random_leaf(sm));
                            }
                            1 if children.len() > 1 => {
                                let idx = sm.gen_range_usize(0, children.len() - 1);
                                children.remove(idx);
                            }
                            2 if children.len() >= 2 => {
                                let i = sm.gen_range_usize(0, children.len() - 1);
                                let j = sm.gen_range_usize(0, children.len() - 1);
                                children.swap(i, j);
                            }
                            _ => {}
                        }
                    }
                }
                leaf => {
                    if sm.next_f64() < p {
                        if sm.next_f64() < 0.35 {
                            *leaf = ActionNode::random_leaf(sm);
                        } else {
                            leaf.mutate_leaf(sm);
                        }
                    }
                }
            }
        }

        mutate_node(&mut self.root, p, &mut sm);

        // Occasional structural wrap/replace at the root.
        if sm.next_f64() < p * 0.25 {
            match sm.gen_range_u8(0, 2) {
                0 => {
                    let old = self.root.clone();
                    self.root = ActionNode::Sequence(vec![old, ActionNode::random_leaf(&mut sm)]);
                }
                1 => {
                    self.root = ActionNode::random_leaf(&mut sm);
                }
                _ => {
                    let old = self.root.clone();
                    self.root = ActionNode::Sequence(vec![ActionNode::random_leaf(&mut sm), old]);
                }
            }
        }

        self.sanitize();
    }

    /// Lower the action tree into a compatible `ObfGenome` for `ObfConfig`.
    pub fn to_obf_genome(&self) -> ObfGenome {
        let mut leaves = Vec::new();
        collect_leaves(&self.root, &mut leaves);

        let mut genome = ObfGenome {
            junk_count: 0,
            junk_min: 32,
            junk_max: 128,
            pad_min: 0,
            pad_max: 0,
            iat_jitter_ms: 0,
            burst_count: 1,
            preamble_mode: PreambleMode::AdaptiveLowEntropy,
        };

        let mut saw_preamble = false;
        let mut saw_pad = false;

        for leaf in leaves {
            match leaf {
                ActionNode::SendPreamble { mode, count } => {
                    genome.junk_count = genome.junk_count.saturating_add(*count);
                    if !saw_preamble || *count > 0 {
                        genome.preamble_mode = *mode;
                        saw_preamble = true;
                    }
                }
                ActionNode::PadPayload { min, max } => {
                    if !saw_pad {
                        genome.pad_min = *min;
                        genome.pad_max = *max;
                        saw_pad = true;
                    } else {
                        genome.pad_min = genome.pad_min.min(*min);
                        genome.pad_max = genome.pad_max.max(*max);
                    }
                }
                ActionNode::MicroDelayMs(ms) => {
                    genome.iat_jitter_ms = genome.iat_jitter_ms.saturating_add(*ms);
                }
                ActionNode::DuplicateControl(dup) => {
                    genome.burst_count = genome.burst_count.max(*dup);
                }
                ActionNode::SplitPrefix(bytes) => {
                    if *bytes > 0 {
                        let lo = (*bytes as u16).clamp(MIN_JUNK_LEN, MAX_JUNK_LEN);
                        let hi = lo.saturating_add(64).min(MAX_JUNK_LEN);
                        genome.junk_min = genome.junk_min.min(lo);
                        genome.junk_max = genome.junk_max.max(hi);
                    }
                }
                ActionNode::Sequence(_) => {}
            }
        }

        genome.clamped()
    }

    pub fn summary(&self) -> String {
        self.root.summary()
    }
}

/// Multi-objective Pareto fitness vector (higher is better on all 3 axes).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ParetoObjectives {
    pub stealth: f64,
    pub latency: f64,
    pub reliability: f64,
}

impl ParetoObjectives {
    /// Strict Pareto dominance: `>=` on all 3 axes and strictly `>` on at least 1.
    pub fn dominates(&self, other: &Self) -> bool {
        let ge_all = self.stealth >= other.stealth
            && self.latency >= other.latency
            && self.reliability >= other.reliability;
        let gt_any = self.stealth > other.stealth
            || self.latency > other.latency
            || self.reliability > other.reliability;
        ge_all && gt_any
    }

    /// Weighted scalar projection for picking a balanced compromise from a front.
    pub fn balanced_score(&self) -> f64 {
        0.40 * self.stealth + 0.25 * self.latency + 0.35 * self.reliability
    }
}

/// Evaluate an `ActionTree` against a `FitnessSample` across 3 objectives.
/// All returned axes are normalized higher-is-better values in `[0.0, 1.0]`.
pub fn evaluate_pareto(tree: &ActionTree, sample: &FitnessSample) -> ParetoObjectives {
    let g = tree.to_obf_genome();
    let mut leaves = Vec::new();
    collect_leaves(&tree.root, &mut leaves);

    let has_split = leaves
        .iter()
        .any(|l| matches!(l, ActionNode::SplitPrefix(b) if *b > 0));
    let has_dup_ctl = leaves
        .iter()
        .any(|l| matches!(l, ActionNode::DuplicateControl(d) if *d >= 2));

    // 1. Stealth: evasion of block signal + preamble/pad/delay/split diversity.
    let pad_spread = g.pad_max.saturating_sub(g.pad_min) as f64;
    let mut stealth = if sample.blocked_signal { 0.05 } else { 0.50 };
    stealth += (g.junk_count as f64 / MAX_JUNK_COUNT as f64) * 0.18;
    stealth += (pad_spread / 64.0).min(1.0) * 0.16;
    stealth += (g.iat_jitter_ms as f64 / 30.0).min(1.0) * 0.08;
    if has_split {
        stealth += 0.08;
    }
    stealth = stealth.clamp(0.0, 1.0);

    // 2. Latency: lower RTT/jitter and lighter tree overhead win.
    let rtt_penalty = (sample.rtt_ms as f64 / 400.0).clamp(0.0, 0.70);
    let jitter_penalty = (sample.jitter_ms as f64 / 120.0).clamp(0.0, 0.20);
    let overhead_penalty = ((g.iat_jitter_ms as f64 / 80.0) * 0.08)
        + ((tree.total_amplification() as f64 / MAX_TOTAL_AMPLIFICATION as f64) * 0.06)
        + ((g.pad_max as f64 / MAX_PAD_LEN as f64) * 0.04);
    let latency = (1.0 - rtt_penalty - jitter_penalty - overhead_penalty).clamp(0.0, 1.0);

    // 3. Reliability: handshake success, low loss, no DPI block.
    let loss = (sample.loss_pct as f64).clamp(0.0, 100.0);
    let mut reliability = if sample.handshake_ok { 0.90 } else { 0.05 };
    if sample.blocked_signal {
        reliability -= 0.40;
    }
    reliability -= (loss / 100.0) * 0.85;
    if has_dup_ctl && !sample.blocked_signal {
        reliability += 0.08;
    }
    reliability = reliability.clamp(0.0, 1.0);

    ParetoObjectives {
        stealth,
        latency,
        reliability,
    }
}

/// Partition indices into NSGA-II non-dominated fronts (`fronts[0]` is Pareto-optimal).
fn non_dominated_fronts(objs: &[ParetoObjectives]) -> Vec<Vec<usize>> {
    let n = objs.len();
    if n == 0 {
        return Vec::new();
    }
    let mut dominated_by: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut domination_count: Vec<usize> = vec![0; n];
    let mut current_front = Vec::new();

    for i in 0..n {
        for j in 0..n {
            if i == j {
                continue;
            }
            if objs[i].dominates(&objs[j]) {
                dominated_by[i].push(j);
            } else if objs[j].dominates(&objs[i]) {
                domination_count[i] += 1;
            }
        }
        if domination_count[i] == 0 {
            current_front.push(i);
        }
    }

    let mut fronts = Vec::new();
    while !current_front.is_empty() {
        let mut next_front = Vec::new();
        for &i in &current_front {
            for &j in &dominated_by[i] {
                domination_count[j] -= 1;
                if domination_count[j] == 0 {
                    next_front.push(j);
                }
            }
        }
        fronts.push(current_front);
        current_front = next_front;
    }
    fronts
}

/// Compute crowding distance for indices belonging to a single non-dominated front.
fn crowding_distances(front: &[usize], objs: &[ParetoObjectives]) -> Vec<f64> {
    let m = front.len();
    let mut dist = vec![0.0f64; m];
    if m <= 2 {
        dist.fill(f64::INFINITY);
        return dist;
    }

    let axes: [fn(&ParetoObjectives) -> f64; 3] = [|o| o.stealth, |o| o.latency, |o| o.reliability];
    for axis in axes {
        let mut order: Vec<usize> = (0..m).collect();
        order.sort_by(|&a, &b| {
            axis(&objs[front[a]])
                .partial_cmp(&axis(&objs[front[b]]))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let min_v = axis(&objs[front[order[0]]]);
        let max_v = axis(&objs[front[order[m - 1]]]);
        let span = max_v - min_v;

        dist[order[0]] = f64::INFINITY;
        dist[order[m - 1]] = f64::INFINITY;
        if span <= 1e-12 {
            continue;
        }
        for k in 1..(m - 1) {
            if dist[order[k]].is_finite() {
                let next_v = axis(&objs[front[order[k + 1]]]);
                let prev_v = axis(&objs[front[order[k - 1]]]);
                dist[order[k]] += (next_v - prev_v) / span;
            }
        }
    }
    dist
}

/// NSGA-II style multi-objective evolutionary engine over `ActionTree` populations.
#[derive(Debug, Clone)]
pub struct ParetoEvolutionEngine {
    population: Vec<(ActionTree, ParetoObjectives)>,
    generation: u32,
    pop_size: usize,
    mutation_rate: f64,
    evaluated: bool,
    rng: SplitMix64,
}

impl ParetoEvolutionEngine {
    pub fn new_seeded(seed: u64, pop_size: usize) -> Self {
        let size = pop_size.max(4);
        let mut rng = SplitMix64::new(seed);
        let zero = ParetoObjectives {
            stealth: 0.0,
            latency: 0.0,
            reliability: 0.0,
        };
        let mut population = Vec::with_capacity(size);
        population.push((ActionTree::default_baseline(), zero));
        for _ in 1..size {
            population.push((ActionTree::random(&mut rng), zero));
        }

        Self {
            population,
            generation: 0,
            pop_size: size,
            mutation_rate: 0.30,
            evaluated: false,
            rng,
        }
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn population(&self) -> &[(ActionTree, ParetoObjectives)] {
        &self.population
    }

    /// Return all non-dominated `(ActionTree, ParetoObjectives)` entries in the population.
    pub fn pareto_front(&self) -> Vec<&(ActionTree, ParetoObjectives)> {
        let objs: Vec<ParetoObjectives> = self.population.iter().map(|(_, o)| *o).collect();
        let fronts = non_dominated_fronts(&objs);
        if let Some(first) = fronts.first() {
            first.iter().map(|&idx| &self.population[idx]).collect()
        } else {
            Vec::new()
        }
    }

    /// Select the balanced compromise tree from the current Pareto front.
    pub fn best_balanced(&self) -> &ActionTree {
        let front = self.pareto_front();
        front
            .into_iter()
            .max_by(|a, b| {
                a.1.balanced_score()
                    .partial_cmp(&b.1.balanced_score())
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|(tree, _)| tree)
            .unwrap_or(&self.population[0].0)
    }

    /// Evaluate all individuals in the current population.
    pub fn evaluate_with<F>(&mut self, mut evaluator: F)
    where
        F: FnMut(&ActionTree) -> FitnessSample,
    {
        for (tree, obj) in &mut self.population {
            tree.sanitize();
            let sample = evaluator(tree);
            *obj = evaluate_pareto(tree, &sample);
        }
        self.evaluated = true;
    }

    fn select_rank_crowding_tournament(&mut self, ranks: &[usize], crowding: &[f64]) -> ActionTree {
        let len = self.population.len();
        let a = self.rng.gen_range_usize(0, len - 1);
        let b = self.rng.gen_range_usize(0, len - 1);
        let winner = if ranks[a] < ranks[b] {
            a
        } else if ranks[b] < ranks[a] {
            b
        } else if crowding[a] >= crowding[b] {
            a
        } else {
            b
        };
        self.population[winner].0.clone()
    }

    /// Run one NSGA-II generation step: evaluate current population if needed,
    /// breed offspring, evaluate combined pool, and retain the best `pop_size`
    /// individuals by non-dominated rank + crowding distance (Pareto elitism).
    pub fn evaluate_and_step<F>(&mut self, mut evaluator: F)
    where
        F: FnMut(&ActionTree) -> FitnessSample,
    {
        if !self.evaluated {
            self.evaluate_with(&mut evaluator);
        }

        let cur_objs: Vec<ParetoObjectives> = self.population.iter().map(|(_, o)| *o).collect();
        let cur_fronts = non_dominated_fronts(&cur_objs);
        let mut ranks = vec![usize::MAX; self.population.len()];
        let mut crowding = vec![0.0f64; self.population.len()];
        for (r, front) in cur_fronts.iter().enumerate() {
            let cd = crowding_distances(front, &cur_objs);
            for (pos, &idx) in front.iter().enumerate() {
                ranks[idx] = r;
                crowding[idx] = cd[pos];
            }
        }

        // Generate `pop_size` offspring and evaluate them immediately.
        let mut combined = self.population.clone();
        combined.reserve(self.pop_size);
        for _ in 0..self.pop_size {
            let p1 = self.select_rank_crowding_tournament(&ranks, &crowding);
            let p2 = self.select_rank_crowding_tournament(&ranks, &crowding);
            let mut child = p1.crossover(&p2, &mut self.rng);
            child.mutate(self.mutation_rate, &mut self.rng);
            child.sanitize();
            let sample = evaluator(&child);
            let obj = evaluate_pareto(&child, &sample);
            combined.push((child, obj));
        }

        // Elitist survival selection by non-dominated front rank + crowding distance.
        let comb_objs: Vec<ParetoObjectives> = combined.iter().map(|(_, o)| *o).collect();
        let comb_fronts = non_dominated_fronts(&comb_objs);
        let mut next_pop = Vec::with_capacity(self.pop_size);
        for front in comb_fronts {
            if next_pop.len() + front.len() <= self.pop_size {
                for idx in front {
                    next_pop.push(combined[idx].clone());
                }
            } else {
                let cd = crowding_distances(&front, &comb_objs);
                let mut order: Vec<usize> = (0..front.len()).collect();
                order.sort_by(|&a, &b| cd[b].partial_cmp(&cd[a]).unwrap_or(std::cmp::Ordering::Equal));
                let remaining = self.pop_size - next_pop.len();
                for pos in order.into_iter().take(remaining) {
                    next_pop.push(combined[front[pos]].clone());
                }
                break;
            }
        }

        self.population = next_pop;
        self.generation = self.generation.saturating_add(1);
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

    #[test]
    fn action_tree_500_mutations_and_crossovers_preserve_invariants() {
        let mut rng = SplitMix64::new(0xC0DE_2026_500);
        let mut tree_a = ActionTree::random(&mut rng);
        let mut tree_b = ActionTree::random(&mut rng);

        // Intentionally inject out-of-bounds deep nested tree first to test sanitize().
        let mut dirty = ActionTree::new(ActionNode::Sequence(vec![
            ActionNode::Sequence(vec![
                ActionNode::Sequence(vec![
                    ActionNode::SendPreamble {
                        mode: PreambleMode::MimicQuic,
                        count: 250,
                    },
                    ActionNode::DuplicateControl(9),
                ]),
                ActionNode::PadPayload { min: 200, max: 10 },
            ]),
            ActionNode::MicroDelayMs(999),
            ActionNode::SplitPrefix(255),
            ActionNode::SendPreamble {
                mode: PreambleMode::MimicDns,
                count: 4,
            },
        ]));
        dirty.sanitize();
        assert!(dirty.validate().is_ok(), "dirty tree failed: {:?}", dirty.validate());
        assert!(dirty.depth() <= MAX_TREE_DEPTH);
        assert!(dirty.node_count() <= MAX_TREE_NODES);
        assert!(dirty.total_amplification() <= MAX_TOTAL_AMPLIFICATION);

        for iter in 0..500 {
            let mut child = tree_a.crossover(&tree_b, &mut rng);
            child.mutate(0.85, &mut rng);
            assert!(
                child.validate().is_ok(),
                "iter {iter}: invariant violation {:?} in {}",
                child.validate(),
                child.summary()
            );
            assert!(child.depth() <= MAX_TREE_DEPTH);
            assert!(child.node_count() <= MAX_TREE_NODES);
            assert!(child.total_amplification() <= MAX_TOTAL_AMPLIFICATION);

            // Lowering to ObfGenome must always stay within ObfGenome bounds.
            let g = child.to_obf_genome();
            assert_genome_in_bounds(&g);

            if iter % 2 == 0 {
                tree_a = child;
            } else {
                tree_b = child;
            }
        }
    }

    #[test]
    fn pareto_dominance_and_front_ranking_accuracy() {
        let a = ParetoObjectives {
            stealth: 0.9,
            latency: 0.8,
            reliability: 0.9,
        };
        let b = ParetoObjectives {
            stealth: 0.7,
            latency: 0.8,
            reliability: 0.9,
        };
        let c = ParetoObjectives {
            stealth: 0.5,
            latency: 0.95,
            reliability: 0.7,
        };
        let d = ParetoObjectives {
            stealth: 0.4,
            latency: 0.6,
            reliability: 0.5,
        };

        assert!(a.dominates(&b));
        assert!(!b.dominates(&a));
        assert!(!a.dominates(&a)); // strict dominance required
        assert!(!a.dominates(&c)); // c has higher latency
        assert!(!c.dominates(&a)); // a has higher stealth/reliability
        assert!(a.dominates(&d));
        assert!(b.dominates(&d));

        let fronts = non_dominated_fronts(&[a, b, c, d]);
        assert_eq!(fronts.len(), 3);
        assert!(fronts[0].contains(&0) && fronts[0].contains(&2));
        assert_eq!(fronts[1], vec![1]);
        assert_eq!(fronts[2], vec![3]);
    }

    /// Simulated stateful DPI classifier:
    /// - Blocks pure high-entropy / unshaped first packet (`junk_count == 0` or no `SendPreamble`)
    /// - Blocks fixed-length packets (`pad_max - pad_min < 16`)
    fn simulate_stateful_dpi(tree: &ActionTree) -> FitnessSample {
        let g = tree.to_obf_genome();
        let mut leaves = Vec::new();
        collect_leaves(&tree.root, &mut leaves);

        let has_preamble = leaves.iter().any(|l| {
            matches!(
                l,
                ActionNode::SendPreamble { count, .. } if *count >= 1
            )
        });
        let has_var_pad = g.pad_max.saturating_sub(g.pad_min) >= 16;

        let blocked_signal = !has_preamble || !has_var_pad;
        let handshake_ok = !blocked_signal;

        let rtt_ms = if handshake_ok {
            50 + (g.iat_jitter_ms as u32) + (g.pad_max as u32 / 10) + (tree.total_amplification() as u32 * 4)
        } else {
            320 + (g.iat_jitter_ms as u32)
        };
        let loss_pct = if blocked_signal {
            45.0
        } else if g.burst_count >= 2 {
            1.5
        } else {
            4.5
        };
        let jitter_ms = if blocked_signal {
            50
        } else {
            5 + (g.iat_jitter_ms / 4) as u32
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
    fn pareto_engine_converges_against_stateful_dpi_within_15_generations() {
        let mut engine = ParetoEvolutionEngine::new_seeded(0x2026_BEEF_CAFE_0001, 20);
        for _ in 0..15 {
            engine.evaluate_and_step(simulate_stateful_dpi);
        }
        assert_eq!(engine.generation(), 15);

        let front = engine.pareto_front();
        assert!(!front.is_empty(), "Pareto front must be non-empty");
        for (i, (_, oi)) in front.iter().enumerate() {
            for (j, (_, oj)) in front.iter().enumerate() {
                if i != j {
                    assert!(
                        !oj.dominates(oi),
                        "Pareto front entry {i} ({oi:?}) is dominated by {j} ({oj:?})"
                    );
                }
            }
        }

        let best = engine.best_balanced();
        assert!(best.validate().is_ok());
        let sample = simulate_stateful_dpi(best);
        assert!(!sample.blocked_signal, "best tree must evade DPI: {}", best.summary());
        assert!(sample.handshake_ok, "best tree must establish handshake: {}", best.summary());
    }
}
