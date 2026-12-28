use std::net::SocketAddr;

use crate::stun::NatType;

/// Graded NAT traversal escalation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PunchStrategy {
    Ipv6Direct,
    UdpCone,
    UdpSymPredict,
    TcpSimOpen,
    DomesticMultiHopRelay,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PunchOutcome {
    Succeeded {
        strategy: PunchStrategy,
        remote: SocketAddr,
    },
    RelayRequired {
        reason: String,
    },
    Failed {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PunchState {
    Idle,
    Attempting {
        strategy: PunchStrategy,
        attempt: u32,
        max_attempts: u32,
    },
    Connected {
        strategy: PunchStrategy,
        remote: SocketAddr,
    },
    FallbackRelay,
    Failed,
}

#[derive(Debug, Clone)]
pub struct PunchCapabilities {
    pub local_nat: NatType,
    pub remote_nat: NatType,
    pub has_ipv6_pair: bool,
    pub tcp_sim_open_supported: bool,
    pub has_domestic_relay: bool,
}

fn is_symmetric(nat: NatType) -> bool {
    matches!(
        nat,
        NatType::SymmetricIncremental { .. } | NatType::SymmetricRandom
    )
}

fn is_incremental_symmetric(nat: NatType) -> bool {
    matches!(nat, NatType::SymmetricIncremental { .. })
}

/// Computes the ordered graded hole-punching strategy plan for a peer pair.
pub fn plan_strategies(caps: &PunchCapabilities) -> Vec<PunchStrategy> {
    let mut plan = Vec::new();
    if caps.has_ipv6_pair {
        plan.push(PunchStrategy::Ipv6Direct);
    }

    let both_sym = is_symmetric(caps.local_nat) && is_symmetric(caps.remote_nat);
    if !both_sym {
        plan.push(PunchStrategy::UdpCone);
    }

    if is_incremental_symmetric(caps.local_nat) || is_incremental_symmetric(caps.remote_nat) {
        plan.push(PunchStrategy::UdpSymPredict);
    }

    if caps.tcp_sim_open_supported {
        plan.push(PunchStrategy::TcpSimOpen);
    }

    if caps.has_domestic_relay {
        plan.push(PunchStrategy::DomesticMultiHopRelay);
    }

    plan
}

/// Graded hole-punching state machine:
/// `Ipv6Direct -> UdpCone -> UdpSymPredict -> TcpSimOpen -> DomesticMultiHopRelay`.
pub struct PunchStateMachine {
    plan: Vec<PunchStrategy>,
    index: usize,
    attempt: u32,
    max_attempts_per_stage: u32,
    state: PunchState,
    history: Vec<PunchStrategy>,
}

impl PunchStateMachine {
    pub fn new(caps: PunchCapabilities, max_attempts_per_stage: u32) -> Self {
        Self {
            plan: plan_strategies(&caps),
            index: 0,
            attempt: 0,
            max_attempts_per_stage: max_attempts_per_stage.max(1),
            state: PunchState::Idle,
            history: Vec::new(),
        }
    }

    pub fn plan(&self) -> &[PunchStrategy] {
        &self.plan
    }

    pub fn state(&self) -> &PunchState {
        &self.state
    }

    pub fn history(&self) -> &[PunchStrategy] {
        &self.history
    }

    pub fn current_strategy(&self) -> Option<PunchStrategy> {
        match self.state {
            PunchState::Attempting { strategy, .. } => Some(strategy),
            PunchState::Connected { strategy, .. } => Some(strategy),
            PunchState::FallbackRelay => Some(PunchStrategy::DomesticMultiHopRelay),
            _ => None,
        }
    }

    pub fn start(&mut self) -> Option<PunchStrategy> {
        if let Some(&first) = self.plan.first() {
            self.index = 0;
            self.attempt = 1;
            self.history.push(first);
            self.state = if first == PunchStrategy::DomesticMultiHopRelay {
                PunchState::FallbackRelay
            } else {
                PunchState::Attempting {
                    strategy: first,
                    attempt: 1,
                    max_attempts: self.max_attempts_per_stage,
                }
            };
            Some(first)
        } else {
            self.state = PunchState::Failed;
            None
        }
    }

    pub fn on_attempt_failed(&mut self, strategy: PunchStrategy) -> Option<PunchStrategy> {
        match self.state {
            PunchState::Attempting {
                strategy: cur,
                attempt,
                max_attempts,
            } if cur == strategy => {
                if attempt < max_attempts {
                    self.attempt = attempt + 1;
                    self.state = PunchState::Attempting {
                        strategy: cur,
                        attempt: self.attempt,
                        max_attempts,
                    };
                    return Some(cur);
                }
                self.advance_to_next()
            }
            _ => self.current_strategy(),
        }
    }

    fn advance_to_next(&mut self) -> Option<PunchStrategy> {
        self.index += 1;
        if let Some(&next) = self.plan.get(self.index) {
            self.attempt = 1;
            self.history.push(next);
            if next == PunchStrategy::DomesticMultiHopRelay {
                self.state = PunchState::FallbackRelay;
            } else {
                self.state = PunchState::Attempting {
                    strategy: next,
                    attempt: 1,
                    max_attempts: self.max_attempts_per_stage,
                };
            }
            Some(next)
        } else {
            self.state = PunchState::Failed;
            None
        }
    }

    pub fn on_connected(&mut self, strategy: PunchStrategy, remote: SocketAddr) {
        self.state = PunchState::Connected { strategy, remote };
    }
}
