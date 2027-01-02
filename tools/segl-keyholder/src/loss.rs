//! Reaction to the loss of the key holder (`DK14` to `DK16`, `DK19`).
//! This state machine only reports an action. It runs no command.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskKind {
    Data,
    /// Holds `cryptsetup`, the disk service or the running system.
    System,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Keep,
    Suspend,
    Shutdown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskState {
    Closed,
    Open,
    Suspended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    Suspend,
    Shutdown,
    ForceShutdown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskError {
    WrongState,
    NotAllowed,
}

pub struct Disk {
    kind: DiskKind,
    policy: Policy,
    state: DiskState,
    misses: u8,
    waited: Option<u8>,
}

impl Disk {
    pub fn new(kind: DiskKind, policy: Option<Policy>) -> Result<Disk, DiskError> {
        let policy = policy.unwrap_or(match kind {
            DiskKind::Data => Policy::Suspend,
            DiskKind::System => Policy::Shutdown,
        });
        if kind == DiskKind::System && policy == Policy::Suspend {
            return Err(DiskError::NotAllowed);
        }
        Ok(Disk {
            kind,
            policy,
            state: DiskState::Closed,
            misses: 0,
            waited: None,
        })
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }

    pub fn state(&self) -> DiskState {
        self.state
    }

    fn go(&mut self, from: DiskState, to: DiskState) -> Result<(), DiskError> {
        if self.state != from {
            return Err(DiskError::WrongState);
        }
        self.state = to;
        self.misses = 0;
        Ok(())
    }

    pub fn unlock(&mut self) -> Result<(), DiskError> {
        self.go(DiskState::Closed, DiskState::Open)
    }

    pub fn suspend(&mut self) -> Result<(), DiskError> {
        if self.kind == DiskKind::System {
            return Err(DiskError::NotAllowed);
        }
        self.go(DiskState::Open, DiskState::Suspended)
    }

    pub fn resume(&mut self) -> Result<(), DiskError> {
        self.go(DiskState::Suspended, DiskState::Open)
    }

    pub fn close(&mut self) -> Result<(), DiskError> {
        let from = self.state;
        if from == DiskState::Closed {
            return Err(DiskError::WrongState);
        }
        self.go(from, DiskState::Closed)
    }

    /// One second after an orderly shutdown began. Forces it after 30.
    pub fn shutdown_tick(&mut self) -> Action {
        match self.waited {
            Some(29) => {
                self.waited = None;
                Action::ForceShutdown
            }
            Some(n) => {
                self.waited = Some(n + 1);
                Action::None
            }
            None => Action::None,
        }
    }

    /// One check, made once a second. The action is reported once.
    pub fn check(&mut self, present: bool) -> Action {
        if self.state != DiskState::Open || self.misses >= 2 {
            return Action::None;
        }
        if present {
            self.misses = 0;
            return Action::None;
        }
        self.misses += 1;
        if self.misses < 2 {
            return Action::None;
        }
        match self.policy {
            Policy::Keep => Action::None,
            Policy::Suspend => {
                self.state = DiskState::Suspended;
                Action::Suspend
            }
            Policy::Shutdown => {
                self.waited = Some(0);
                Action::Shutdown
            }
        }
    }
}
