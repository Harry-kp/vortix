//! Per-program split tunneling is not available on macOS: `pf` cannot tell one
//! program's packets from another's without a system extension.

pub struct NoSplitTunnel;

impl NoSplitTunnel {
    pub fn check() -> Result<(), String> {
        Err("split tunneling by program works only on Linux".into())
    }

    pub fn add(_pid: u32) -> Result<(), String> {
        Self::check()
    }

    pub fn refresh() -> Result<(), String> {
        Ok(())
    }

    pub fn remove() -> Result<(), String> {
        Ok(())
    }

    #[must_use]
    pub fn pids() -> Vec<u32> {
        Vec::new()
    }

    #[must_use]
    pub fn program(_pid: u32) -> Option<String> {
        None
    }

    #[must_use]
    pub fn interface() -> Option<String> {
        None
    }
}
