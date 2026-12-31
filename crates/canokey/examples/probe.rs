//! Probe an offline card. See support/mod.rs for the transport loop.
mod support;

fn main() -> support::AppResult<()> {
    let profile = support::probe()?;
    println!(
        "{:?} firmware {}",
        profile.kind(),
        String::from_utf8_lossy(profile.info().firmware_text())
    );
    Ok(())
}
