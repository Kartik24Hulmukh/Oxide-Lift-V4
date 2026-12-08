use std::env;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use aya::Ebpf;
use oxidelift_collector_abi::SCHEMA_VERSION;
use sha2::{Digest, Sha256};

const MAX_EVENTS: u64 = 1_000;
const MAX_EVENT_BYTES: u64 = 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_RSS_BYTES: u64 = 256 * 1024 * 1024;
const MAX_OVERHEAD_PCT: f64 = 2.0;
const MAX_OBJECT_BYTES: u64 = 16 * 1024 * 1024;

fn refuse(code: &str) -> ExitCode {
    eprintln!("collector refused: {code}");
    ExitCode::from(5)
}

/// Decide privilege purely from a `/proc/self/status` body so the refusal
/// paths can be regression tested without depending on the test host identity.
///
/// Root uid or an effective `CAP_BPF` (bit 39) / `CAP_SYS_ADMIN` (bit 21) is
/// treated as privileged. Everything else, including an empty `CapEff`, a
/// missing capability line, or an unparseable value, is unprivileged.
fn privileged_from_status(status: &str) -> bool {
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("Uid:") {
            if value
                .split_whitespace()
                .nth(1)
                .and_then(|uid| uid.parse::<u32>().ok())
                == Some(0)
            {
                return true;
            }
        }
        if let Some(value) = line.strip_prefix("CapEff:") {
            if let Ok(bits) = u64::from_str_radix(value.trim(), 16) {
                return bits & ((1 << 39) | (1 << 21)) != 0;
            }
        }
    }
    false
}

fn is_privileged() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            return privileged_from_status(&status);
        }
    }
    false
}

fn current_rss_bytes() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    line.split_whitespace()
        .nth(1)?
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

fn sha256_file(path: &Path) -> Result<String, ExitCode> {
    let mut file = fs::File::open(path).map_err(|_| ExitCode::from(5))?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer).map_err(|_| ExitCode::from(5))?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    let result = digest.finalize();
    Ok(format!("{result:x}"))
}

fn argument(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
}

fn parse_limit(args: &[String], name: &str, default: u64) -> Result<u64, ExitCode> {
    argument(args, name)
        .map(|value| value.parse::<u64>().map_err(|_| ExitCode::from(2)))
        .unwrap_or(Ok(default))
}

fn check_limits(args: &[String]) -> Result<(), ExitCode> {
    let values = [
        ("--max-events", MAX_EVENTS),
        ("--max-event-bytes", MAX_EVENT_BYTES),
        ("--max-total-bytes", MAX_TOTAL_BYTES),
        ("--max-rss-bytes", MAX_RSS_BYTES),
    ];
    let allow_looser = args.iter().any(|arg| arg == "--allow-looser-limits");
    let mut actual = Vec::new();
    for (name, hard_limit) in values {
        let value = parse_limit(args, name, hard_limit)?;
        let opt_in_limit = match name {
            "--max-events" => 100_000,
            _ => 2 * 1024 * 1024 * 1024,
        };
        if value == 0 || (value > hard_limit && (!allow_looser || value > opt_in_limit)) {
            return Err(ExitCode::from(5));
        }
        actual.push(value);
    }
    if actual[1] > actual[2] || actual[2] > actual[3] {
        return Err(ExitCode::from(5));
    }
    let overhead = argument(args, "--max-overhead-pct")
        .map(|value| value.parse::<f64>().map_err(|_| ExitCode::from(2)))
        .unwrap_or(Ok(MAX_OVERHEAD_PCT))?;
    if !overhead.is_finite()
        || overhead <= 0.0
        || overhead > MAX_OVERHEAD_PCT && (!allow_looser || overhead > 10.0)
    {
        return Err(ExitCode::from(5));
    }
    Ok(())
}

fn run(args: &[String]) -> ExitCode {
    if SCHEMA_VERSION != 1 {
        return refuse("unsupported_event_schema");
    }
    if !cfg!(target_os = "linux") {
        return refuse("unsupported_os");
    }
    if !is_privileged() {
        return refuse("insufficient_privilege");
    }
    if !Path::new("/sys/kernel/btf/vmlinux").is_file() {
        return refuse("missing_btf");
    }
    if check_limits(args).is_err() {
        return refuse("resource_policy_refused");
    }
    let maximum_rss = match parse_limit(args, "--max-rss-bytes", MAX_RSS_BYTES) {
        Ok(limit) => limit,
        Err(_) => return refuse("invalid_resource_policy"),
    };
    match current_rss_bytes() {
        Some(rss) if rss <= maximum_rss => {}
        Some(_) => return refuse("memory_budget_exceeded"),
        None => return refuse("rss_unavailable"),
    }

    let Some(object) = argument(args, "--object") else {
        return refuse("missing_object");
    };
    let Some(expected_hash) = argument(args, "--object-sha256") else {
        return refuse("missing_object_digest");
    };
    let object_path = Path::new(&object);
    if object_path
        .metadata()
        .map(|metadata| metadata.len() > MAX_OBJECT_BYTES)
        .unwrap_or(true)
    {
        return refuse("object_size_refused");
    }
    if expected_hash.len() != 64 || !expected_hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return refuse("invalid_object_digest");
    }
    match sha256_file(object_path) {
        Ok(actual) if actual == expected_hash => {}
        _ => return refuse("object_digest_mismatch"),
    }

    let mut bpf = match Ebpf::load_file(object_path) {
        Ok(bpf) => bpf,
        Err(_) => return refuse("object_load_failed"),
    };
    if !bpf.maps().any(|(name, _)| name == "EVENTS") {
        return refuse("event_map_missing");
    }
    if !bpf.programs().any(|(name, _)| name == "collect_metadata") {
        return refuse("metadata_program_missing");
    }

    let _ = &mut bpf;
    refuse("no_audited_attach_backend")
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("doctor") => {
            if !cfg!(target_os = "linux") {
                return refuse("unsupported_os");
            }
            if !is_privileged() {
                return refuse("insufficient_privilege");
            }
            if !Path::new("/sys/kernel/btf/vmlinux").is_file() {
                return refuse("missing_btf");
            }
            ExitCode::SUCCESS
        }
        Some("run") => run(&args),
        _ => {
            eprintln!("usage: oxidelift-collector doctor | run [policy options]");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_strict_and_do_not_allow_implicit_limit_increases() {
        assert!(check_limits(&[]).is_ok());
        assert!(check_limits(&["--max-events".into(), "1001".into()]).is_err());
        assert!(check_limits(&[
            "--max-events".into(),
            "1001".into(),
            "--allow-looser-limits".into(),
        ])
        .is_ok());
    }

    #[test]
    fn malformed_limits_are_rejected() {
        assert!(check_limits(&["--max-events".into(), "unbounded".into()]).is_err());
        assert!(check_limits(&["--max-overhead-pct".into(), "NaN".into()]).is_err());
    }

    #[test]
    fn overhead_budget_is_an_enforced_ceiling() {
        // Default budget is accepted.
        assert!(check_limits(&["--max-overhead-pct".into(), "2.0".into()]).is_ok());
        // Above the MAX_OVERHEAD_PCT policy without an explicit opt-in is refused.
        assert!(check_limits(&["--max-overhead-pct".into(), "2.5".into()]).is_err());
        // The opt-in raises the ceiling but only within a bounded maximum.
        assert!(check_limits(&[
            "--max-overhead-pct".into(),
            "2.5".into(),
            "--allow-looser-limits".into(),
        ])
        .is_ok());
        assert!(check_limits(&[
            "--max-overhead-pct".into(),
            "50".into(),
            "--allow-looser-limits".into(),
        ])
        .is_err());
        // Zero or negative overhead budgets are refused.
        assert!(check_limits(&["--max-overhead-pct".into(), "0".into()]).is_err());
    }

    #[test]
    fn privilege_detection_refuses_unprivileged_and_simulated_non_linux() {
        // Non-root with empty effective capabilities refuses (the empty-CapEff path).
        assert!(!privileged_from_status(
            "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\n"
        ));
        // A status body with no capability or uid line refuses (simulated non-Linux).
        assert!(!privileged_from_status("Name:\toxidelift-collector\nState:\tR\n"));
        // Garbage capability bits refuse rather than opening.
        assert!(!privileged_from_status(
            "Uid:\t1000\t1000\t1000\t1000\nCapEff:\tnot-hex\n"
        ));
    }

    #[test]
    fn privilege_detection_accepts_root_and_bpf_capabilities() {
        // Root uid is privileged.
        assert!(privileged_from_status("Uid:\t0\t0\t0\t0\n"));
        // Non-root with effective CAP_BPF (bit 39) is privileged.
        assert!(privileged_from_status(
            "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000008000000000\n"
        ));
        // Non-root with effective CAP_SYS_ADMIN (bit 21) is privileged.
        assert!(privileged_from_status(
            "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000200000\n"
        ));
    }
}
