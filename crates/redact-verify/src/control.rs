use anyhow::{ensure, Context, Result};
use clap::ValueEnum;
use ed25519_dalek::Signature;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
#[cfg(not(unix))]
use std::fs;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

const FORMAT: &str = "redact-control-attestation-v1";
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 4096;
const MAX_EVIDENCE_FILES: usize = 128;
const MAX_EVIDENCE_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EVIDENCE_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CONTROLS: usize = 256;

#[derive(Debug, clap::Args)]
pub(super) struct Args {
    /// Exact JSON manifest bytes that were signed
    #[arg(long)]
    manifest: PathBuf,
    /// Detached Ed25519 signature as 128 hexadecimal characters
    #[arg(long)]
    signature: PathBuf,
    /// Directory containing the evidence basenames named in the manifest
    #[arg(long)]
    evidence_dir: PathBuf,
    /// File with a separately pinned 32-byte Ed25519 operator public key in hex
    #[arg(long)]
    pubkey: PathBuf,
    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    tenant_id: String,
    reporting_window: ReportingWindow,
    controls: Vec<ControlAssertion>,
    evidence: Vec<EvidenceFile>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReportingWindow {
    start: String,
    end: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ControlAssertion {
    framework: String,
    control_id: String,
    result: String,
    exceptions: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EvidenceFile {
    file: String,
    sha256: String,
    role: String,
}

#[derive(Debug, Serialize)]
struct EvidenceStatus {
    file: String,
    role: String,
    expected_sha256: String,
    actual_sha256: String,
    status: &'static str,
}

#[derive(Debug, Serialize)]
struct Report {
    verdict: &'static str,
    signature_valid: bool,
    evidence_bindings_valid: bool,
    tenant_id: String,
    reporting_window: ReportingWindow,
    controls: Vec<ControlAssertion>,
    evidence: Vec<EvidenceStatus>,
    scope_notice: &'static str,
}

pub(super) fn run(args: &Args) -> Result<ExitCode> {
    let manifest_bytes = read_bounded(&args.manifest, MAX_MANIFEST_BYTES, "manifest")?;
    let key = read_bounded(&args.pubkey, 4096, "operator public key")?;
    let public_key = super::parse_ed25519_pub(std::str::from_utf8(&key)?)?;
    let signature_bytes = read_bounded(&args.signature, MAX_SIGNATURE_BYTES, "signature")?;
    let signature_text = std::str::from_utf8(&signature_bytes)
        .context("signature must be hexadecimal text")?
        .trim();
    let signature_raw = hex::decode(signature_text).context("signature hex")?;
    ensure!(
        signature_raw.len() == 64,
        "Ed25519 signature must be 64 bytes"
    );
    let signature = Signature::from_slice(&signature_raw).context("Ed25519 signature")?;
    if public_key
        .verify_strict(&manifest_bytes, &signature)
        .is_err()
    {
        match args.format {
            OutputFormat::Text => println!("verdict=fail\nsignature_valid=false"),
            OutputFormat::Json => println!(
                "{}",
                serde_json::json!({"verdict":"fail", "signature_valid":false})
            ),
        }
        return Ok(ExitCode::from(1));
    }
    let manifest: Manifest = serde_json::from_slice(&manifest_bytes).context("manifest JSON")?;
    validate_manifest(&manifest)?;

    let mut evidence_total = 0u64;
    let mut evidence_status = Vec::with_capacity(manifest.evidence.len());
    for entry in &manifest.evidence {
        let remaining = MAX_EVIDENCE_TOTAL_BYTES - evidence_total;
        let (actual_sha256, size) = hash_evidence(&args.evidence_dir, &entry.file, remaining)?;
        evidence_total = evidence_total
            .checked_add(size)
            .context("evidence size overflow")?;
        let matches = actual_sha256.eq_ignore_ascii_case(&entry.sha256);
        evidence_status.push(EvidenceStatus {
            file: entry.file.clone(),
            role: entry.role.clone(),
            expected_sha256: entry.sha256.clone(),
            actual_sha256,
            status: if matches { "pass" } else { "fail" },
        });
    }
    let evidence_bindings_valid = evidence_status.iter().all(|item| item.status == "pass");
    let passed = evidence_bindings_valid;
    let report = Report {
        verdict: if passed { "pass" } else { "fail" },
        signature_valid: true,
        evidence_bindings_valid,
        tenant_id: manifest.tenant_id,
        reporting_window: manifest.reporting_window,
        controls: manifest.controls,
        evidence: evidence_status,
        scope_notice: "Verifies only the operator signature over the exact manifest bytes and SHA-256 bindings to the named local files. Control results are operator assertions, not compliance findings; this does not prove ledger inclusion.",
    };

    if args.format == OutputFormat::Json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("verdict={}", report.verdict);
        println!("signature_valid={}", report.signature_valid);
        println!("evidence_bindings_valid={}", report.evidence_bindings_valid);
        println!("tenant_id={}", report.tenant_id);
        println!(
            "reporting_window={}..{}",
            report.reporting_window.start, report.reporting_window.end
        );
        println!("control_assertions={}", report.controls.len());
        println!("scope_notice={}", report.scope_notice);
    }

    Ok(if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn validate_manifest(manifest: &Manifest) -> Result<()> {
    ensure!(manifest.format == FORMAT, "unsupported manifest format");
    ensure!(
        (1..=64).contains(&manifest.tenant_id.len())
            && !manifest.tenant_id.starts_with(['-', '_'])
            && manifest
                .tenant_id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'_' | b'-')),
        "tenant_id must be a ledger tenant token"
    );
    validate_date(&manifest.reporting_window.start).context("reporting_window.start")?;
    validate_date(&manifest.reporting_window.end).context("reporting_window.end")?;
    ensure!(
        manifest.reporting_window.start <= manifest.reporting_window.end,
        "reporting window start must not follow end"
    );

    ensure!(
        !manifest.controls.is_empty() && manifest.controls.len() <= MAX_CONTROLS,
        "controls must contain 1..={MAX_CONTROLS} items"
    );
    let mut control_ids = HashSet::new();
    for control in &manifest.controls {
        ensure!(
            (1..=64).contains(&control.framework.len())
                && control
                    .framework
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'),
            "framework must be an uppercase identifier"
        );
        ensure!(
            !control.control_id.trim().is_empty()
                && control.control_id.len() <= 128
                && !control.control_id.chars().any(char::is_control),
            "control_id must be non-empty and at most 128 bytes"
        );
        ensure!(
            ["effective", "ineffective", "not_assessed", "not_applicable"]
                .contains(&control.result.as_str()),
            "unsupported control result: {}",
            control.result
        );
        ensure!(
            control.exceptions.len() <= 64
                && control
                    .exceptions
                    .iter()
                    .all(|value| { value.len() <= 1024 && !value.chars().any(char::is_control) }),
            "exceptions must contain at most 64 strings of at most 1024 bytes"
        );
        ensure!(
            control_ids.insert((control.framework.as_str(), control.control_id.as_str())),
            "duplicate framework/control_id pair"
        );
    }
    if manifest.controls.iter().any(|control| {
        matches!(
            control.framework.as_str(),
            "SEC_REG_S_P" | "SEC_FY2027_EVIDENCE"
        )
    }) {
        for required_id in ["incident_response", "vendor_oversight"] {
            ensure!(
                control_ids.contains(&("SEC_REG_S_P", required_id)),
                "SEC_REG_S_P requires control_id {required_id}"
            );
        }
    }

    ensure!(
        !manifest.evidence.is_empty() && manifest.evidence.len() <= MAX_EVIDENCE_FILES,
        "evidence must contain 1..={MAX_EVIDENCE_FILES} items"
    );
    let mut names = HashSet::new();
    let mut has_redact_records = false;
    for evidence in &manifest.evidence {
        validate_basename(&evidence.file)?;
        ensure!(names.insert(&evidence.file), "duplicate evidence filename");
        ensure!(
            evidence.sha256.len() == 64 && hex::decode(&evidence.sha256).is_ok(),
            "evidence sha256 must be 64 hexadecimal characters"
        );
        ensure!(
            ["redact_records", "supporting"].contains(&evidence.role.as_str()),
            "unsupported evidence role: {}",
            evidence.role
        );
        has_redact_records |= evidence.role == "redact_records";
    }
    ensure!(
        has_redact_records,
        "evidence must include a redact_records export"
    );
    Ok(())
}

fn validate_basename(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 128
            && !name.starts_with('.')
            && !name.contains(['/', '\\'])
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)),
        "evidence filename must be a safe basename"
    );
    let mut components = Path::new(name).components();
    ensure!(
        matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none(),
        "evidence filename must be a single basename"
    );
    Ok(())
}

fn validate_date(value: &str) -> Result<()> {
    ensure!(value.len() == 10, "date must use YYYY-MM-DD");
    ensure!(
        value.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 => byte == b'-',
            _ => byte.is_ascii_digit(),
        }),
        "date must use YYYY-MM-DD"
    );
    chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d").context("date is out of range")?;
    Ok(())
}

fn read_bounded(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>> {
    let file = File::open(path).with_context(|| format!("open {label} {}", path.display()))?;
    ensure!(file.metadata()?.is_file(), "{label} must be a regular file");
    ensure!(
        file.metadata()?.len() <= max_bytes,
        "{label} exceeds {max_bytes} bytes"
    );
    let mut bytes = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= max_bytes,
        "{label} exceeds {max_bytes} bytes"
    );
    Ok(bytes)
}

fn hash_evidence(directory: &Path, basename: &str, remaining_total: u64) -> Result<(String, u64)> {
    validate_basename(basename)?;
    let path = directory.join(basename);
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    ensure!(
        !fs::symlink_metadata(&path)?.file_type().is_symlink(),
        "evidence file must not be a symlink"
    );
    let mut file = options
        .open(&path)
        .with_context(|| format!("open evidence file {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "evidence file must be a regular file"
    );
    let size = file.metadata()?.len();
    ensure!(
        size <= MAX_EVIDENCE_FILE_BYTES,
        "evidence file exceeds {MAX_EVIDENCE_FILE_BYTES} bytes"
    );
    ensure!(
        size <= remaining_total,
        "combined evidence exceeds {MAX_EVIDENCE_TOTAL_BYTES} bytes"
    );
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 8192];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        ensure!(
            total <= MAX_EVIDENCE_FILE_BYTES && total <= remaining_total,
            "evidence exceeds configured size limit"
        );
        hasher.update(&buffer[..count]);
    }
    ensure!(total == size, "evidence file changed while reading");
    Ok((hex::encode(hasher.finalize()), total))
}
