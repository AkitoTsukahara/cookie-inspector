use cookie_inspector_core::{
    Change, Comparison, FindingSource, MAX_INPUT_BYTES, Severity, Verdict,
};
use cookie_inspector_engine::{
    Analysis, Batch, Error as EngineError, ResponseUrl, Settings, validate_located,
};
use cookie_inspector_report::{comparison_json, comparison_text, policy_draft};
use std::{
    env, fs,
    io::{self, Read, Write},
    process::ExitCode,
    time::Duration,
};

// Only closed codes and positions cross the command boundary.
#[derive(Clone, Copy)]
enum Error {
    Engine(EngineError),
    Read,
    Limit(Option<usize>),
    Field(Option<usize>),
    Config(usize, &'static str),
    Usage,
    Snapshot,
    Input,
    Fetch,
}
type Result<T> = std::result::Result<T, Error>;
impl From<EngineError> for Error {
    fn from(e: EngineError) -> Self {
        Self::Engine(e)
    }
}
impl Error {
    fn message(self) -> String {
        let location = |n: Option<usize>| n.map_or_else(String::new, |n| format!("line {n}: "));
        match self {
            Self::Config(n, code) => {
                let kind = match code {
                    "syntax" | "duplicate" => "syntax",
                    "limit" => "limit",
                    _ => "semantic",
                };
                let hint = match code {
                    "origin" => "use an HTTP(S) origin without credentials or path",
                    "max_lifetime" => "use a duration such as 12h",
                    "expires" => "use a valid YYYY-MM-DD date",
                    "key" => "check supported TOML keys",
                    "rule" | "id" => "check the rule ID and remove overlapping overrides",
                    "version" => "use a positive integer",
                    "limit" => "reduce the number of declarations",
                    _ => "check TOML syntax and policy requirements",
                };
                format!("policy {kind} line {n} [{code}]: {hint}")
            }
            Self::Read => "read: check that the input exists and is readable".into(),
            Self::Field(n) => format!(
                "{}input syntax: supply one UTF-8 Set-Cookie field per line",
                location(n)
            ),
            Self::Limit(n) => format!(
                "{}limit: use at most 1 MiB, 256 fields and 16384 bytes per field",
                location(n)
            ),
            Self::Snapshot => "metadata: check the JSON format, version and size".into(),
            Self::Input => "input: check Set-Cookie fields and response URL".into(),
            Self::Usage => EngineError::Usage.message().into(),
            Self::Fetch => EngineError::Fetch.message().into(),
            Self::Engine(e) => e.message().into(),
        }
    }
}

fn policy(path: &str) -> Result<Settings> {
    let bytes = read_bytes(open(path)?)?;
    let input = std::str::from_utf8(&bytes).map_err(|e| {
        Error::Config(
            1 + bytes[..e.valid_up_to()]
                .iter()
                .filter(|&&b| b == b'\n')
                .count(),
            "syntax",
        )
    })?;
    validate_located(input).map_err(|(line, code)| Error::Config(line, code))
}

fn open(path: &str) -> Result<fs::File> {
    fs::File::open(path).map_err(|_| Error::Read)
}

fn field_error(input: &[u8]) -> Error {
    let mut first = None;
    let mut count = 0;
    for (i, raw) in input.split_inclusive(|b| *b == b'\n').enumerate() {
        let bytes = raw
            .strip_suffix(b"\n")
            .map_or(raw, |s| s.strip_suffix(b"\r").unwrap_or(s));
        if bytes.len() > cookie_inspector_core::MAX_FIELD_BYTES {
            return Error::Limit(Some(i + 1));
        }
        if bytes.iter().all(|b| matches!(b, b' ' | b'\t')) {
            continue;
        }
        first.get_or_insert(i + 1);
        count += 1;
        if count > cookie_inspector_core::MAX_FIELDS {
            return Error::Limit(Some(i + 1));
        }
    }
    Error::Field(first)
}

const HELP: &str =
    "cookie-inspector inspect [FILE|-] [--url URL | --fetch URL] [--saved] [--scope ID]
cookie-inspector lifecycle [FLOW.json|-]
cookie-inspector validate POLICY.toml
cookie-inspector diff BEFORE.json AFTER.json [--format text|json] [--policy FILE]

diff gates (opt in):
  --fail-on-new-violation  New unsuppressed general violations
  --fail-on-weakening      Weakened attributes
  --fail-on-unknown        Unknown changes, blockers or missing observations
  --fail-on-policy         Current unsuppressed policy violations (also inspect)

inspect options:
  --policy FILE             Evaluate TOML policy (report only)
  --format FORMAT           text (default), json, sarif, snapshot or draft
  --now UNIX_SECONDS        Reference time for expiry checks
  --fail-on LEVEL           info, low, medium, high or critical
  --fail-on-unknown         Fail on unresolved general checks
  --evidence KIND           static or issued (defaults to issued with URL)
  --url URL                 Supply response context without making a request
  --fetch URL               GET one response without following redirects
  --saved                   Read a metadata snapshot instead of header fields

Input: one Set-Cookie field per line, stdin by default. No values in reports.
Exit: 0 report, 1 threshold reached, 2 input/configuration/runtime error.";

#[derive(Default)]
struct Args {
    files: Vec<String>,
    url: Option<String>,
    fetch: bool,
    saved: bool,
    scope: Option<String>,
    policy: Option<String>,
    format: Option<String>,
    now: Option<i64>,
    evidence: Option<String>,
    fail: Option<Severity>,
    unknown: bool,
    new_violation: bool,
    weakening: bool,
    fail_policy: bool,
}

impl Args {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        let mut a = Self::default();
        while let Some(k) = args.next() {
            let mut val = || args.next().ok_or(Error::Usage);
            match k.as_str() {
                "--url" | "--fetch" if a.url.is_none() => {
                    a.url = Some(val()?);
                    a.fetch = k == "--fetch";
                }
                "--evidence" if a.evidence.is_none() => a.evidence = Some(val()?),
                "--scope" if a.scope.is_none() => a.scope = Some(val()?),
                "--policy" if a.policy.is_none() => a.policy = Some(val()?),
                "--format" if a.format.is_none() => a.format = Some(val()?),
                "--now" if a.now.is_none() => {
                    a.now = Some(val()?.parse().map_err(|_| Error::Usage)?)
                }
                "--saved" => a.saved = true,
                "--fail-on-new-violation" => a.new_violation = true,
                "--fail-on-weakening" => a.weakening = true,
                "--fail-on-policy" => a.fail_policy = true,
                "--fail-on-unknown" => a.unknown = true,
                "--fail-on" if a.fail.is_none() => {
                    a.fail = Some(match val()?.as_str() {
                        "info" => Severity::Info,
                        "low" => Severity::Low,
                        "medium" => Severity::Medium,
                        "high" => Severity::High,
                        "critical" => Severity::Critical,
                        _ => return Err(Error::Usage),
                    })
                }
                "-" => a.files.push(k),
                _ if !k.starts_with('-') => a.files.push(k),
                _ => return Err(Error::Usage),
            }
        }
        Ok(a)
    }

    fn read(&self) -> Result<(Batch, Vec<usize>)> {
        if self.saved {
            if self.files.len() != 1
                || self.url.is_some()
                || self.scope.is_some()
                || self.now.is_some()
                || self.evidence.is_some()
            {
                return Err(Error::Usage);
            }
            return Ok((load(&self.files[0])?, vec![]));
        }
        if self.files.len() > 1 || self.fetch && !self.files.is_empty() {
            return Err(Error::Usage);
        }
        let issued = cookie_inspector_engine::issued(self.evidence.as_deref(), self.url.is_some())?;
        if self.fetch && !issued {
            return Err(Error::Usage);
        }
        let parsed = self.url.as_deref().map(ResponseUrl::parse).transpose()?;
        let mut batch = Batch::from_url(
            parsed.as_ref(),
            self.scope.as_deref().unwrap_or("default"),
            self.now,
            issued,
        )?;
        let path = parsed.as_ref().map(ResponseUrl::path);
        if self.fetch {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .proxy(None)
                .max_redirects(0)
                .max_redirects_will_error(false)
                .http_status_as_error(false)
                .timeout_global(Some(Duration::from_secs(15)))
                .build()
                .into();
            let response = agent
                .get(parsed.as_ref().ok_or(Error::Usage)?.as_str())
                .call()
                .map_err(|_| Error::Fetch)?;
            if self.now.is_none() {
                let seconds = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| Error::Fetch)?
                    .as_secs();
                batch.received_at(i64::try_from(seconds).map_err(|_| Error::Fetch)?)?;
            }
            let mut bytes = 0;
            for h in response.headers().get_all("set-cookie") {
                bytes += h.as_bytes().len();
                if bytes > MAX_INPUT_BYTES {
                    return Err(Error::Limit(None));
                }
                batch.add_bytes(h.as_bytes(), path)?;
            }
            if batch.cookies.is_empty() && !batch.is_complete() {
                return Err(Error::Input);
            }
            return Ok((batch, vec![]));
        }
        let input = match self.files.first().map(String::as_str) {
            None | Some("-") => read_bytes(io::stdin().lock())?,
            Some(file) => read_bytes(open(file)?)?,
        };
        let lines = batch
            .add_input_bytes(&input, path)
            .map_err(|_| field_error(&input))?;
        Ok((batch, lines))
    }
}

fn read_bytes(reader: impl Read) -> Result<Vec<u8>> {
    let mut text = Vec::new();
    reader
        .take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut text)
        .map_err(|_| Error::Read)?;
    if text.len() > MAX_INPUT_BYTES {
        return Err(Error::Limit(None));
    }
    Ok(text)
}

fn read_file(path: &str, error: Error) -> Result<String> {
    String::from_utf8(read_bytes(open(path)?)?).map_err(|_| error)
}

fn load(path: &str) -> Result<Batch> {
    Batch::load(&read_file(path, Error::Snapshot)?).map_err(Error::from)
}

fn policy_violation(result: &Analysis) -> bool {
    result.rows.iter().any(|r| {
        !r.suppressed
            && matches!(r.finding.source, FindingSource::Policy { .. })
            && r.finding.verdict == Verdict::Violation
    })
}

fn diff_failures(args: &Args, diff: &Comparison, current: &Analysis) -> Vec<&'static str> {
    let mut reasons = vec![];
    let mut unknown = !diff.blockers.is_empty();
    let mut weakened = false;
    let mut new_violation = false;
    for (group, deltas) in &diff.changes {
        for delta in deltas {
            match delta.change {
                Change::NewViolation => {
                    new_violation |= current.rows.iter().any(|r| {
                        !r.suppressed
                            && r.finding.source == FindingSource::General
                            && r.finding.verdict == Verdict::Violation
                            && r.finding.key.as_ref() == Some(&group.key)
                            && Some(r.finding.rule_id) == delta.subject
                    })
                }
                Change::Weakened => weakened = true,
                Change::Unknown(_) | Change::Unobserved => unknown = true,
                _ => {}
            }
        }
    }
    if args.new_violation && new_violation {
        reasons.push("new_violation")
    }
    if args.weakening && weakened {
        reasons.push("weakened")
    }
    if args.fail_policy && policy_violation(current) {
        reasons.push("policy_violation")
    }
    if args.unknown && unknown {
        reasons.push("unknown")
    }
    reasons
}

fn gated_json(mut report: serde_json::Value, reasons: &[&str]) -> String {
    report["ci"] = serde_json::json!({"failed":!reasons.is_empty(),"reasons":reasons});
    report.to_string()
}

fn run() -> Result<(String, bool)> {
    let mut args = env::args_os()
        .skip(1)
        .map(|s| s.into_string().map_err(|_| Error::Usage))
        .collect::<Result<Vec<_>>>()?
        .into_iter();
    let cmd = args.next().ok_or(Error::Usage)?;
    let version = concat!("cookie-inspector ", env!("CARGO_PKG_VERSION"));
    if matches!(cmd.as_str(), "--version" | "-V") {
        return Ok((version.into(), false));
    }
    if args.len() == 1 && matches!(cmd.as_str(), "inspect" | "validate" | "diff" | "lifecycle") {
        match args.as_slice()[0].as_str() {
            "--version" | "-V" => return Ok((version.into(), false)),
            "--help" | "-h" => {
                let help = match cmd.as_str() {
                    "validate" => {
                        "cookie-inspector validate POLICY.toml\nCheck policy syntax, rules and expiry dates."
                    }
                    "lifecycle" => {
                        "cookie-inspector lifecycle [FLOW.json|-]\nRead one schema 1 flow and emit JSON."
                    }
                    "diff" => {
                        "cookie-inspector diff BEFORE.json AFTER.json [--policy FILE] [--format text|json]\n--fail-on-new-violation --fail-on-weakening --fail-on-policy --fail-on-unknown"
                    }
                    _ => HELP,
                };
                return Ok((help.into(), false));
            }
            _ => {}
        }
    }
    if matches!(cmd.as_str(), "--help" | "-h" | "help") {
        return Ok((HELP.into(), false));
    }
    if cmd == "lifecycle" {
        let file = args.next().unwrap_or_else(|| "-".into());
        if args.next().is_some() || (file.starts_with('-') && file != "-") {
            return Err(Error::Usage);
        }
        let input = if file == "-" {
            String::from_utf8(read_bytes(io::stdin().lock())?).map_err(|_| Error::Snapshot)?
        } else {
            read_file(&file, Error::Snapshot)?
        };
        return Ok((cookie_inspector_engine::lifecycle(&input)?, false));
    }
    if cmd == "validate" {
        let file = args.next().ok_or(Error::Usage)?;
        if args.next().is_some() {
            return Err(Error::Usage);
        }
        policy(&file)?;
        return Ok(("valid policy".into(), false));
    }
    let a = Args::parse(args)?;
    if a.fail_policy && a.policy.is_none() || cmd != "diff" && (a.new_violation || a.weakening) {
        return Err(Error::Usage);
    }
    let settings = a.policy.as_ref().map(|p| policy(p)).transpose()?;
    let format = a.format.as_deref().unwrap_or("text");
    if cmd == "diff" {
        if a.files.len() != 2
            || a.url.is_some()
            || a.scope.is_some()
            || a.now.is_some()
            || a.evidence.is_some()
            || a.saved
            || a.fail.is_some()
        {
            return Err(Error::Usage);
        }
        let old = load(&a.files[0])?;
        let new = load(&a.files[1])?;
        let diff = cookie_inspector_engine::compare(&old, &new, settings.as_ref())?;
        let gated = a.unknown || a.new_violation || a.weakening || a.fail_policy;
        let reasons = if gated {
            diff_failures(&a, &diff, &new.evaluate(settings.as_ref())?)
        } else {
            vec![]
        };
        let report = match format {
            "json" if gated => gated_json(comparison_json(&diff), &reasons),
            "text" if !reasons.is_empty() => {
                format!("{}CI: {}", comparison_text(&diff), reasons.join(", "))
            }
            "json" => comparison_json(&diff).to_string(),
            "text" => comparison_text(&diff),
            _ => return Err(Error::Usage),
        };
        return Ok((report, !reasons.is_empty()));
    }
    if cmd != "inspect" || !matches!(format, "text" | "json" | "sarif" | "snapshot" | "draft") {
        return Err(Error::Usage);
    }
    let (mut batch, lines) = a.read()?;
    if let Some(settings) = settings.as_ref() {
        batch.policy_version = Some(settings.policy.version);
    }
    if !batch.is_complete() && matches!(format, "snapshot" | "draft") {
        return Err(Error::Input);
    }
    let result = batch.evaluate(settings.as_ref())?;
    let mut failures = vec![];
    if result.failed(a.fail, false) {
        failures.push("threshold")
    }
    if result.failed(None, a.unknown) {
        failures.push("unknown")
    }
    if a.fail_policy && policy_violation(&result) {
        failures.push("policy_violation")
    }
    let output = match format {
        "json" if a.fail_policy || a.fail.is_some() || a.unknown => {
            gated_json(result.json(), &failures)
        }
        "json" => result.json().to_string(),
        "sarif" => match a.files.first().filter(|file| !a.saved && *file != "-") {
            Some(file) => result.sarif_for_file(file, &lines),
            None => result.sarif(),
        }
        .to_string(),
        "snapshot" => {
            let data = serde_json::to_string(&batch).map_err(|_| Error::Snapshot)?;
            if data.len() >= MAX_INPUT_BYTES {
                return Err(Error::Snapshot);
            }
            data
        }
        "draft" => policy_draft(&result.inventory),
        _ => result.text(),
    };
    Ok((output, !failures.is_empty()))
}

fn main() -> ExitCode {
    match run() {
        Ok((output, fail)) => {
            if writeln!(io::stdout().lock(), "{}", output.trim_end()).is_err() {
                ExitCode::from(2)
            } else {
                ExitCode::from(u8::from(fail))
            }
        }
        Err(e) => {
            eprintln!("cookie-inspector: {}", e.message());
            ExitCode::from(2)
        }
    }
}
