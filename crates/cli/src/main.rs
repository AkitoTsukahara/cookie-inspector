use cookie_inspector_core::{ReasonCode, Severity};
use cookie_inspector_engine::{Batch, Error, Result, parse_url, validate};
use cookie_inspector_report::{comparison_json, comparison_text, policy_draft};
use std::{
    env, fs,
    io::{self, BufRead, BufReader, Write},
    process::ExitCode,
    time::Duration,
};

const HELP: &str =
    "cookie-inspector inspect [FILE|-] [--url URL | --fetch URL] [--saved] [--scope ID]
cookie-inspector validate POLICY.toml
cookie-inspector diff BEFORE.json AFTER.json [--format text|json] [--policy FILE]

inspect options:
  --policy FILE             Evaluate TOML policy (report only)
  --format FORMAT           text (default), json, sarif, snapshot or draft
  --now UNIX_SECONDS        Reference time for expiry checks
  --fail-on LEVEL           info, low, medium, high or critical
  --fail-on-unknown         Fail on unresolved general checks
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
    fail: Option<Severity>,
    unknown: bool,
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
                "--scope" => a.scope = Some(val()?),
                "--policy" => a.policy = Some(val()?),
                "--format" => a.format = Some(val()?),
                "--now" => a.now = Some(val()?.parse().map_err(|_| Error::Usage)?),
                "--saved" => a.saved = true,
                "--fail-on-unknown" => a.unknown = true,
                "--fail-on" => {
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

    fn read(&self) -> Result<Batch> {
        if self.saved {
            if self.files.len() != 1
                || self.url.is_some()
                || self.scope.is_some()
                || self.now.is_some()
            {
                return Err(Error::Usage);
            }
            return load(&self.files[0]);
        }
        if self.files.len() > 1 || self.fetch && !self.files.is_empty() {
            return Err(Error::Usage);
        }
        let mut batch = Batch::new(
            self.url.as_deref(),
            self.scope.as_deref().unwrap_or("default"),
            self.now,
            self.url.is_some(),
        )?;
        let path = self.url.as_deref().map(parse_url).transpose()?.map(|v| v.1);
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
                .get(self.url.as_deref().ok_or(Error::Usage)?)
                .call()
                .map_err(|_| Error::Fetch)?;
            for h in response.headers().get_all("set-cookie") {
                batch.add_field(
                    std::str::from_utf8(h.as_bytes()).map_err(|_| Error::Input)?,
                    path,
                )?;
            }
        } else {
            let reader: Box<dyn BufRead> = match self.files.first().map(String::as_str) {
                None | Some("-") => Box::new(io::stdin().lock()),
                Some(file) => Box::new(BufReader::new(
                    fs::File::open(file).map_err(|_| Error::Input)?,
                )),
            };
            for line in reader.lines() {
                let line = line.map_err(|_| Error::Input)?;
                if !line.trim().is_empty() {
                    batch.add_field(&line, path)?;
                }
            }
            if batch.cookies.is_empty() {
                return Err(Error::Input);
            }
        }
        Ok(batch)
    }
}
fn load(path: &str) -> Result<Batch> {
    Batch::load(&fs::read_to_string(path).map_err(|_| Error::Snapshot)?)
}

fn run() -> Result<(String, bool)> {
    let mut args = env::args_os()
        .skip(1)
        .map(|s| s.into_string().map_err(|_| Error::Usage))
        .collect::<Result<Vec<_>>>()?
        .into_iter();
    let cmd = args.next().ok_or(Error::Usage)?;
    if matches!(cmd.as_str(), "--help" | "-h" | "help") {
        return Ok((HELP.into(), false));
    }
    if cmd == "validate" {
        let file = args.next().ok_or(Error::Usage)?;
        if args.next().is_some() {
            return Err(Error::Usage);
        }
        validate(&fs::read_to_string(file).map_err(|_| Error::Policy)?)?;
        return Ok(("valid policy".into(), false));
    }
    let a = Args::parse(args)?;
    let settings = a
        .policy
        .as_ref()
        .map(|p| validate(&fs::read_to_string(p).map_err(|_| Error::Policy)?))
        .transpose()?;
    let format = a.format.as_deref().unwrap_or("text");
    if cmd == "diff" {
        if a.files.len() != 2
            || a.url.is_some()
            || a.scope.is_some()
            || a.now.is_some()
            || a.saved
            || a.fail.is_some()
            || a.unknown
        {
            return Err(Error::Usage);
        }
        let old = load(&a.files[0])?;
        let new = load(&a.files[1])?;
        let mut diff = old
            .evaluate(settings.as_ref())?
            .inventory
            .compare(&new.evaluate(settings.as_ref())?.inventory);
        if old.origin != new.origin || old.issued != new.issued {
            diff.changes.clear();
            if !diff.blockers.contains(&ReasonCode::ObservationScopeChanged) {
                diff.blockers.push(ReasonCode::ObservationScopeChanged);
            }
        }
        let report = match format {
            "json" => comparison_json(&diff).to_string(),
            "text" => comparison_text(&diff),
            _ => return Err(Error::Usage),
        };
        return Ok((report, false));
    }
    if cmd != "inspect" || !matches!(format, "text" | "json" | "sarif" | "snapshot" | "draft") {
        return Err(Error::Usage);
    }
    let mut batch = a.read()?;
    if let Some(settings) = settings.as_ref() {
        batch.policy_version = Some(settings.policy.version);
    }
    let result = batch.evaluate(settings.as_ref())?;
    let output = match format {
        "json" => result.json().to_string(),
        "sarif" => result.sarif().to_string(),
        "snapshot" => serde_json::to_string(&batch).map_err(|_| Error::Snapshot)?,
        "draft" => policy_draft(&result.inventory),
        _ => result.text(),
    };
    Ok((output, result.failed(a.fail, a.unknown)))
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
