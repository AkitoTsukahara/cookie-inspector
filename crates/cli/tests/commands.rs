use cookie_inspector_engine::inspect;
use serde_json::Value;
use std::{
    fs,
    io::{Read, Write},
    process::{Command, Stdio},
};

const FIELDS: &str = include_str!("../../../fixtures/response.txt");
const POLICY: &str = include_str!("../../../fixtures/policy.toml");
const URL: &str = "https://app.example.org/login";

fn run(args: &[&str], input: &str, code: i32) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cookie-inspector"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stdout.contains("fixture-secret") && !stderr.contains("fixture-secret"));
    assert_eq!(out.status.code(), Some(code), "{stderr}");
    stdout
}

#[test]
fn rust_and_cli_match() {
    let policy = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/policy.toml");
    run(&["validate", policy], "", 0);
    let cli = run(
        &[
            "inspect", "--format", "json", "--url", URL, "--policy", policy,
        ],
        FIELDS,
        0,
    );
    assert_eq!(
        inspect(FIELDS, Some(URL), Some(POLICY)).unwrap(),
        cli.trim()
    );
    let report: Value = serde_json::from_str(&cli).unwrap();
    assert_eq!(report["cookies"].as_array().unwrap().len(), 2);
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["rule"] == "policy-secure")
    );
    let sarif: Value =
        serde_json::from_str(&run(&["inspect", "--format", "sarif"], FIELDS, 0)).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["runs"][0]["results"].as_array().unwrap().len() > 1);
}

#[test]
fn thresholds_and_redacted_errors() {
    run(&["inspect", "--url", URL, "--fail-on", "high"], FIELDS, 1);
    run(&["inspect", "--fail-on-unknown"], "id=fixture-secret", 1);
    run(&["inspect"], "id=fixture-secret\0", 2);
    run(&["inspect"], "Authorization: Bearer fixture-secret", 2);
    run(
        &[
            "inspect",
            "--fetch",
            "https://fixture-secret@app.example.org/",
        ],
        "",
        2,
    );
    run(
        &[
            "inspect",
            // URL validation can exit before a parent writes to the stdin pipe.
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/response.txt"),
            "--url",
            "https://app.example.org/?token=fixture-secret",
        ],
        "",
        2,
    );
    run(&["inspect", "--format", "draft"], FIELDS, 0);
}

#[test]
fn snapshots_and_report_only() {
    let dir = std::env::temp_dir().join(format!("cookie-inspector-test-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let paths = ["a", "b", "policy"].map(|s| dir.join(s).to_str().unwrap().to_owned());
    let [a, b, policy] = paths.each_ref().map(|s| s.as_str());
    let args = ["inspect", "--url", URL, "--format", "snapshot"];
    let safe = "sid=fixture-secret; Secure; HttpOnly; SameSite=Lax";
    fs::write(a, run(&args, safe, 0)).unwrap();
    fs::write(
        b,
        run(&args, "sid=fixture-secret; HttpOnly; SameSite=Lax", 0),
    )
    .unwrap();
    assert!(run(&["diff", a, b], "", 0).contains("weakened secure"));
    assert!(run(&["diff", b, a, "--format", "json"], "", 0).contains("resolved_violation"));
    fs::write(policy, POLICY.replace("\"Lax\"", "\"Strict\"")).unwrap();
    assert!(
        run(
            &[
                "inspect",
                "--saved",
                a,
                "--policy",
                policy,
                "--fail-on",
                "low"
            ],
            "",
            0
        )
        .contains("policy-samesite")
    );
    fs::write(
        policy,
        "version = 1\n[[cookie]]\nmatch='id'\npurpose='TODO'",
    )
    .unwrap();
    run(&["validate", policy], "", 2);
    fs::write(a, "{\"schema_version\":99,\"value\":\"fixture-secret\"}").unwrap();
    run(&["inspect", "--saved", a], "", 2);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn fetch_reads_redirect_response_without_following() {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/a/../account/login", server.local_addr().unwrap());
    let thread = std::thread::spawn(move || {
        let (mut conn, _) = server.accept().unwrap();
        let mut buf = [0; 4096];
        let n = conn.read(&mut buf).unwrap();
        let headers = String::from_utf8_lossy(&buf[..n]).to_lowercase();
        assert!(headers.starts_with("get /account/login "));
        assert!(!headers.contains("authorization:") && !headers.contains("cookie:"));
        conn.write_all(b"HTTP/1.1 302 Found\r\nLocation: /redirect\r\nSet-Cookie: sid=fixture-secret; HttpOnly\r\nSet-Cookie: other=fixture-secret; Secure\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    });
    let output = run(&["inspect", "--fetch", &url, "--format", "json"], "", 0);
    thread.join().unwrap();
    let report: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(report["cookies"][0]["key"]["path"], "/account");
    assert_eq!(report["cookies"].as_array().unwrap().len(), 2);
    assert_eq!(report["evidence"], "issued");
}

#[test]
fn conflicting_suppressions_are_never_order_dependent() {
    let dir = std::env::temp_dir().join(format!("cookie-policy-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let file = dir.join("policy.toml");
    let path = file.to_str().unwrap();
    let entry = |cookie: &str, year| {
        format!(
            "[[suppress]]\nrule='secure-missing'\ncookie='{cookie}'\nreason='test'\nexpires='{year}-01-01'\n"
        )
    };
    for (left, right) in [("sid", "sid"), ("s*", "sid"), ("s*", "*id")] {
        let (a, b) = (entry(left, 2000), entry(right, 2100));
        for (first, second) in [(&a, &b), (&b, &a)] {
            fs::write(path, format!("version=1\n{first}{second}")).unwrap();
            run(&["validate", path], "", 2);
            for now in [None, Some("0"), Some("946684800"), Some("1700000000")] {
                let mut args = vec![
                    "inspect",
                    "--policy",
                    path,
                    "--url",
                    URL,
                    "--format",
                    "json",
                    "--fail-on",
                    "medium",
                    concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/response.txt"),
                ];
                if let Some(t) = now {
                    args.extend(["--now", t]);
                }
                assert!(run(&args, "", 2).is_empty());
            }
        }
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn malformed_fields_are_local_but_incomplete_exports_fail() {
    let input = "a=fixture-secret; SameSite=None\r\n\r\nAuthorization: Bearer fixture-secret\r\nCookie:sid=fixture-secret\nb=fixture-secret; SameSite=None";
    let result = run(&["inspect", "--format", "json"], input, 0);
    let doc: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(doc["complete"], false);
    assert_eq!(doc["rejected_count"], 2);
    assert_eq!(doc["cookies"][3]["metadata"]["name"], "b");
    assert!(
        doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["field_index"] == 4 && r["line"] == 5)
    );
    run(&["inspect", "--fail-on-unknown"], input, 1);
    for format in ["snapshot", "draft"] {
        assert!(run(&["inspect", "--format", format], input, 2).is_empty());
    }
    for invalid in [
        "Authorization:fixture-secret=foo",
        "Cookie:sid=fixture-secret",
        "Proxy-Authorization: Basic fixture-secret",
        "sid=fixture-secret\0",
    ] {
        assert!(run(&["inspect"], invalid, 2).is_empty());
    }
    let file = std::env::temp_dir().join(format!("cookie-lines-{}.txt", std::process::id()));
    fs::write(
        &file,
        b"a=fixture-secret\ninvalid=fixture-secret\xff\nb=fixture-secret; SameSite=None",
    )
    .unwrap();
    let output = run(
        &["inspect", file.to_str().unwrap(), "--format", "sarif"],
        "",
        0,
    );
    fs::remove_file(file).unwrap();
    let sarif: Value = serde_json::from_str(&output).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|r| r["ruleId"] == "unparseable-field"
        && r["locations"][0]["physicalLocation"]["region"]["startLine"] == 2));
    assert!(
        results
            .iter()
            .any(|r| r["properties"]["claim"] == "predicted"
                && r["locations"][0]["physicalLocation"]["region"]["startLine"] == 3)
    );
}

#[test]
fn response_time_and_replay_are_distinct() {
    for explicit in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let thread = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buffer = [0; 4096];
            assert!(conn.read(&mut buffer).unwrap() > 0);
            conn.write_all(b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=fixture-secret; Expires=Thu, 01 Jan 1970 00:00:10 GMT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        let mut args = vec!["inspect", "--fetch", url.as_str(), "--format", "json"];
        if explicit {
            args.extend(["--now", "0"]);
        }
        let result: Value = serde_json::from_str(&run(&args, "", 0)).unwrap();
        thread.join().unwrap();
        assert_eq!(
            result["time_source"],
            if explicit { "explicit" } else { "response" }
        );
        assert_eq!(result["cookies"][0]["metadata"]["is_deletion"], !explicit);
        assert!(
            result["findings"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["claim"] != "static")
        );
    }
    let file = std::env::temp_dir().join(format!("cookie-time-{}.json", std::process::id()));
    let data = run(
        &["inspect", "--now", "0", "--format", "snapshot"],
        "sid=fixture-secret; Expires=01 Jan 70 00:00:10 GMT",
        0,
    );
    fs::write(&file, data).unwrap();
    let replay: Value = serde_json::from_str(&run(
        &[
            "inspect",
            "--saved",
            file.to_str().unwrap(),
            "--format",
            "json",
        ],
        "",
        0,
    ))
    .unwrap();
    fs::remove_file(file).unwrap();
    assert_eq!(replay["time_source"], "snapshot");
    assert_eq!(replay["reference_time"], 0);
    assert_eq!(replay["cookies"][0]["metadata"]["is_deletion"], false);
}

#[test]
fn lifecycle_entry_points() {
    let flow: Value =
        serde_json::from_str(include_str!("../../../fixtures/lifecycle.json")).unwrap();
    for (i, expected) in [
        "deletion_issued",
        "incomplete_flow",
        "sequence_unknown",
        "possible_deletion_scope_mismatch",
        "key_incomplete",
    ]
    .into_iter()
    .enumerate()
    {
        let mut data = flow.clone();
        match i {
            1 => {
                data["coverage"] = "partial".into();
                data["events"].as_array_mut().unwrap().pop();
            }
            2 => data["events"].as_array_mut().unwrap().reverse(),
            3 => {
                data["events"][4]["key"] = flow["target"].clone();
                data["events"][4]["key"]["path"] = "/other".into();
            }
            4 => data["events"][0]["key"] = serde_json::json!({"unresolved":"sid"}),
            _ => {}
        }
        let input = data.to_string();
        let cli = run(&["lifecycle"], &input, 0);
        assert_eq!(
            cli.trim(),
            cookie_inspector_engine::lifecycle(&input).unwrap()
        );
        assert!(cli.contains(expected));
        if i == 0 {
            let report: Value = serde_json::from_str(&cli).unwrap();
            assert_eq!(report["server_revocation"], "unknown");
            assert_eq!(
                report["records"][2]["attributes"],
                serde_json::json!(["same_site", "lifetime"])
            );
            assert_eq!(
                report["records"][3]["reasons"],
                serde_json::json!(["InvalidPrefix", "Other"])
            );
            assert!(cli.contains("send_excluded") && !cli.contains("FutureCode"));
        }
    }
    for key in ["value", "hash", "authorization", "header"] {
        let mut data = flow.clone();
        data["events"][0]["evidence"]["issued"][key] = "fixture-secret".into();
        run(&["lifecycle"], &data.to_string(), 2);
    }
    let mut bad = flow.clone();
    bad["schema_version"] = 9.into();
    run(&["lifecycle"], &bad.to_string(), 2);
    bad = flow.clone();
    bad["events"] = Value::Array(vec![flow["events"][0].clone(); 257]);
    run(&["lifecycle"], &bad.to_string(), 2);
    assert!(cookie_inspector_engine::lifecycle(&" ".repeat(1_048_577)).is_err());
}

#[test]
fn opt_in_gates_and_exit_codes() {
    let dir = std::env::temp_dir().join(format!("cookie-ci-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let file = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    let snapshot = |name: &str, field: &str, url: &str| {
        let path = file(name);
        fs::write(
            &path,
            run(&["inspect", "--format", "snapshot", "--url", url], field, 0),
        )
        .unwrap();
        path
    };
    let good = snapshot(
        "good",
        "sid=fixture-secret; Secure; HttpOnly; SameSite=Lax",
        URL,
    );
    let missing = "sid=fixture-secret; HttpOnly; SameSite=Lax";
    let bad = snapshot("bad", missing, URL);
    let other = snapshot("other", "other=x; Secure; HttpOnly; SameSite=Lax", URL);
    let different = snapshot("different", missing, "https://other.example.org/");
    let policy = file("settings.toml");
    let declaration =
        "version=1\n[[cookie]]\nmatch='sid'\npurpose='session'\n[cookie.require]\nsecure=true";
    fs::write(&policy, declaration).unwrap();
    let gate = |a: &str, b: &str, flag: &str, code: i32| {
        let out = run(
            &["diff", a, b, "--format", "json", "--policy", &policy, flag],
            "",
            code,
        );
        let report: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(report["ci"]["failed"], code == 1);
        report
    };
    let new = "--fail-on-new-violation";
    run(&["diff", &good, &bad], "", 0);
    gate(&good, &bad, new, 1);
    gate(&good, &bad, "--fail-on-weakening", 1);
    gate(&bad, &bad, new, 0);
    gate(&bad, &good, new, 0);
    gate(&bad, &bad, "--fail-on-policy", 1);
    gate(&good, &different, "--fail-on-unknown", 1);
    gate(&good, &different, new, 0);
    gate(&good, &other, "--fail-on-unknown", 1);
    run(
        &[
            "inspect",
            "--url",
            URL,
            "--policy",
            &policy,
            "--fail-on-policy",
        ],
        missing,
        1,
    );
    // Argument validation may exit before reading stdin. Keep valid input
    // available without racing a write to an already closed pipe.
    let response = file("response.txt");
    fs::write(&response, missing).unwrap();
    run(&["inspect", &response, "--fail-on-policy"], "", 2);
    run(&["diff", &good, &policy, new], "", 2);
    fs::write(&policy,format!("{declaration}\n[[suppress]]\nrule='secure-missing'\ncookie='sid'\nreason='fixture-secret'\n[[suppress]]\nrule='policy-secure'\ncookie='sid'\nreason='fixture-secret'")).unwrap();
    let suppressed = run(
        &[
            "inspect",
            "--format",
            "json",
            "--url",
            URL,
            "--policy",
            &policy,
            "--fail-on-policy",
            "--fail-on",
            "high",
        ],
        missing,
        0,
    );
    let suppressed: Value = serde_json::from_str(&suppressed).unwrap();
    assert_eq!(
        suppressed["ci"],
        serde_json::json!({"failed":false,"reasons":[]})
    );
    assert!(
        suppressed["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["suppressed"] == true)
    );
    let report = gate(&good, &bad, new, 0);
    assert!(report["changes"].to_string().contains("new_violation"));
    gate(&good, &bad, "--fail-on-policy", 0);
    gate(&good, &bad, "--fail-on-weakening", 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn locations_and_recovery_never_echo_source() {
    for cmd in ["inspect", "diff", "validate", "lifecycle"] {
        assert!(run(&[cmd, "--help"], "", 0).contains(cmd));
        assert!(run(&[cmd, "--version"], "", 0).contains(env!("CARGO_PKG_VERSION")));
    }
    assert!(run(&["--version"], "", 0).contains(env!("CARGO_PKG_VERSION")));
    let file = std::env::temp_dir().join(format!("fixture-secret-{}.toml", std::process::id()));
    let path = file.to_str().unwrap();
    let verify = |cmd: &str, expected: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_cookie-inspector"))
            .args([cmd, path])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        let error = String::from_utf8(out.stderr).unwrap();
        assert!(!error.contains("fixture-secret") && !error.contains(path));
        assert!(error.contains(expected), "{error}");
    };
    verify("validate", "read:");
    verify("inspect", "read:");
    for policy in [
        "version=1\ntypo='fixture-secret'",
        "version=1\n[[suppress]]\nrule='secure-missing'\ncookie='sid'\nreason='fixture-secret'\nexpires='2026-02-30'",
        "version=1\n[[",
    ] {
        let (line, code) = cookie_inspector_engine::validate_located(policy)
            .err()
            .unwrap();
        fs::write(&file, policy).unwrap();
        verify("validate", &format!("line {line} [{code}]"));
    }
    fs::write(&file, "\nAuthorization: fixture-secret").unwrap();
    verify("inspect", "line 2: input syntax");
    fs::write(&file, format!("sid=fixture-secret\n{}", "x".repeat(16385))).unwrap();
    verify("inspect", "line 2: limit");
    fs::write(&file, "version=1").unwrap();
    run(&["validate", path], "", 0);
    fs::remove_file(&file).unwrap();
}

#[test]
fn exact_json_time_and_age_boundaries() {
    let limit = (1_i64 << 53) - 1;
    for n in [
        i64::MIN,
        -limit - 1,
        -limit,
        -limit + 1,
        limit,
        limit + 1,
        limit + 2,
        i64::MAX,
    ] {
        let ok = n.unsigned_abs() <= limit as u64;
        let rc = if ok { 0 } else { 2 };
        let result = run(
            // Invalid --now can close stdin before the parent writes.
            &[
                "inspect",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/response.txt"),
                "--format",
                "json",
                "--now",
                &n.to_string(),
            ],
            "",
            rc,
        );
        let snapshot = run(
            &["inspect", "--format", "snapshot"],
            &format!("sid=fixture-secret; Max-Age={n}"),
            rc,
        );
        if ok {
            assert_eq!(
                serde_json::from_str::<Value>(&result).unwrap()["reference_time"],
                n
            );
            assert_eq!(
                cookie_inspector_engine::Batch::load(&snapshot)
                    .unwrap()
                    .cookies[0]
                    .max_age_seconds,
                Some(n)
            );
        } else {
            assert!(result.is_empty() && snapshot.is_empty());
        }
    }
}

#[test]
fn gates_explain_json_and_reject_duplicate_values() {
    for (key, value) in [
        ("--fail-on", "high"),
        ("--format", "json"),
        ("--now", "0"),
        ("--policy", "fixture-secret"),
        ("--url", URL),
        ("--scope", "sample"),
        ("--evidence", "static"),
        ("--fetch", URL),
    ] {
        run(&["inspect", key, value, key, value], "", 2);
    }
    for args in [
        &["inspect", "--fail-on", "high", "--fail-on", "critical"][..],
        &["inspect", "--fail-on-weakening"],
        &["inspect", "--fail-on-new-violation"],
        &["diff", "--fail-on", "high", "a", "b"],
        &["inspect", "--fetch", URL, "--url", URL],
    ] {
        run(args, "", 2);
    }
    let inspect = |options: &[&str], input, code| {
        let mut args = vec!["inspect", "--format", "json", "--url", URL];
        args.extend_from_slice(options);
        serde_json::from_str::<Value>(&run(&args, input, code)).unwrap()
    };
    let field = "sid=fixture-secret; SameSite=None; HttpOnly";
    assert!(inspect(&[], field, 0).get("ci").is_none());
    for (options, input, reasons) in [
        (
            &["--fail-on", "high"][..],
            field,
            serde_json::json!(["threshold"]),
        ),
        (&["--fail-on", "critical"], field, serde_json::json!([])),
        (
            &["--fail-on-unknown"],
            "sid=fixture-secret; Secure; SameSite=Lax",
            serde_json::json!(["unknown"]),
        ),
        (
            &["--fail-on", "high", "--fail-on-unknown"],
            "Cookie:sid=fixture-secret\nsid=fixture-secret; SameSite=None",
            serde_json::json!(["threshold", "unknown"]),
        ),
    ] {
        let failed = !reasons.as_array().unwrap().is_empty();
        assert_eq!(
            inspect(options, input, i32::from(failed))["ci"],
            serde_json::json!({"failed":failed,"reasons":reasons})
        );
    }
}
