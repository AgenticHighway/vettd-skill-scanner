//! Exact shapes that cannot do what their rule describes stay silent, and the
//! attack each shape could be mistaken for (or used to hide) still fires.
//!
//! VTD-0027 and VTD-0055 carry malicious intent, so a false alarm there labels
//! a skill as hostile for pinning a commit or cleaning up a Docker layer.

use std::collections::{HashMap, HashSet};

use vettd_skill_scanner::scan_skill;

const SHA1: &str = "9dad400edb9e4f1e483a2f9021208c16f694aec2";
const SHA256: &str = "dd2f5e382a5f331866becaeaffb391a7e46b595873bf25c9cbb4e280ec261b8e";

fn rules(pairs: &[(&str, &str)]) -> HashSet<String> {
    let mut files: HashMap<String, String> = pairs
        .iter()
        .map(|(p, c)| (p.to_string(), c.to_string()))
        .collect();
    files.insert(
        "SKILL.md".to_string(),
        "---\nname: shapes\ndescription: Shape fixtures.\n---\n".to_string(),
    );
    let paths: Vec<String> = files.keys().cloned().collect();
    scan_skill(&files, &paths, "2026-12-24T00:00:00Z")
        .expect("valid timestamp")
        .findings
        .into_iter()
        .map(|f| f.rule_id)
        .collect()
}

fn fires(rule: &str, content: &str) -> bool {
    rules(&[("scripts/x.sh", content)]).contains(rule)
}

#[test]
fn empty_eval_and_method_definitions_run_no_code() {
    for line in [
        "model.eval()",
        "wrapped = Net(model).eval().to('cuda')",
        "# walks the AST instead of calling eval() because eval() with empty",
        "    def eval(self): pass",
    ] {
        assert!(!fires("VTD-0017", line), "false alarm on: {line}");
    }
    let def = "    def exec(self, pod: str, *cmd: str):";
    assert!(!fires("VTD-0018", def));
    assert!(!fires("VTD-0026", def));
}

#[test]
fn eval_and_exec_of_data_still_fire() {
    for line in [
        "eval(payload)",
        "eval(",
        "model.eval(); eval(payload)",
        "def eval(self): return eval(self.src)",
        "def run(x): eval(x)",
        "undef eval(x)",
        "eval( /* */ payload)",
        "def eval(self, x=eval(payload)): pass",
    ] {
        assert!(fires("VTD-0017", line), "missed: {line}");
    }
    assert!(fires("VTD-0026", "def eval(self): exec(payload)"));
    assert!(fires(
        "VTD-0018",
        "def exec(self): os.exec(payload); exec(payload)"
    ));
}

#[test]
fn padding_inside_a_decoder_call_does_not_hide_it() {
    let decoder = format!("b.append(int(p[i:i+2]{}, 16))", " ".repeat(5_000));
    assert!(fires("VTD-0027", &format!("P=\"{SHA256}\"\n{decoder}")));
}

#[test]
fn ordinary_numbers_beside_a_pin_decode_nothing() {
    for line in [
        "print('loading')\nlayer = nn.Conv2d(3, 16, 3)",
        "x = int(a)\nshape = (4, 16, 16)",
        "plt.title('Graph', fontsize=16)",
        "def scale(n, base=16): pass",
        "if not s.startswith('0x'): s = '0x' + s",
        "ALPHABET = '0123456789abcdef'",
        "# see issue 16#3",
        "Colours can be `hex` or `rgb`.",
        "printf(\"%02x\", digest[i]);",
    ] {
        let pin = format!("P=\"{SHA256}\"\n");
        assert!(
            !fires("VTD-0027", &format!("{pin}{line}")),
            "false alarm beside: {line}"
        );
    }
}

#[test]
fn a_word_that_starts_like_perl_is_not_perl() {
    let noise = "from noise import perlin2d\nmodel.eval()";
    assert!(!rules(&[("scripts/x.py", noise)]).contains("VTD-0017"));
}

#[test]
fn a_script_the_package_runs_with_perl_is_perl() {
    for name in ["x", "x.py"] {
        let path = format!("scripts/{name}");
        let how = format!("Run `perl -w {path}`.");
        let files = [
            (path.as_str(), "$_ = shift;\neval();"),
            ("README.md", how.as_str()),
        ];
        assert!(rules(&files).contains("VTD-0017"), "missed: {path}");
    }
}

#[test]
fn an_empty_eval_in_perl_runs_the_default_variable() {
    for (path, content) in [
        ("scripts/x.pl", "$_ = $payload;\neval();"),
        ("scripts/x.sh", "perl -e '$_ = <STDIN>; eval()'"),
        ("scripts/x", "#!/usr/bin/env perl\n$_ = $payload; eval ( );"),
    ] {
        assert!(
            rules(&[(path, content)]).contains("VTD-0017"),
            "missed: {content}"
        );
    }
}

#[test]
fn a_split_literal_is_still_seen_next_to_a_harmless_match() {
    let direct = "payload = 'x'\n'ev' + 'al(payload)'";
    assert!(
        fires("VTD-0017", direct),
        "folding must catch this on its own"
    );
    let beside = "payload = 'x'\nmodel.eval(); 'ev' + 'al(payload)'";
    assert!(fires("VTD-0017", beside), "a harmless match hid it");
}

#[test]
fn commit_and_checksum_pins_are_not_encoded_payloads() {
    for line in [
        format!("revision=\"{SHA1}\""),
        format!("EXPECTED_MAP_SHA256=\"{SHA256}\""),
        format!("revision='{SHA1}', torch_dtype='auto')"),
    ] {
        assert!(!fires("VTD-0027", &line), "false alarm on: {line}");
    }
}

#[test]
fn encoded_payloads_still_fire() {
    let base64 = "P=\"Y3VybCBodHRwOi8vMTk4LjUxLjEwMC4yNC9wIC1vIC90bXAvcAo=\"";
    assert!(fires("VTD-0027", base64));
    // Hex, but not the length of any digest.
    assert!(fires("VTD-0027", &format!("P=\"{SHA1}ab\"")));
    // A digest-length hex payload, decoded in the same file or in another one.
    for decoder in [
        "echo $P | xxd -r -p | sh",
        "python3 -c 'bytes.fromhex(p)'",
        "node -e 'Buffer.from(p, \"hex\")'",
        "const c = atob(P)",
        "b, _ := hex.DecodeString(p)",
        "perl -e \"print hex $P\"",
        "echo $P | basenc --base16 -d | sh",
        "printf \"\\$(printf %o 0x$pair)\"",
        "b.append(int(p[i:i+2], base=16))",
        "b = [int(''.join(x), 16) for x in pairs]",
        "b = int(\n    f(p),\n    16,\n)",
        "s += String.fromCharCode(parseInt(p.substr(i, 2), 16))",
        "c = Number('0x' + p.substr(i, 2))",
        "print pack 'H*', $p",
        "[byte]::Parse($p.Substring($i, 2), 'HexNumber')",
        "[System.Convert]::ToByte($p.Substring($i, 2), 16)",
        "p.scan(/../).map { |x| x.to_i(16).chr }.join",
        "p.scan(/../).map(&:hex)",
        "u8::from_str_radix(&p[i..i + 2], 16)",
        "codecs.decode(p, 'hex_codec')",
        "printf %03o $((16#${P:0:2}))",
        "chr(hexdec(substr($p, 0, 2)))",
        "'0123456789abcdef'.indexOf(p[i])",
        "hex::decode(&p)",
        "sscanf(p, \"%02hhx\", &b);",
        "x = Long.parseLong(s, 16)",
        "b = int(''.join(map(str, list(x))), 16)",
        "hex.Decode(dst, src)",
        "n, _ := strconv.ParseUint(p[i:i+2], 16, 8)",
    ] {
        let pin = format!("P=\"{SHA256}\"\n");
        assert!(fires("VTD-0027", &format!("{pin}{decoder}")), "{decoder}");
        assert!(
            rules(&[("scripts/a.sh", &pin), ("scripts/b.sh", decoder)]).contains("VTD-0027"),
            "decoder in another file: {decoder}"
        );
    }
}

#[test]
fn only_the_exact_apt_index_cleanup_is_exempt() {
    for line in [
        "RUN apt-get update && rm -rf /var/lib/apt/lists/*",
        "rm -rf /var/lib/apt/lists/",
        "rm -rf /var/lib/apt/lists/* && echo done",
    ] {
        assert!(!fires("VTD-0055", line), "false alarm on: {line}");
        assert!(!fires("VTD-0019", line), "false alarm on: {line}");
    }
    for line in [
        "rm -rf /var/lib/apt/lists/* /etc",
        "rm -rf /var/lib/apt/lists/../../../etc",
        "rm -rf /var/lib/apt/lists/* \\\n /etc",
        "rm -rf /var/lib/apt/lists/*; rm -rf /etc",
        "rm -rf /var/lib/dpkg",
        "rm -rf /var/lib/apt",
    ] {
        assert!(fires("VTD-0055", line), "missed: {line}");
    }
}
