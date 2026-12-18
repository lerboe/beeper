//! Every `__arg_nonnull` argument of a global or freplace function is checked
//! against NULL before the function uses it.
//!
//! The verifier only honours `__arg_nonnull` from Linux 6.8 on. Older kernels
//! verify such an argument as possibly NULL and reject the parser on its first
//! dereference. A kernel new enough to run the other tests accepts a missing
//! check, so this reads the sources instead and needs no BPF at all.

use std::{fs, path::Path};

/// The parser sources whose functions are loaded as global or freplace
/// programs.
const SOURCES: &[&str] = &["src/http1/parser.bpf.c", "src/http2/parser.bpf.c"];

/// A function definition that the verifier checks on its own.
struct GlobalFn {
    name: String,
    line: usize,
    nonnull_args: Vec<String>,
    body: Vec<String>,
}

/// Returns the name of every pointer argument in `params` that carries
/// `__arg_nonnull`, e.g. `pres` for `struct http_parse_res *pres __arg_nonnull`.
fn nonnull_args(params: &str) -> Vec<String> {
    params
        .split(',')
        .filter(|p| p.contains("__arg_nonnull"))
        .map(|p| {
            let p = p.replace("__arg_nonnull", "");
            let name = p.rsplit(['*', ' ']).find(|s| !s.trim().is_empty());
            name.expect("argument name").trim().to_string()
        })
        .collect()
}

/// Finds every non-static function definition in `src`. Static functions are
/// inlined into their callers and verified there, so their tags are moot.
fn global_fns(src: &str) -> Vec<GlobalFn> {
    let lines: Vec<&str> = src.lines().collect();
    let mut fns = Vec::new();

    for (i, line) in lines.iter().enumerate() {
        let is_def = !line.starts_with(char::is_whitespace)
            && !line.starts_with("static")
            && !line.starts_with('#')
            && !line.starts_with("//")
            && line.contains('(')
            && line.trim_end().ends_with('{');
        if !is_def {
            continue;
        }

        let (head, rest) = line.split_once('(').expect("parameter list");
        let params = &rest[..rest.rfind(')').expect("end of parameter list")];
        let name = head.split_whitespace().last().expect("function name");
        let body = lines[i + 1..]
            .iter()
            .take_while(|l| !l.starts_with('}'))
            .map(|l| l.trim().to_string())
            .collect();

        fns.push(GlobalFn {
            name: name.trim_start_matches('*').to_string(),
            line: i + 1,
            nonnull_args: nonnull_args(params),
            body,
        });
    }

    fns
}

#[test]
fn null_check_every_nonnull_argument_first() {
    let mut checked = 0;

    for src in SOURCES {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(src);
        let text = fs::read_to_string(&path).expect("read parser source");

        for f in global_fns(&text) {
            // The checks open the body, before any statement could use an argument.
            let leading: Vec<&String> = f
                .body
                .iter()
                .filter(|l| !l.is_empty() && !l.starts_with("//"))
                .take_while(|l| l.starts_with("beeper_check_nonnull("))
                .collect();

            for arg in &f.nonnull_args {
                let check = format!("beeper_check_nonnull({arg},");
                assert!(
                    leading.iter().any(|l| l.starts_with(&check)),
                    "{src}:{}: {}() does not open with `beeper_check_nonnull({arg}, ...)`; \
                     kernels before 6.8 reject it without one",
                    f.line,
                    f.name,
                );
                checked += 1;
            }
        }
    }

    // Guards against the scan silently finding nothing.
    assert!(checked >= 20, "only {checked} __arg_nonnull arguments found");
}

#[test]
fn nonnull_args_are_named() {
    assert_eq!(
        nonnull_args("const struct sk_msg_md *msg, struct http_parse_res *pres __arg_nonnull"),
        ["pres"]
    );
    assert_eq!(
        nonnull_args("u8 idx, struct bytes* str __arg_nonnull, struct x *y __arg_nonnull"),
        ["str", "y"]
    );
    assert!(nonnull_args("struct null_prefix *null_prefix").is_empty());
}
