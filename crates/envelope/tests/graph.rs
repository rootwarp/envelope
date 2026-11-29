//! The crate graph test.
//!
//! The architecture puts the layers of Envelope into the crate graph. Each rule
//! of this file is a property of the `Cargo.toml` files. One test reads the
//! declared dependencies of each workspace package from `cargo metadata` and
//! checks each rule. Each rule also has a negative test. The negative test adds
//! one forbidden edge to a document that obeys the rules. The check must then
//! report that rule for that edge, and nothing more.
//!
//! D1 is a rule about paths: `envelope-erasure` and `envelope-crypt` do not
//! reach each other through a chain of edges. Only the first edge of a chain
//! can be a dev-dependency, because Cargo does not build the dev-dependencies
//! of a dependency. A D1 violation names the full path.
//!
//! A rule about two workspace crates applies to each dependency kind, because a
//! test edge also joins two layers. A rule that limits the dependencies of a
//! crate applies to the normal and the build dependencies only, because only
//! those go into the binary.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use serde_json::{Value, json};

const AGE: &str = "envelope-age";
const ERASURE: &str = "envelope-erasure";
const MANIFEST: &str = "envelope-manifest";
const FILETXN: &str = "envelope-filetxn";
const CRYPT: &str = "envelope-crypt";
const KEY: &str = "envelope-key";
const PIPELINE: &str = "envelope-pipeline";
const ENVELOPE: &str = "envelope";

/// The workspace packages of architecture section 3.
const MEMBERS: [&str; 8] = [
    AGE, ERASURE, MANIFEST, FILETXN, CRYPT, KEY, PIPELINE, ENVELOPE,
];

/// The crates that `envelope-pipeline` can depend on (D2). The pipeline takes
/// the SHA-256 of a manifest blob (architecture section 9.3) through
/// `envelope_erasure::digest`. Thus, strict D2 holds with no `sha2` in the
/// pipeline.
const PIPELINE_ALLOWED: [&str; 5] = [KEY, CRYPT, ERASURE, MANIFEST, FILETXN];

/// The crates that `envelope-key` can depend on (D5, D8): three workspace
/// crates, the hash crates, `getrandom` for the seed of the pin (AD-15),
/// `base64` for the pin (architecture section 8) and `zeroize` for the secret
/// types (AD-6).
const KEY_ALLOWED: [&str; 9] = [
    AGE,
    CRYPT,
    FILETXN,
    "sha2",
    "hkdf",
    "hmac",
    "getrandom",
    "base64",
    "zeroize",
];

/// The cipher, curve and KEM crates. Only `envelope-age` can depend on them
/// (AD-2). AD-2 names the first four. `shake` has the SHAKE functions that
/// `sha3` 0.12 moved out of `sha3`. The other names are the common crates of
/// the same kinds.
const PRIMITIVE_CRATES: [&str; 15] = [
    "x25519-dalek",
    "chacha20poly1305",
    "sha3",
    "ml-kem",
    "shake",
    "curve25519-dalek",
    "ed25519-dalek",
    "chacha20",
    "poly1305",
    "aes",
    "aes-gcm",
    "hpke",
    "ring",
    "aws-lc-rs",
    "openssl",
];

/// The signal crate. Only `envelope` can depend on it.
const SIGNAL_CRATE: &str = "signal-hook";

/// The crate of the safe system calls of the plugin transport (FR-RY-05).
/// Only `envelope` can depend on it.
const SYSTEM_CRATE: &str = "rustix";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Normal,
    Build,
    Dev,
}

impl Kind {
    /// Tells if an edge of this kind goes into the binary.
    fn ships(self) -> bool {
        matches!(self, Kind::Normal | Kind::Build)
    }
}

#[derive(Debug)]
struct Edge {
    from: String,
    to: String,
    kind: Kind,
}

#[derive(Debug)]
struct Graph {
    members: BTreeSet<String>,
    edges: Vec<Edge>,
}

#[derive(Debug, PartialEq, Eq)]
struct Violation {
    rule: &'static str,
    edge: String,
}

impl Graph {
    /// Reads the packages and their declared dependencies from the output of
    /// `cargo metadata --no-deps`. A field that is missing or has an unknown
    /// value is an error, so that a change of the format cannot pass the check.
    fn from_metadata(doc: &Value) -> Result<Graph, String> {
        let packages = doc
            .get("packages")
            .and_then(Value::as_array)
            .ok_or("metadata has no packages array")?;
        let mut members = BTreeSet::new();
        let mut edges = Vec::new();
        for package in packages {
            let from = str_field(package, "name")?;
            members.insert(from.to_owned());
            let deps = package
                .get("dependencies")
                .and_then(Value::as_array)
                .ok_or_else(|| format!("package {from} has no dependencies array"))?;
            for dep in deps {
                // `name` is the package name, also for a renamed dependency.
                let to = str_field(dep, "name")?;
                let kind = match dep.get("kind") {
                    Some(Value::Null) => Kind::Normal,
                    Some(Value::String(s)) if s == "build" => Kind::Build,
                    Some(Value::String(s)) if s == "dev" => Kind::Dev,
                    other => return Err(format!("dependency {from} -> {to} has kind {other:?}")),
                };
                edges.push(Edge {
                    from: from.to_owned(),
                    to: to.to_owned(),
                    kind,
                });
            }
        }
        Ok(Graph { members, edges })
    }

    fn is_member(&self, name: &str) -> bool {
        self.members.contains(name)
    }
}

fn str_field<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("metadata entry has no string field {key}: {value}"))
}

/// Gives each rule that the graph breaks.
fn check(graph: &Graph) -> Vec<Violation> {
    let mut found = d1_violations(graph);
    found.extend(graph.edges.iter().flat_map(|edge| {
        broken_rules(graph, edge)
            .into_iter()
            .map(move |rule| Violation {
                rule,
                edge: describe(edge),
            })
    }));
    found
}

fn describe(edge: &Edge) -> String {
    format!("{} -> {} ({:?})", edge.from, edge.to, edge.kind)
}

/// Gives a D1 violation for each direction in which `envelope-erasure` and
/// `envelope-crypt` reach each other. The Go gate also checks the full
/// closure, not only the direct edges.
fn d1_violations(graph: &Graph) -> Vec<Violation> {
    [(ERASURE, CRYPT), (CRYPT, ERASURE)]
        .into_iter()
        .filter_map(|(from, to)| {
            let hops = path(graph, from, to)?;
            Some(Violation {
                rule: "D1",
                edge: hops
                    .iter()
                    .map(|e| describe(e))
                    .collect::<Vec<_>>()
                    .join(", "),
            })
        })
        .collect()
}

/// Finds the shortest path of edges from `from` to `to`. The first edge can be
/// of each kind. Each later edge must ship, because Cargo does not build the
/// dev-dependencies of a dependency.
fn path<'a>(graph: &'a Graph, from: &'a str, to: &str) -> Option<Vec<&'a Edge>> {
    let mut reached_by: BTreeMap<&str, &Edge> = BTreeMap::new();
    let mut seen = BTreeSet::from([from]);
    let mut queue = VecDeque::from([from]);
    while let Some(node) = queue.pop_front() {
        let out = graph
            .edges
            .iter()
            .filter(|e| e.from == node && (node == from || e.kind.ships()));
        for edge in out {
            let next = edge.to.as_str();
            if !seen.insert(next) {
                continue;
            }
            reached_by.insert(next, edge);
            if next == to {
                let mut hops = Vec::new();
                let mut at = next;
                while at != from {
                    let hop = reached_by[at];
                    hops.push(hop);
                    at = hop.from.as_str();
                }
                hops.reverse();
                return Some(hops);
            }
            queue.push_back(next);
        }
    }
    None
}

/// Gives the rules of architecture section 3, other than D1, that one edge
/// breaks.
fn broken_rules(graph: &Graph, edge: &Edge) -> Vec<&'static str> {
    let (from, to) = (edge.from.as_str(), edge.to.as_str());
    let ships = edge.kind.ships();
    let mut rules = Vec::new();
    if from == PIPELINE && ships && !PIPELINE_ALLOWED.contains(&to) {
        rules.push("D2");
    }
    if to == PIPELINE && from != ENVELOPE {
        rules.push("D3");
    }
    if from == MANIFEST && graph.is_member(to) {
        rules.push("D4");
    }
    if from == KEY && ships && !KEY_ALLOWED.contains(&to) {
        rules.push("D8");
    }
    if from == FILETXN && ships {
        rules.push("D13");
    }
    if from != AGE && ships && PRIMITIVE_CRATES.contains(&to) {
        rules.push("AD-2");
    }
    if from != ENVELOPE && ships && to == SIGNAL_CRATE {
        rules.push("signal-hook");
    }
    if from != ENVELOPE && ships && to == SYSTEM_CRATE {
        rules.push("rustix");
    }
    rules
}

/// Runs `cargo metadata` one time for the test binary. The command reads the
/// manifests only, so it needs no network.
#[expect(
    clippy::disallowed_types,
    reason = "the graph test reads the workspace through cargo metadata"
)]
fn workspace_metadata() -> &'static Value {
    static METADATA: OnceLock<Value> = OnceLock::new();
    METADATA.get_or_init(|| {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
        let output = std::process::Command::new(env!("CARGO"))
            .args([
                "metadata",
                "--format-version",
                "1",
                "--no-deps",
                "--offline",
            ])
            .arg("--manifest-path")
            .arg(&manifest)
            .output()
            .expect("cargo metadata starts");
        assert!(
            output.status.success(),
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("cargo metadata prints JSON")
    })
}

fn package<'a>(doc: &'a Value, name: &str) -> &'a Value {
    doc["packages"]
        .as_array()
        .and_then(|packages| packages.iter().find(|p| p["name"] == name))
        .unwrap_or_else(|| panic!("package {name} is not in the metadata"))
}

#[test]
fn test_crate_graph_workspace_obeys_architecture_rules() {
    let graph = Graph::from_metadata(workspace_metadata()).expect("metadata parses");

    let want: BTreeSet<String> = MEMBERS.iter().map(|m| (*m).to_owned()).collect();
    assert_eq!(graph.members, want, "the workspace packages");
    let broken: Vec<String> = check(&graph)
        .iter()
        .map(|v| format!("{}: {}", v.rule, v.edge))
        .collect();
    assert!(broken.is_empty(), "broken rules: {broken:#?}");
}

#[test]
fn test_envelope_package_has_library_and_binary_targets() {
    let targets = package(workspace_metadata(), ENVELOPE)["targets"]
        .as_array()
        .expect("targets array");
    for kind in ["lib", "bin"] {
        assert!(
            targets
                .iter()
                .any(|t| t["name"] == ENVELOPE && t["kind"] == json!([kind])),
            "envelope has no {kind} target named envelope: {targets:?}"
        );
    }
}

/// The feature of the fake age plugin of the tests.
const FAKE_FEATURE: &str = "fakeplugin";

#[test]
fn test_fake_plugin_binary_needs_a_feature_that_is_not_a_default() {
    let envelope = package(workspace_metadata(), ENVELOPE);
    let targets = envelope["targets"].as_array().expect("targets array");
    let plugins: Vec<&Value> = targets
        .iter()
        .filter(|t| {
            t["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("age-plugin-"))
        })
        .collect();
    assert_eq!(plugins.len(), 1, "the fake plugin targets: {plugins:?}");
    assert_eq!(plugins[0]["name"], "age-plugin-envtest");
    assert_eq!(plugins[0]["kind"], json!(["bin"]));
    assert_eq!(plugins[0]["required-features"], json!([FAKE_FEATURE]));
    let features = envelope["features"].as_object().expect("features object");
    assert_eq!(features[FAKE_FEATURE], json!(["dep:envelope-age"]));
    assert!(
        !features.contains_key("default"),
        "envelope has default features: {features:?}"
    );
    for (name, enables) in features {
        if name != FAKE_FEATURE {
            assert!(
                !enables.to_string().contains(FAKE_FEATURE),
                "the feature {name} turns on {FAKE_FEATURE}"
            );
        }
    }
}

/// The package has two binaries with the feature `fakeplugin`. Thus,
/// `cargo run -p envelope` needs a default binary.
#[test]
fn test_envelope_package_runs_the_envelope_binary_by_default() {
    let envelope = package(workspace_metadata(), ENVELOPE);
    assert_eq!(envelope["default_run"], json!(ENVELOPE));
}

#[test]
fn test_envelope_depends_on_age_only_through_the_fake_plugin_feature() {
    let envelope = package(workspace_metadata(), ENVELOPE);
    let deps = envelope["dependencies"]
        .as_array()
        .expect("dependencies array");
    let age: Vec<&Value> = deps.iter().filter(|d| d["name"] == AGE).collect();
    assert_eq!(age.len(), 1, "the edges envelope -> envelope-age: {age:?}");
    assert_eq!(age[0]["kind"], Value::Null);
    assert_eq!(age[0]["optional"], json!(true));
}

#[test]
fn test_unsafe_code_is_forbidden_in_format_crates() {
    let doc = workspace_metadata();
    let root = doc["workspace_root"].as_str().expect("workspace_root");
    let root_manifest =
        fs::read_to_string(Path::new(root).join("Cargo.toml")).expect("read root Cargo.toml");
    assert!(
        section_has(
            &root_manifest,
            "[workspace.lints.rust]",
            "unsafe_code = \"forbid\""
        ),
        "the root Cargo.toml does not forbid unsafe_code in [workspace.lints.rust]"
    );
    for name in [AGE, ERASURE, MANIFEST] {
        let path = package(doc, name)["manifest_path"]
            .as_str()
            .expect("manifest_path");
        let manifest = fs::read_to_string(path).expect("read crate Cargo.toml");
        assert!(
            section_has(&manifest, "[lints]", "workspace = true"),
            "{name} does not inherit the workspace lints"
        );
    }
}

/// Tells if a TOML table has a line with `entry`. The compare ignores spaces.
fn section_has(text: &str, header: &str, entry: &str) -> bool {
    let squeeze = |s: &str| s.split_whitespace().collect::<String>();
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            inside = squeeze(line) == squeeze(header);
        } else if inside && squeeze(line) == squeeze(entry) {
            return true;
        }
    }
    false
}

// The tests below run the check against a document that `document` makes.

/// The dependency graph that the architecture plans for the full port.
const PLANNED: &[(&str, &str, Kind)] = &[
    (ENVELOPE, PIPELINE, Kind::Normal),
    (ENVELOPE, SIGNAL_CRATE, Kind::Normal),
    (ENVELOPE, SYSTEM_CRATE, Kind::Normal),
    (ENVELOPE, "serde_json", Kind::Dev),
    (PIPELINE, KEY, Kind::Normal),
    (PIPELINE, CRYPT, Kind::Normal),
    (PIPELINE, ERASURE, Kind::Normal),
    (PIPELINE, MANIFEST, Kind::Normal),
    (PIPELINE, FILETXN, Kind::Normal),
    (PIPELINE, AGE, Kind::Dev),
    (KEY, AGE, Kind::Normal),
    (KEY, CRYPT, Kind::Normal),
    (KEY, FILETXN, Kind::Normal),
    (KEY, "sha2", Kind::Normal),
    (KEY, "hkdf", Kind::Normal),
    (KEY, "hmac", Kind::Normal),
    (KEY, "getrandom", Kind::Normal),
    (KEY, "base64", Kind::Normal),
    (KEY, "zeroize", Kind::Normal),
    (CRYPT, AGE, Kind::Normal),
    (AGE, "x25519-dalek", Kind::Normal),
    (AGE, "chacha20poly1305", Kind::Normal),
    (AGE, "hkdf", Kind::Normal),
    (AGE, "hmac", Kind::Normal),
    (AGE, "sha2", Kind::Normal),
    (AGE, "sha3", Kind::Normal),
    (AGE, "ml-kem", Kind::Normal),
    (AGE, "shake", Kind::Normal),
    (AGE, "bech32", Kind::Normal),
    (AGE, "getrandom", Kind::Normal),
    (ERASURE, "sha2", Kind::Normal),
    (ERASURE, "reed-solomon-erasure", Kind::Dev),
    (MANIFEST, "hmac", Kind::Normal),
    (MANIFEST, "sha2", Kind::Normal),
    (MANIFEST, "subtle", Kind::Normal),
    (MANIFEST, "base64", Kind::Normal),
    (MANIFEST, "serde_json", Kind::Normal),
    (FILETXN, "tempfile", Kind::Dev),
];

fn dependency(to: &str, kind: Kind) -> Value {
    let kind = match kind {
        Kind::Normal => Value::Null,
        Kind::Build => json!("build"),
        Kind::Dev => json!("dev"),
    };
    json!({ "name": to, "kind": kind, "rename": null, "target": null })
}

/// Makes a `cargo metadata` document with the eight workspace packages, the
/// planned edges and the `extra` dependencies.
fn document(extra: &[(&str, Value)]) -> Value {
    let packages: Vec<Value> = MEMBERS
        .iter()
        .map(|&member| {
            let mut deps: Vec<Value> = PLANNED
                .iter()
                .filter(|(from, _, _)| *from == member)
                .map(|&(_, to, kind)| dependency(to, kind))
                .collect();
            deps.extend(
                extra
                    .iter()
                    .filter(|(from, _)| *from == member)
                    .map(|(_, dep)| dep.clone()),
            );
            json!({ "name": member, "dependencies": deps })
        })
        .collect();
    json!({ "packages": packages })
}

/// Gives each violation of the planned graph plus the `extra` edges, as
/// `rule: from -> to (kind)`.
fn violations_with_edges(extra: &[(&str, Value)]) -> Vec<String> {
    let graph = Graph::from_metadata(&document(extra)).expect("document parses");
    check(&graph)
        .into_iter()
        .map(|v| format!("{}: {}", v.rule, v.edge))
        .collect()
}

/// Gives each violation of the planned graph plus one edge.
fn violations_with(from: &str, dep: Value) -> Vec<String> {
    violations_with_edges(&[(from, dep)])
}

#[test]
fn test_check_planned_graph_passes() {
    let graph = Graph::from_metadata(&document(&[])).expect("document parses");
    assert_eq!(check(&graph), Vec::new());
}

#[test]
fn test_check_erasure_depends_on_crypt_fails_d1() {
    assert_eq!(
        violations_with(ERASURE, dependency(CRYPT, Kind::Normal)),
        ["D1: envelope-erasure -> envelope-crypt (Normal)"]
    );
}

#[test]
fn test_check_crypt_dev_depends_on_erasure_fails_d1() {
    assert_eq!(
        violations_with(CRYPT, dependency(ERASURE, Kind::Dev)),
        ["D1: envelope-crypt -> envelope-erasure (Dev)"]
    );
}

#[test]
fn test_check_erasure_reaches_crypt_through_key_fails_d1() {
    assert_eq!(
        violations_with(ERASURE, dependency(KEY, Kind::Normal)),
        ["D1: envelope-erasure -> envelope-key (Normal), envelope-key -> envelope-crypt (Normal)"]
    );
}

#[test]
fn test_check_crypt_reaches_erasure_through_age_fails_d1() {
    assert_eq!(
        violations_with(AGE, dependency(ERASURE, Kind::Normal)),
        ["D1: envelope-crypt -> envelope-age (Normal), envelope-age -> envelope-erasure (Normal)"]
    );
}

#[test]
fn test_check_erasure_dev_reaches_crypt_through_key_fails_d1() {
    assert_eq!(
        violations_with(ERASURE, dependency(KEY, Kind::Dev)),
        ["D1: envelope-erasure -> envelope-key (Dev), envelope-key -> envelope-crypt (Normal)"]
    );
}

#[test]
fn test_check_build_edge_after_the_first_hop_fails_d1() {
    // The middle crate is age, because the planned key -> crypt edge is a
    // normal edge and gives a path with no build edge.
    assert_eq!(
        violations_with_edges(&[
            (ERASURE, dependency(AGE, Kind::Normal)),
            (AGE, dependency(CRYPT, Kind::Build)),
        ]),
        ["D1: envelope-erasure -> envelope-age (Normal), envelope-age -> envelope-crypt (Build)"]
    );
}

#[test]
fn test_check_d1_gives_the_shortest_path() {
    // Two routes reach key: erasure -> key, and erasure -> age -> key. The
    // edge to age comes first, so a check that keeps the last route to key
    // gives a path with three edges.
    assert_eq!(
        violations_with_edges(&[
            (ERASURE, dependency(AGE, Kind::Normal)),
            (ERASURE, dependency(KEY, Kind::Normal)),
            (AGE, dependency(KEY, Kind::Normal)),
        ]),
        ["D1: envelope-erasure -> envelope-key (Normal), envelope-key -> envelope-crypt (Normal)"]
    );
}

#[test]
fn test_check_d1_gives_the_shortest_of_two_routes_to_crypt() {
    // erasure -> key -> crypt has two edges. erasure -> envelope -> pipeline
    // -> crypt has three. A depth-first search takes the last edge first and
    // gives the longer path.
    assert_eq!(
        violations_with_edges(&[
            (ERASURE, dependency(KEY, Kind::Normal)),
            (ERASURE, dependency(ENVELOPE, Kind::Normal)),
        ]),
        ["D1: envelope-erasure -> envelope-key (Normal), envelope-key -> envelope-crypt (Normal)"]
    );
}

#[test]
fn test_check_dev_edge_after_the_first_hop_passes() {
    // Cargo does not build the dev-dependencies of a dependency, so
    // erasure -> age -> crypt (dev) does not link crypt into erasure.
    assert_eq!(
        violations_with_edges(&[
            (ERASURE, dependency(AGE, Kind::Normal)),
            (AGE, dependency(CRYPT, Kind::Dev)),
        ]),
        Vec::<String>::new()
    );
}

#[test]
fn test_check_renamed_dependency_uses_package_name() {
    let dep = json!({ "name": CRYPT, "kind": null, "rename": "crypt", "target": null });
    assert_eq!(
        violations_with(ERASURE, dep),
        ["D1: envelope-erasure -> envelope-crypt (Normal)"]
    );
}

#[test]
fn test_check_target_specific_dependency_counts() {
    let dep = json!({ "name": CRYPT, "kind": null, "rename": null, "target": "cfg(unix)" });
    assert_eq!(
        violations_with(ERASURE, dep),
        ["D1: envelope-erasure -> envelope-crypt (Normal)"]
    );
}

#[test]
fn test_check_pipeline_depends_on_age_fails_d2() {
    assert_eq!(
        violations_with(PIPELINE, dependency(AGE, Kind::Normal)),
        ["D2: envelope-pipeline -> envelope-age (Normal)"]
    );
}

#[test]
fn test_check_pipeline_build_depends_on_external_crate_fails_d2() {
    assert_eq!(
        violations_with(PIPELINE, dependency("cc", Kind::Build)),
        ["D2: envelope-pipeline -> cc (Build)"]
    );
}

#[test]
fn test_check_erasure_depends_on_pipeline_fails_d3() {
    assert_eq!(
        violations_with(ERASURE, dependency(PIPELINE, Kind::Normal)),
        [
            // The pipeline depends on crypt, so the edge also breaks D1.
            "D1: envelope-erasure -> envelope-pipeline (Normal), envelope-pipeline -> envelope-crypt (Normal)",
            "D3: envelope-erasure -> envelope-pipeline (Normal)",
        ]
    );
}

#[test]
fn test_check_crypt_dev_depends_on_pipeline_fails_d3() {
    assert_eq!(
        violations_with(CRYPT, dependency(PIPELINE, Kind::Dev)),
        [
            // The pipeline depends on erasure, so the edge also breaks D1.
            "D1: envelope-crypt -> envelope-pipeline (Dev), envelope-pipeline -> envelope-erasure (Normal)",
            "D3: envelope-crypt -> envelope-pipeline (Dev)",
        ]
    );
}

#[test]
fn test_check_manifest_depends_on_filetxn_fails_d4() {
    assert_eq!(
        violations_with(MANIFEST, dependency(FILETXN, Kind::Normal)),
        ["D4: envelope-manifest -> envelope-filetxn (Normal)"]
    );
}

#[test]
fn test_check_manifest_dev_depends_on_age_fails_d4() {
    assert_eq!(
        violations_with(MANIFEST, dependency(AGE, Kind::Dev)),
        ["D4: envelope-manifest -> envelope-age (Dev)"]
    );
}

#[test]
fn test_check_key_depends_on_erasure_fails_d8() {
    assert_eq!(
        violations_with(KEY, dependency(ERASURE, Kind::Normal)),
        ["D8: envelope-key -> envelope-erasure (Normal)"]
    );
}

#[test]
fn test_check_key_depends_on_external_crate_fails_d8() {
    assert_eq!(
        violations_with(KEY, dependency("serde_json", Kind::Normal)),
        ["D8: envelope-key -> serde_json (Normal)"]
    );
}

#[test]
fn test_check_filetxn_depends_on_external_crate_fails_d13() {
    assert_eq!(
        violations_with(FILETXN, dependency("libc", Kind::Normal)),
        ["D13: envelope-filetxn -> libc (Normal)"]
    );
}

#[test]
fn test_check_filetxn_build_depends_on_external_crate_fails_d13() {
    assert_eq!(
        violations_with(FILETXN, dependency("cc", Kind::Build)),
        ["D13: envelope-filetxn -> cc (Build)"]
    );
}

#[test]
fn test_check_crypt_depends_on_cipher_crate_fails_ad2() {
    assert_eq!(
        violations_with(CRYPT, dependency("chacha20poly1305", Kind::Normal)),
        ["AD-2: envelope-crypt -> chacha20poly1305 (Normal)"]
    );
}

#[test]
fn test_check_envelope_depends_on_curve_crate_fails_ad2() {
    assert_eq!(
        violations_with(ENVELOPE, dependency("x25519-dalek", Kind::Normal)),
        ["AD-2: envelope -> x25519-dalek (Normal)"]
    );
}

#[test]
fn test_check_crypt_depends_on_shake_crate_fails_ad2() {
    assert_eq!(
        violations_with(CRYPT, dependency("shake", Kind::Normal)),
        ["AD-2: envelope-crypt -> shake (Normal)"]
    );
}

#[test]
fn test_check_manifest_depends_on_signal_crate_fails_signal_rule() {
    assert_eq!(
        violations_with(MANIFEST, dependency(SIGNAL_CRATE, Kind::Normal)),
        ["signal-hook: envelope-manifest -> signal-hook (Normal)"]
    );
}

#[test]
fn test_check_pipeline_depends_on_system_crate_fails_rustix_rule() {
    assert_eq!(
        violations_with(PIPELINE, dependency(SYSTEM_CRATE, Kind::Normal)),
        [
            // The pipeline has its own list of allowed crates.
            "D2: envelope-pipeline -> rustix (Normal)",
            "rustix: envelope-pipeline -> rustix (Normal)",
        ]
    );
}

#[test]
fn test_check_age_depends_on_system_crate_fails_rustix_rule() {
    assert_eq!(
        violations_with(AGE, dependency(SYSTEM_CRATE, Kind::Normal)),
        ["rustix: envelope-age -> rustix (Normal)"]
    );
}

#[test]
fn test_check_age_dev_depends_on_system_crate_passes() {
    // A dev-dependency does not go into the binary.
    assert_eq!(
        violations_with(AGE, dependency(SYSTEM_CRATE, Kind::Dev)),
        Vec::<String>::new()
    );
}

#[test]
fn test_envelope_depends_on_system_crate() {
    let graph = Graph::from_metadata(workspace_metadata()).expect("metadata parses");
    assert!(
        graph
            .edges
            .iter()
            .any(|e| e.from == ENVELOPE && e.to == SYSTEM_CRATE && e.kind == Kind::Normal),
        "envelope has no normal dependency on {SYSTEM_CRATE}"
    );
}

#[test]
fn test_from_metadata_unknown_kind_is_error() {
    let dep = json!({ "name": "sha2", "kind": "doc", "rename": null, "target": null });
    let err = Graph::from_metadata(&document(&[(ERASURE, dep)])).expect_err("unknown kind");
    assert!(err.contains("has kind"), "{err}");
}

#[test]
fn test_from_metadata_missing_packages_is_error() {
    let err = Graph::from_metadata(&json!({})).expect_err("no packages");
    assert_eq!(err, "metadata has no packages array");
}
