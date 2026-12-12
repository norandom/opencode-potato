//! Differential MCP stdio protocol probe tests (`rust/parity/protocol-probes.jsonl`)
//! against both reference Node.js servers and compiled Rust binaries.

use std::fs;

use parity::{
    Implementation, ServerKind, pipe_raw_lines, protocol_probes_path, skip_node_differential,
};

fn filter_and_sort_frames(lines: Vec<String>, reference: Option<ServerKind>) -> Vec<String> {
    let mut frames: Vec<String> = lines
        .into_iter()
        .filter(|line| !line.contains("\"tools\":["))
        .map(|line| match reference {
            Some(ServerKind::PotatoReview) => {
                line.replace("\"sunfire-review\"", "\"potato-review\"")
            }
            Some(ServerKind::IacHardening) => {
                line.replace("\"iac-hardening\"", "\"potato-iac-hardening\"")
            }
            None => line,
        })
        .collect();
    frames.sort();
    frames
}

#[test]
fn iac_protocol_probes_match_reference_with_intentional_rename() {
    if skip_node_differential() {
        return;
    }
    let payload = fs::read_to_string(protocol_probes_path()).expect("read protocol probes");
    let node_lines = pipe_raw_lines(
        ServerKind::IacHardening,
        Implementation::NodeReference,
        &payload,
    );
    let rust_lines = pipe_raw_lines(
        ServerKind::IacHardening,
        Implementation::RustBinary,
        &payload,
    );

    // 22 total responses including tools/list (21 non-tools/list frames; 16 lines ignored).
    assert_eq!(
        rust_lines.len(),
        node_lines.len(),
        "potato-iac-hardening response frame count must match reference"
    );

    let node_sorted = filter_and_sort_frames(node_lines, Some(ServerKind::IacHardening));
    let rust_sorted = filter_and_sort_frames(rust_lines, None);
    assert_eq!(
        rust_sorted.len(),
        21,
        "expected 21 non-tools/list protocol probe frames"
    );
    assert_eq!(
        rust_sorted, node_sorted,
        "potato-iac-hardening protocol frames diverged from Node.js reference"
    );
}

#[test]
fn review_protocol_probes_match_reference_with_intentional_rename() {
    if skip_node_differential() {
        return;
    }
    let payload = fs::read_to_string(protocol_probes_path()).expect("read protocol probes");
    let node_lines = pipe_raw_lines(
        ServerKind::PotatoReview,
        Implementation::NodeReference,
        &payload,
    );
    let rust_lines = pipe_raw_lines(
        ServerKind::PotatoReview,
        Implementation::RustBinary,
        &payload,
    );

    assert_eq!(
        rust_lines.len(),
        node_lines.len(),
        "potato-review response frame count must match reference"
    );

    let node_sorted = filter_and_sort_frames(node_lines, Some(ServerKind::PotatoReview));
    let rust_sorted = filter_and_sort_frames(rust_lines, None);
    assert_eq!(
        rust_sorted.len(),
        21,
        "expected 21 non-tools/list protocol probe frames"
    );
    assert_eq!(
        rust_sorted, node_sorted,
        "potato-review protocol frames diverged from Node.js reference"
    );
}
