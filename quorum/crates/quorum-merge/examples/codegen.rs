#![forbid(unsafe_code)]
fn main() -> std::io::Result<()> {
    match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => quorum_merge::codegen::generate(false),
        [arg] if arg == "--check" => quorum_merge::codegen::generate(true),
        _ => panic!("usage: codegen [--check]"),
    }
}
