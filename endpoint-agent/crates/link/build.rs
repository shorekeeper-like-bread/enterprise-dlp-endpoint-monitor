fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = "../../../shared-proto/proto";
    println!("cargo:rerun-if-changed={root}");
    let files = ["enrollment", "audit", "telemetry", "policy", "command", "update"].map(|f| format!("dlp/v1/{f}.proto"));
    let fds = protox::compile(files, [root])?;
    tonic_prost_build::configure().build_server(false).build_transport(false).compile_fds(fds)?;
    Ok(())
}
