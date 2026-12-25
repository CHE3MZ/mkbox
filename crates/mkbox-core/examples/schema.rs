//! Print the JSON schema for the mkbox config file.

#[cfg(feature = "schema")]
fn main() {
    let schema = schemars::schema_for!(mkbox_core::Config);
    println!(
        "{}",
        serde_json::to_string_pretty(&schema).expect("serialize schema")
    );
}

#[cfg(not(feature = "schema"))]
fn main() {
    eprintln!("run with --features schema");
    std::process::exit(1);
}
