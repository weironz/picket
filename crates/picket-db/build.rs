fn main() {
    // Re-embed SQLx migrations automatically whenever any SQL file is added or edited.
    println!("cargo:rerun-if-changed=../../migrations");
}
