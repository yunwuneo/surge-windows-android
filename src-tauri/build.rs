fn main() {
    println!("cargo:rerun-if-env-changed=TEAM_UPDATE_TOKEN");
    tauri_build::build()
}
