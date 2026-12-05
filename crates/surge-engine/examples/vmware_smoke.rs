use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use surge_conf::RuleEvalInput;
use surge_engine::SurgeRuntime;

#[derive(Deserialize)]
#[serde(tag = "command", content = "arguments", rename_all = "snake_case")]
enum Command {
    GetRuntimeStatus {},
    SaveProfile {
        #[serde(rename = "profileName")]
        profile_name: String,
        #[serde(rename = "rawContent")]
        raw_content: String,
    },
    EvaluateRuleTrace {
        input: RuleEvalInput,
    },
    StartEngine {},
    GetTelemetrySnapshot {},
    SetSystemProxy {
        enabled: bool,
    },
    SetTunMode {
        enabled: bool,
    },
    StopEngine {},
}

async fn execute(runtime: &Arc<SurgeRuntime>, command: Command) -> Result<Value> {
    let response = match command {
        Command::GetRuntimeStatus {} => json!(runtime.status().await),
        Command::SaveProfile {
            profile_name,
            raw_content,
        } => json!(
            runtime
                .save_and_apply_profile(&profile_name, &raw_content)
                .await?
        ),
        Command::EvaluateRuleTrace { input } => json!(runtime.test_rule(input)),
        Command::StartEngine {} => json!(runtime.start_engine().await?),
        Command::GetTelemetrySnapshot {} => json!(runtime.telemetry_snapshot()),
        Command::SetSystemProxy { enabled } => json!(runtime.set_system_proxy(enabled).await?),
        Command::SetTunMode { enabled } => json!(runtime.set_tun_enabled(enabled).await?),
        Command::StopEngine {} => json!(runtime.stop_engine().await?),
    };
    Ok(response)
}

#[tokio::main]
async fn main() -> Result<()> {
    let data_dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .context("provide the smoke-test data directory")?;
    let runtime = SurgeRuntime::new(data_dir, "[Rule]\nFINAL,DIRECT\n")?;
    let result = serve(&runtime).await;
    let stopped = runtime.stop_engine().await;
    result.and(stopped.map(|_| ()))
}

async fn serve(runtime: &Arc<SurgeRuntime>) -> Result<()> {
    for line in io::stdin().lock().lines() {
        let response = match serde_json::from_str(&line?) {
            Ok(command) => execute(runtime, command).await,
            Err(error) => Err(error.into()),
        };
        let message = match response {
            Ok(value) => json!({ "value": value }),
            Err(error) => json!({ "error": error.to_string() }),
        };
        let mut out = io::stdout().lock();
        writeln!(out, "surge-smoke {message}")?;
        out.flush()?;
    }
    Ok(())
}
