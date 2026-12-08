mod callbacks;
mod controller;
mod error;
mod types;

pub use callbacks::{AndroidVpnCallback, LibboxBridgeCallback, RuntimeEventCallback};
pub use controller::SurgeAndroidController;
pub use error::{PlatformCallbackError, SurgeFfiError};
pub use types::*;

uniffi::setup_scaffolding!();
