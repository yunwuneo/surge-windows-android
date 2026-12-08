#[derive(Debug, Clone, thiserror::Error, uniffi::Error)]
pub enum PlatformCallbackError {
    #[error("{message}")]
    VpnNotPrepared { message: String },
    #[error("{message}")]
    ConfigInvalid { message: String },
    #[error("{message}")]
    BoxServiceError { message: String },
    #[error("{message}")]
    Failed { message: String },
}

// UniFFI lifts unexpected foreign exceptions through this conversion.
impl From<uniffi::UnexpectedUniFFICallbackError> for PlatformCallbackError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed {
            message: "Unexpected error in Android callback".into(),
        }
    }
}

#[derive(Debug, Clone, thiserror::Error, uniffi::Error)]
pub enum SurgeFfiError {
    #[error("{message}")]
    InvalidArgument { message: String },
    #[error("{message}")]
    ConfigInvalid { message: String },
    #[error("{message}")]
    VpnNotReady { message: String },
    #[error("{message}")]
    KernelError { message: String },
    #[error("{message}")]
    IoError { message: String },
    #[error("{message}")]
    Internal { message: String },
}

impl SurgeFfiError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::InvalidArgument {
            message: message.into(),
        }
    }
}
