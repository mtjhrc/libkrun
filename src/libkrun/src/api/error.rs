//! Errors returned by the libkrun API.
//!
//! Each kind of operation has its own error type, so a function can only
//! fail with the codes that apply to it. Every variant carries a message
//! with the details, meant for logs: `Display` prints it, and so does
//! `krun_error_message` in C. The message is not part of the API; branch
//! on the variant (the error code in C), never on the text.
//!
//! The messages are opaque to C, which reads them only through
//! `krun_error_message`. Each enum is `#[non_exhaustive]` and ends with an
//! `Internal` variant for unexpected failures. Generated clients also map
//! codes they do not know to `Internal`, so later releases can add variants;
//! the C API always reports the real code.

/// Error creating, configuring or attaching a device.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum DeviceError {
    /// An argument is malformed, out of range, or not valid for the device
    /// as it is configured.
    #[error("invalid argument: {0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 1, opaque, message = "invalid argument"))]
    InvalidArgument(Box<str>),

    /// This build of libkrun or this host does not support the request.
    #[error("unsupported: {0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 2, opaque, message = "unsupported"))]
    Unsupported(Box<str>),

    /// The device lacks configuration it needs.
    #[error("incomplete configuration: {0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 3, opaque, message = "incomplete configuration")
    )]
    Incomplete(Box<str>),

    /// An unexpected failure, such as a failed operating system call. Generated
    /// clients also map codes they do not know here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 4, opaque, unknown, message = "internal error")
    )]
    Internal(Box<str>),
}

/// Error loading a guest payload: a kernel, firmware or enclave image.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum PayloadError {
    /// A file the payload needs cannot be read.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 1, opaque, message = "file not found"))]
    NotFound(Box<str>),

    /// libkrunfw is missing, has an incompatible ABI, or did not provide the
    /// images the payload needs.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 2, opaque, message = "libkrunfw error"))]
    Libkrunfw(Box<str>),

    /// This build of libkrun does not support the payload.
    #[error("unsupported: {0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 3, opaque, message = "unsupported"))]
    Unsupported(Box<str>),

    /// An unexpected failure, such as a failed operating system call. Generated
    /// clients also map codes they do not know here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 4, opaque, unknown, message = "internal error")
    )]
    Internal(Box<str>),
}

/// Error configuring or building a VM with a `VmmBuilder`.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum BuildError {
    /// The configuration is invalid: a value is out of range, a required
    /// setting is missing, or two settings conflict.
    #[error("invalid configuration: {0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 1, opaque, message = "invalid configuration")
    )]
    InvalidConfig(Box<str>),

    /// This build of libkrun or this host does not support the configuration.
    #[error("unsupported: {0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 2, opaque, message = "unsupported"))]
    Unsupported(Box<str>),

    /// A device failed to attach to the VM.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 3, opaque, message = "device error"))]
    Device(Box<str>),

    /// The payload cannot be loaded: a kernel, initrd or firmware file cannot
    /// be read or is not a valid image.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 4, opaque, message = "payload error"))]
    Payload(Box<str>),

    /// An unexpected failure, such as a failed operating system call. Generated
    /// clients also map codes they do not know here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 5, opaque, unknown, message = "internal error")
    )]
    Internal(Box<str>),
}

/// Error asking a VM to change state through a `VmmHandle`.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum VmmControlError {
    /// The request is not supported for this VM, platform or build.
    #[error("unsupported: {0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 1, opaque, message = "unsupported"))]
    Unsupported(Box<str>),

    /// An unexpected failure, such as a failed operating system call. Generated
    /// clients also map codes they do not know here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 2, opaque, unknown, message = "internal error")
    )]
    Internal(Box<str>),
}

/// Error setting up libkrun's logger.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum LogError {
    /// A logger is already installed in this process.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 1, opaque, message = "logger already initialized")
    )]
    AlreadyInitialized(Box<str>),

    /// The log target cannot be used.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 2, opaque, message = "invalid log target")
    )]
    Target(Box<str>),

    /// An unexpected failure, such as a failed operating system call. Generated
    /// clients also map codes they do not know here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 3, opaque, unknown, message = "internal error")
    )]
    Internal(Box<str>),
}
