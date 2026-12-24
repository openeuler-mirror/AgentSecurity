//! Credential management: the domain model, the runtime snapshot the data
//! plane reads, the management use cases and the vault client.
//!
//! The data plane only consumes the read side ([`Runtime`], [`Registry`]); it
//! never calls the management operations.
//!
//! The search path for the management plane is: HTTP adapter →
//! [`execute`] → one persisted object → [`Runtime::build`] → snapshot swap.
//!
//! This file is the module's "header": implementation modules are private and
//! the items below are the only names reachable from outside the crate. Items
//! marked `pub(crate)` are internal to the daemon.

mod bootstrap;
mod model;
mod ops;
mod placeholder;
mod policy;
mod registry;
mod runtime;
mod store_client;

// ---- public interface ----

pub use bootstrap::apply_bootstrap_credentials;
pub use model::{
    parse_credential, valid_ident, valid_user_field, validate_credential, validate_real_cred,
    Credential, CredentialSet, CredentialType, SCHEMA_VERSION,
};
pub use ops::{
    execute, load_credentials, refresh_credentials, CtlError, CtlResult, Ctx, RefreshGate,
};
pub use policy::HostPattern;
pub use registry::{Entry, Registry};
pub use runtime::{shared, snapshot, Runtime, Shared};
pub use store_client::{
    credential_from_object, credential_object, Status, StoreClient, StoreError,
};

// ---- internal interface (daemon only) ----

pub(crate) use placeholder::{contains_anchor, DISCOVERY_ANCHORS};
pub(crate) use policy::{matches_any, strip_one_trailing_dot};
pub(crate) use runtime::{BoxError, ResBody};
