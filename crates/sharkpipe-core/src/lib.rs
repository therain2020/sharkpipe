//! sharkpipe-core — headless packet dissection kernel for AI agents.

pub mod asn1;
pub mod bytes;
pub mod capture;
pub mod catalog;
pub mod dissect;
pub mod export;
pub mod filter;
pub mod findings;
pub mod flow;
pub mod inflate;
pub mod invariants;
pub mod names;
pub mod pcap;
pub mod schema;
pub mod stream;
pub mod summary;
pub mod tcpstat;
pub mod types;

pub use capture::{Capture, CaptureError, CaptureOptions};
pub use filter::{CompiledFilter, FilterError};
pub use flow::{Endpoint, Flow, FlowKey, FlowTable, FollowMode, FollowResult};
pub use findings::Finding;
pub use invariants::InvariantReport;
pub use summary::Summary;
pub use types::{ExpertInfo, Field, FieldValue, FrameMeta, Layer, Packet, RawFrame, Severity};
