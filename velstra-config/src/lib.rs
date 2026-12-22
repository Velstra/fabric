//! Velstra's declarative configuration, shared by the agent and the controller.
//!
//! This crate owns the TOML schema ([`FileConfig`]), its validation/resolution
//! into the concrete BPF-map contents ([`RuntimeConfig`]), and the conversion to
//! and from the gRPC wire format ([`velstra_proto::NodeConfig`]). Pulling it out
//! of the agent binary lets the controller load and serve the *same* config
//! format without duplicating the schema or the validation rules.

mod alias;
mod config;
mod proto_convert;
mod segment;
mod spb;

pub use alias::{AliasPeerCfg, MacAliasCfg, ResolvedAliasPeer, ResolvedMacAlias};
pub use config::{
    ActionName, BackendCfg, ConntrackConfig, EncapName, FileConfig, FloodVtepCfg, ForwardMode,
    HaConfig, InterfaceFile, IrbRouteCfg, MacRouteCfg, Nd6Cfg, NeighborCfg, Npt66Cfg, OverlayCfg,
    PolicyConfig, PolicyFile, PortForwardCfg, PortIdentity, PortRule, ProtoName,
    ResolvedConntrackSync, ResolvedFloodVtep, ResolvedFlowExport, ResolvedInterface,
    ResolvedIrbRoute, ResolvedMacRoute, ResolvedNd6, ResolvedNeighbor, ResolvedNpt66,
    ResolvedOverlay, ResolvedPortForward, ResolvedRoute, ResolvedRule, ResolvedService,
    ResolvedSrv6, ResolvedSrv6Flood, ResolvedSrv6IrbRoute, ResolvedSrv6LocalSid, ResolvedSrv6Route,
    ResolvedSynProxy, ResolvedTunnel, RouteCfg, RuntimeConfig, ServiceCfg, SourceValidationName,
    Srv6Cfg, Srv6FloodCfg, Srv6IrbRouteCfg, Srv6LocalSidCfg, Srv6RouteCfg, StateCfg, StateTables,
    TunnelCfg, link_local_of, load_file,
};
pub use proto_convert::{file_config_from_proto, file_config_to_proto, runtime_from_proto};
pub use segment::{
    EsMacCfg, EthernetSegmentCfg, ResolvedEsPin, ResolvedEsPort, fmt_esi, parse_esi,
};
pub use spb::{
    ResolvedSpb, ResolvedSpbService, ResolvedSpbvEdge, SpbCfg, SpbServiceCfg, SpbTableSizes,
    SpbvEdgeCfg,
};
