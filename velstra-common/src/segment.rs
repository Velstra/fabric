//! EVPN multihoming (RFC 7432 §8) as the datapath enforces it: designated
//! forwarder filtering and VXLAN split horizon ("local bias", RFC 8365 §8.3.1)
//! on the local attachments of an Ethernet Segment.

/// The most other VTEPs one Ethernet Segment can share with this host. A
/// segment is a host or appliance bonded to a handful of leaves; four is the
/// common ceiling in practice, and this leaves room.
pub const MAX_ES_PEERS: usize = 8;
