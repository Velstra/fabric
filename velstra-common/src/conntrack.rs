//! Bounded firewall connection state, shared by XDP, TC and HA replication.
//! Times are monotonic nanoseconds local to a node; replication carries age,
//! never an absolute timestamp from another machine.

use crate::{FlowKey, PortNumber, ip_proto, tcp_flags};

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConntrackTimeouts {
    pub tcp_syn: u32,
    pub tcp_established: u32,
    pub tcp_closing: u32,
    pub udp: u32,
    pub udp_stream: u32,
    pub icmp: u32,
}

impl ConntrackTimeouts {
    pub const DEFAULT: Self = Self {
        tcp_syn: 30,
        tcp_established: 86400,
        tcp_closing: 30,
        udp: 30,
        udp_stream: 180,
        icmp: 10,
    };
}

impl Default for ConntrackTimeouts {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Address-family tagged key. IPv4 uses the first four address bytes and zeros
/// the rest. Echo identifiers occupy src_port, echo types occupy dst_port.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FirewallKey {
    pub policy: u32,
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub family: u8,
    pub _pad: [u8; 2],
}

impl FirewallKey {
    #[inline(always)]
    pub fn ipv4(key: FlowKey) -> Self {
        let mut src = [0; 16];
        let mut dst = [0; 16];
        src[..4].copy_from_slice(&key.src_ip);
        dst[..4].copy_from_slice(&key.dst_ip);
        Self {
            policy: key.policy,
            src,
            dst,
            src_port: key.src_port,
            dst_port: key.dst_port,
            proto: key.proto,
            family: 4,
            _pad: [0; 2],
        }
    }

    pub fn as_ipv4(&self) -> Option<FlowKey> {
        if self.family != 4 {
            return None;
        }
        Some(FlowKey::new(
            self.policy,
            self.src[..4].try_into().ok()?,
            self.dst[..4].try_into().ok()?,
            self.src_port,
            self.dst_port,
            self.proto,
        ))
    }

    #[inline(always)]
    pub fn reverse(self) -> Self {
        let (src_port, dst_port) = if self.proto == ip_proto::ICMP || self.proto == 58 {
            // Only echo is tracked. Other ICMP messages must face policy; they
            // must never create an unrestricted reverse permission.
            (
                self.src_port,
                match self.dst_port {
                    8 => 0,
                    0 => 8,
                    128 => 129,
                    129 => 128,
                    n => n,
                },
            )
        } else {
            (self.dst_port, self.src_port)
        };
        Self {
            src: self.dst,
            dst: self.src,
            src_port,
            dst_port,
            ..self
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirewallState {
    pub last_seen_ns: u64,
    /// Activity age carried from a peer with a different monotonic uptime.
    pub age_ns: u64,
    pub phase: u32,
    /// 1 for the responder's direction, 0 for the initiator's.
    pub reply: u32,
    /// Last cumulative ACK SENT by the initiator (`[0]`) and the responder
    /// (`[1]`): what that peer expects the other one to send next. Indexed by
    /// absolute direction, so both keys of a pair carry identical values.
    /// Meaningful only while the matching `TRACK_ACK` bit is set.
    pub acks: [u32; 2],
    /// Last raw (unscaled) TCP window advertised by initiator / responder.
    pub windows: [u16; 2],
    /// Node-local TCP tracking bits (`TRACK_*`). Never replicated: an entry
    /// imported from a peer, or written by an older datapath, has zero here and
    /// means "sequence unknown", which keeps the historical reset behaviour
    /// until both directions have been observed again.
    pub track: u32,
}

/// What a TCP reset's sequence number says about the connection it names,
/// judged against the receiver's last cumulative ACK (RFC 5961 section 3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetCheck {
    /// The receiver's ACK was never observed: no sequence evidence either way.
    Unknown,
    /// Exactly the next expected sequence number: the connection really ends.
    Exact,
    /// Plausible but not exact. Forward it (the endpoint answers with a
    /// challenge ACK) and change no state.
    InWindow,
    /// Outside any window the receiver could have advertised: a blind forgery.
    Invalid,
}

/// The largest receive window a peer can advertise: 65535 scaled by the RFC
/// 7323 maximum shift of 14. Without parsing the SYN's window-scale option the
/// reset window is bounded by assuming the maximum shift. That only decides
/// whether a NON-exact reset is forwarded to the endpoint (which checks its own
/// exact window again); state is torn down only by an exact match.
pub const RESET_WINDOW_MAX: u32 = 65535 << 14;

/// Half-closed TCP (one FIN seen) keeps at least Linux's FIN_WAIT/CLOSE_WAIT
/// order of idle time. The configured closing timeout applies once both sides
/// have sent FIN, or after a reset.
pub const HALF_CLOSE_MIN_S: u32 = 120;

impl FirewallState {
    pub const NEW: u32 = 1;
    pub const SYN_RECV: u32 = 2;
    pub const ESTABLISHED: u32 = 3;
    pub const CLOSING: u32 = 4;
    pub const RESET: u32 = 5;

    /// `acks[0]` / `acks[1]` hold an observed ACK.
    pub const TRACK_ACK0: u32 = 1;
    pub const TRACK_ACK1: u32 = 2;
    /// The initiator / responder has sent a FIN.
    pub const TRACK_FIN0: u32 = 4;
    pub const TRACK_FIN1: u32 = 8;
    /// The initiator sent a fresh SYN on this established tuple. Only a SYN-ACK
    /// from the responder turns that into a new connection; any other answer
    /// (a challenge ACK from a live endpoint) cancels it.
    pub const TRACK_REOPEN: u32 = 16;
    /// The connection was opened by a packet on its way out or NAT expects its
    /// answers here, and no packet of the initiator has been judged on its way in
    /// since. See
    /// [`Self::initiator_unjudged`].
    pub const TRACK_OPENED_LEAVING: u32 = 1 << 31;
    /// The bits between the TCP ones and the top one hold the number of the port
    /// the packet's receiver sits behind (see [`Self::wanted_by`]). Zero: no
    /// packet the other way is known to have entered at a guest's port, which
    /// includes entries an older data plane wrote, a peer's sync brought or NAT
    /// seeded.
    const RECEIVER_SHIFT: u32 = 5;
    /// The TCP progress bits below the receiver's number.
    const TRACK_TCP: u32 = (1 << Self::RECEIVER_SHIFT) - 1;
    /// What both entries of a pair say alike; the receiver is each one's own.
    const TRACK_PAIR: u32 = Self::TRACK_TCP | Self::TRACK_OPENED_LEAVING;

    /// Base value for struct-update syntax: no tracking evidence at all.
    pub const UNTRACKED: Self = Self {
        last_seen_ns: 0,
        age_ns: 0,
        phase: 0,
        reply: 0,
        acks: [0; 2],
        windows: [0; 2],
        track: 0,
    };

    /// A state with the four replicated fields and no local tracking.
    #[inline(always)]
    pub const fn untracked(last_seen_ns: u64, age_ns: u64, phase: u32, reply: u32) -> Self {
        Self {
            last_seen_ns,
            age_ns,
            phase,
            reply,
            acks: [0; 2],
            windows: [0; 2],
            track: 0,
        }
    }

    #[inline(always)]
    fn both_fins(&self) -> bool {
        self.track & (Self::TRACK_FIN0 | Self::TRACK_FIN1) == Self::TRACK_FIN0 | Self::TRACK_FIN1
    }

    #[inline(always)]
    fn one_fin(&self) -> bool {
        self.track & (Self::TRACK_FIN0 | Self::TRACK_FIN1) != 0 && !self.both_fins()
    }

    #[inline(always)]
    pub fn timeout_ns(&self, proto: u8, timeouts: ConntrackTimeouts) -> u64 {
        let seconds = if proto == ip_proto::TCP {
            match self.phase {
                Self::ESTABLISHED => timeouts.tcp_established,
                // A half-closed connection may legitimately idle while the
                // other side still sends. Legacy/imported CLOSING state has no
                // FIN bits and keeps the configured closing timeout.
                Self::CLOSING if self.one_fin() => {
                    if timeouts.tcp_closing > HALF_CLOSE_MIN_S {
                        timeouts.tcp_closing
                    } else {
                        HALF_CLOSE_MIN_S
                    }
                }
                Self::CLOSING | Self::RESET => timeouts.tcp_closing,
                _ => timeouts.tcp_syn,
            }
        } else if proto == ip_proto::UDP {
            if self.phase == Self::ESTABLISHED {
                timeouts.udp_stream
            } else {
                timeouts.udp
            }
        } else {
            timeouts.icmp
        };
        seconds as u64 * 1_000_000_000
    }

    #[inline(always)]
    pub fn expired(&self, proto: u8, now: u64, timeouts: ConntrackTimeouts) -> bool {
        self.idle_ns(now) >= self.timeout_ns(proto, timeouts)
    }

    #[inline(always)]
    pub fn idle_ns(&self, now: u64) -> u64 {
        // A shared map can be refreshed on CPU B after CPU A sampled `now`.
        // That is recent activity, NOT an invalid clock epoch. Expiring it here
        // deletes live TCP state under load. Peer timestamps are never copied:
        // conntrack sync imports a relative age rebased onto our local clock.
        now.saturating_sub(self.last_seen_ns)
            .saturating_add(self.age_ns)
    }

    /// `control` is TCP flags or the ICMP type. Unknown protocols are never
    /// tracked. TCP requires a SYN opener; echo replies cannot open state.
    #[inline(always)]
    pub fn is_opener(proto: u8, control: u8) -> bool {
        match proto {
            ip_proto::TCP => {
                control & (tcp_flags::SYN | tcp_flags::ACK | tcp_flags::FIN | tcp_flags::RST)
                    == tcp_flags::SYN
            }
            ip_proto::UDP => true,
            ip_proto::ICMP => control == 8,
            58 => control == 128,
            _ => false,
        }
    }

    /// Linux `tcp_valid_flags`: the only TCP flag combinations (ignoring PSH,
    /// ECE and CWR) a real stack sends. NULL, XMAS, FIN without ACK, SYN+FIN
    /// and SYN+RST are scans or attacks, never part of a connection.
    #[inline(always)]
    pub fn tcp_flags_plausible(control: u8) -> bool {
        const URG: u8 = 0x20;
        let core =
            control & (tcp_flags::FIN | tcp_flags::SYN | tcp_flags::RST | tcp_flags::ACK | URG);
        matches!(
            core,
            tcp_flags::SYN
                | 0x22 // SYN|URG
                | 0x12 // SYN|ACK
                | tcp_flags::RST
                | 0x14 // RST|ACK
                | 0x11 // FIN|ACK
                | 0x31 // FIN|ACK|URG
                | tcp_flags::ACK
                | 0x30 // ACK|URG
        )
    }

    #[inline(always)]
    pub fn new(proto: u8, control: u8, now: u64) -> Option<Self> {
        if !Self::is_opener(proto, control) {
            return None;
        }
        Some(Self::untracked(now, 0, Self::NEW, 0))
    }

    #[inline(always)]
    pub fn observe(
        self,
        proto: u8,
        control: u8,
        now: u64,
        timeouts: ConntrackTimeouts,
    ) -> Option<Self> {
        if self.expired(proto, now, timeouts) {
            return None;
        }
        let phase = self.next_phase(proto, control)?;
        Some(Self {
            last_seen_ns: now,
            age_ns: 0,
            phase,
            ..self
        })
    }

    /// 0 needs normal new-flow policy, 1 is a valid tracked packet, 2 is invalid.
    /// A fresh opener may reuse a closing tuple, but is NOT established traffic:
    /// policy must admit it before ct_record replaces the old paired state.
    #[inline(always)]
    pub fn classify(&self, proto: u8, control: u8, now: u64, timeouts: ConntrackTimeouts) -> u8 {
        if self.expired(proto, now, timeouts)
            || (proto == ip_proto::TCP
                && matches!(self.phase, Self::CLOSING | Self::RESET)
                && Self::is_opener(proto, control))
        {
            0
        } else if self.next_phase(proto, control).is_some() {
            1
        } else {
            2
        }
    }

    /// Ordinary routed responder traffic must retain its original tuple even
    /// when leaving a masquerading interface. Only live valid reply-direction
    /// state establishes this exemption; an untracked/expired/invalid packet
    /// cannot acquire it merely by looking like an ACK or UDP response.
    #[inline(always)]
    pub fn is_routed_reply(
        &self,
        proto: u8,
        control: u8,
        now: u64,
        timeouts: ConntrackTimeouts,
    ) -> bool {
        matches!(proto, ip_proto::TCP | ip_proto::UDP)
            && self.is_answer(proto, control, now, timeouts)
    }

    /// Asked of the other direction's entry when a packet has none of its own:
    /// whether that entry is the live record that the other end opened the
    /// connection. Then the packet opens nothing. A lookup can miss an entry that
    /// is just being replaced, and a full table can evict one of the two.
    ///
    /// Never for TCP, where only a SYN opens a connection.
    #[inline(always)]
    pub fn opened_against(&self, proto: u8, now: u64, timeouts: ConntrackTimeouts) -> bool {
        proto != ip_proto::TCP && self.reply & 1 == 0 && !self.expired(proto, now, timeouts)
    }

    /// The packet is valid live traffic in the **responder's** direction: the
    /// connection was opened by the other side, towards the packet's source.
    /// What an ingress-only blocklist lets a listed address send (DP-15).
    #[inline(always)]
    pub fn is_answer(&self, proto: u8, control: u8, now: u64, timeouts: ConntrackTimeouts) -> bool {
        self.reply == 1 && self.classify(proto, control, now, timeouts) == 1
    }

    /// Whether a live packet of this connection, travelling in this entry's
    /// direction, may enter the guest at the port numbered `port` although
    /// nothing else admits it: only if a packet the other way entered the host
    /// at that port.
    ///
    /// The port is the one thing about a packet its sender cannot choose. The
    /// key of an entry is made of addresses the sender wrote, and two ports can
    /// share the policy in it, so neither says who takes part. The number is a
    /// [`PortNumber`], so a later port with the same interface index, and one
    /// with the same addresses in another network, are other ports.
    #[inline(always)]
    pub const fn wanted_by(&self, port: u32) -> bool {
        port != 0 && self.receiver() == port
    }

    /// The number of the port the packet's receiver has sent from, or zero.
    #[inline(always)]
    pub const fn receiver(&self) -> u32 {
        (self.track & !Self::TRACK_PAIR) >> Self::RECEIVER_SHIFT
    }

    /// The `track` bits for "the receiver sits behind `port`"; zero for "not
    /// known to have sent anything", and for a number that does not fit, which
    /// the agent never hands out.
    #[inline(always)]
    pub const fn receiver_track(port: u32) -> u32 {
        ((port <= PortNumber::MAX) as u32 * port) << Self::RECEIVER_SHIFT
    }

    /// What `pair` says about the connection with `receiver`'s port.
    #[inline(always)]
    pub const fn join_track(pair: u32, receiver: u32) -> u32 {
        (pair & Self::TRACK_PAIR) | (receiver & !Self::TRACK_PAIR)
    }

    /// Whether this entry says nothing for a packet that travels in its
    /// direction and is about to come **in**: it is the initiator's, and all that
    /// is known of the initiator is that a packet left through an interface of
    /// this policy, or that a port forward or service of another policy sent it to
    /// a target behind one.
    ///
    /// That is how a connection from another zone looks, and its packets never
    /// come in here. The ones that do entered through an interface of this policy
    /// that had no hook at the time, or whose tag the program below a VLAN did not
    /// see. The rules have not seen them and have to now. The answers are not
    /// concerned.
    ///
    /// False for an entry without the evidence: written by an older data plane or
    /// brought by a peer's sync.
    #[inline(always)]
    pub const fn initiator_unjudged(&self) -> bool {
        self.reply & 1 == 0 && self.track & Self::TRACK_OPENED_LEAVING != 0
    }

    /// `track` after an admitted packet of this entry's direction: `entering`
    /// if it came in, where the rules have judged it, `opened` if it is the
    /// connection's first.
    #[inline(always)]
    pub const fn judged_track(&self, entering: bool, opened: bool) -> u32 {
        if entering && self.reply & 1 == 0 {
            self.track & !Self::TRACK_OPENED_LEAVING
        } else if opened {
            self.track | Self::TRACK_OPENED_LEAVING
        } else {
            self.track
        }
    }

    /// Validate a protocol transition without materializing a second full
    /// state. eBPF uses this scalar result with map-backed working state.
    #[inline(always)]
    pub fn next_phase(&self, proto: u8, control: u8) -> Option<u32> {
        let mut phase = self.phase;
        if proto == ip_proto::TCP {
            let syn = control & tcp_flags::SYN != 0;
            let ack = control & tcp_flags::ACK != 0;
            let fin = control & tcp_flags::FIN != 0;
            let rst = control & tcp_flags::RST != 0;
            if (syn && (fin || rst)) || self.phase == Self::RESET {
                return None;
            }
            if rst {
                phase = Self::RESET;
            } else {
                match self.phase {
                    Self::NEW if self.reply == 0 && syn && !ack => {}
                    Self::NEW if self.reply == 1 && syn && ack => phase = Self::SYN_RECV,
                    // A peer still holding this 4-tuple in TIME_WAIT answers a SYN
                    // it does not accept with a bare ACK (Linux TCP_TW_ACK, RFC 9293
                    // 3.10.7.4). Pass it without a state change, as netfilter does
                    // (reply ACK in SYN_SENT is "ignore", not "invalid"): the
                    // initiator's stack answers it with a RST that clears the stale
                    // TIME_WAIT and its next SYN retransmission connects. Dropping
                    // it hangs the connect until the peer's TIME_WAIT expires.
                    Self::NEW if self.reply == 1 && ack && !syn && !fin => {}
                    Self::SYN_RECV if self.reply == 1 && syn && ack => {}
                    Self::SYN_RECV if self.reply == 0 && syn && !ack => {}
                    Self::SYN_RECV if self.reply == 0 && ack && !syn && !fin => {
                        phase = Self::ESTABLISHED
                    }
                    // A SYN-ACK after ESTABLISHED is the responder retransmitting
                    // because the initiator's final ACK was lost (DP-25a). It
                    // starts a new connection only after a reopening SYN.
                    Self::ESTABLISHED if self.reply == 1 && syn && ack && !fin => {
                        if self.track & Self::TRACK_REOPEN != 0 {
                            phase = Self::SYN_RECV;
                        }
                    }
                    // The initiator reusing a tuple whose old connection died
                    // silently (DP-25b). Forwarded without a state change: only
                    // the responder's SYN-ACK proves the old connection is gone,
                    // so a spoofed SYN cannot tear down a live one.
                    Self::ESTABLISHED if self.reply == 0 && syn && !ack && !fin => {}
                    Self::ESTABLISHED | Self::CLOSING if ack && !syn => {
                        if fin {
                            phase = Self::CLOSING;
                        }
                    }
                    _ => return None,
                }
            }
        } else if proto == ip_proto::UDP {
            if self.reply == 1 {
                phase = Self::ESTABLISHED;
            }
        } else if !matches!(
            (proto, control, self.reply),
            (1, 8, 0) | (1, 0, 1) | (58, 128, 0) | (58, 129, 1)
        ) {
            return None;
        }
        Some(phase)
    }

    #[inline(always)]
    pub fn reverse(self) -> Self {
        Self {
            reply: self.reply ^ 1,
            ..self
        }
    }

    /// Judge a reset travelling in this entry's direction (`reply` names its
    /// sender) by its sequence number. See [`ResetCheck`].
    #[inline(always)]
    pub fn reset_check(&self, seq: u32) -> ResetCheck {
        // Explicit branches instead of indexing keep bounds-check panics out of
        // the eBPF object.
        let (known, expected, window) = if self.reply & 1 == 0 {
            (
                self.track & Self::TRACK_ACK1 != 0,
                self.acks[1],
                self.windows[1],
            )
        } else {
            (
                self.track & Self::TRACK_ACK0 != 0,
                self.acks[0],
                self.windows[0],
            )
        };
        if !known {
            return ResetCheck::Unknown;
        }
        if seq == expected {
            return ResetCheck::Exact;
        }
        let scaled = (window as u32) << 14;
        let bound = if scaled > RESET_WINDOW_MAX {
            RESET_WINDOW_MAX
        } else {
            scaled
        };
        // Either side of the last ACK: reordering can leave the recorded ACK
        // slightly behind or ahead of the endpoint's real RCV.NXT.
        if seq.wrapping_sub(expected) <= bound || expected.wrapping_sub(seq) <= bound {
            ResetCheck::InWindow
        } else {
            ResetCheck::Invalid
        }
    }

    /// Record the sequence evidence of one admitted segment sent in this
    /// entry's direction. `old_phase` is the phase before the transition this
    /// segment caused. Resets never move the evidence: a forged one must not
    /// teach the tracker a sequence number.
    #[inline(always)]
    pub fn track_segment(&mut self, old_phase: u32, control: u8, ack: u32, window: u16) {
        if control & tcp_flags::RST != 0 {
            return;
        }
        let syn = control & tcp_flags::SYN != 0;
        let has_ack = control & tcp_flags::ACK != 0;
        if old_phase == Self::ESTABLISHED && self.phase == Self::SYN_RECV {
            // The responder accepted a reopening SYN: a new sequence space.
            self.track &= !Self::TRACK_TCP;
        }
        let initiator = self.reply & 1 == 0;
        if initiator {
            self.windows[0] = window;
            if has_ack {
                self.acks[0] = ack;
                self.track |= Self::TRACK_ACK0;
            }
            if control & tcp_flags::FIN != 0 {
                self.track |= Self::TRACK_FIN0;
            }
            if syn && !has_ack && self.phase == Self::ESTABLISHED {
                self.track |= Self::TRACK_REOPEN;
            }
        } else {
            self.windows[1] = window;
            if has_ack {
                self.acks[1] = ack;
                self.track |= Self::TRACK_ACK1;
            }
            if control & tcp_flags::FIN != 0 {
                self.track |= Self::TRACK_FIN1;
            }
            if !syn {
                self.track &= !Self::TRACK_REOPEN;
            }
        }
    }
}

/// NAT binding (`FlowState`) TCP lifetime bits, kept in `FlowState::_pad`. The
/// field never crosses the HA wire (sync encodes it as zero), so an imported
/// or legacy binding reads as "established", exactly its previous lifetime.
pub mod nat_lifetime {
    /// Created by a SYN; no non-SYN segment has been accounted to it yet.
    pub const EMBRYONIC: u16 = 1;
    /// A FIN has been accounted to this binding.
    pub const FIN: u16 = 2;
    /// A reset has been accounted to this binding.
    pub const RESET: u16 = 4;
    const KNOWN: u16 = EMBRYONIC | FIN | RESET;

    /// Lifetime bits after one TCP segment with `control` flags was translated
    /// through the binding. Non-TCP bindings never carry bits.
    #[inline(always)]
    pub fn observe(bits: u16, proto: u8, control: u8) -> u16 {
        if proto != crate::ip_proto::TCP {
            return bits;
        }
        let mut bits = bits & KNOWN;
        if control & crate::tcp_flags::RST != 0 {
            bits |= RESET;
        } else if control & crate::tcp_flags::SYN == 0 {
            bits &= !EMBRYONIC;
        }
        if control & crate::tcp_flags::FIN != 0 {
            bits |= FIN;
        }
        bits
    }

    /// The bits to WRITE for one segment, or `None` when nothing changes.
    /// Bindings are updated through plain read-modify-write from several CPUs
    /// (a SYN-ACK at ingress racing the handshake ACK at egress). Writing only
    /// on change keeps a stale reader from putting EMBRYONIC back: a write
    /// that still carries EMBRYONIC also adds FIN or RESET, whose timeouts
    /// dominate, so a lost update can at worst drop a FIN/RESET bit (the
    /// binding then keeps the established timeout, the historical lifetime).
    #[inline(always)]
    pub fn update(bits: u16, proto: u8, control: u8) -> Option<u16> {
        let new = observe(bits, proto, control);
        if new == bits & KNOWN && bits & !KNOWN == 0 {
            None
        } else {
            Some(new)
        }
    }

    /// [`update`] for a segment the INSIDE client sent through its existing
    /// binding. A bare SYN over a binding that already carries FIN or RESET is
    /// a new connection on a reused tuple, so it starts the lifetime afresh:
    /// otherwise an earlier reset would cut a later clean close's hold to the
    /// closing timeout, below the remote's TIME_WAIT, and the public port
    /// could go to another client while the server still rejects it. A SYN on
    /// a live binding changes nothing (DP-25b). Not for packets from outside:
    /// a SYN aimed at a public port must not shorten its hold.
    #[inline(always)]
    pub fn reopen(bits: u16, proto: u8, control: u8) -> Option<u16> {
        let bare_syn = control
            & (crate::tcp_flags::SYN
                | crate::tcp_flags::ACK
                | crate::tcp_flags::FIN
                | crate::tcp_flags::RST)
            == crate::tcp_flags::SYN;
        if proto == crate::ip_proto::TCP && bare_syn && bits & (FIN | RESET) != 0 {
            Some(EMBRYONIC)
        } else {
            update(bits, proto, control)
        }
    }

    /// Bits for a binding a packet with `control` is about to create.
    #[inline(always)]
    pub fn opening(proto: u8, control: u8) -> u16 {
        if proto == crate::ip_proto::TCP && control & crate::tcp_flags::SYN != 0 {
            EMBRYONIC
        } else {
            0
        }
    }

    /// Idle timeout of a NAT binding. UDP/ICMP and bits-free TCP keep the
    /// historical "established" timeout.
    #[inline(always)]
    pub fn timeout_ns(bits: u16, proto: u8, timeouts: crate::ConntrackTimeouts) -> u64 {
        let seconds = if proto == crate::ip_proto::TCP {
            if bits & RESET != 0 {
                timeouts.tcp_closing
            } else if bits & FIN != 0 {
                if timeouts.tcp_closing > super::HALF_CLOSE_MIN_S {
                    timeouts.tcp_closing
                } else {
                    super::HALF_CLOSE_MIN_S
                }
            } else if bits & EMBRYONIC != 0 {
                timeouts.tcp_syn
            } else {
                timeouts.tcp_established
            }
        } else if proto == crate::ip_proto::ICMP {
            timeouts.icmp
        } else {
            // UDP, and address-only bindings of portless protocols (GRE,
            // ESP, SCTP...), which Linux's generic conntrack keeps for 600 s.
            timeouts.udp_stream
        };
        seconds as u64 * 1_000_000_000
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FirewallKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FirewallState {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for ConntrackTimeouts {}

#[cfg(test)]
mod tests {
    use super::*;
    const T: ConntrackTimeouts = ConntrackTimeouts::DEFAULT;
    const SYN: u8 = tcp_flags::SYN;
    const ACK: u8 = tcp_flags::ACK;

    #[test]
    fn imported_age_is_preserved_even_on_a_peer_that_has_just_booted() {
        let t = ConntrackTimeouts { icmp: 5, ..T };
        let state = FirewallState {
            last_seen_ns: 1,
            age_ns: 4_000_000_000,
            phase: 1,
            reply: 1,
            ..FirewallState::UNTRACKED
        };
        assert_eq!(state.idle_ns(1), 4_000_000_000);
        assert!(!state.expired(1, 999_999_999, t));
        assert!(state.expired(1, 1_000_000_001, t));
        let active = state.observe(1, 0, 2, t).unwrap();
        assert_eq!(active.age_ns, 0);
    }

    #[test]
    fn tcp_handshake_retransmission_close_and_reset() {
        let syn = FirewallState::new(6, SYN, 1).unwrap();
        assert!(syn.observe(6, ACK, 2, T).is_none());
        // The responder's bare ACK to a SYN (its TIME_WAIT answer) passes but
        // proves no handshake: the entry stays NEW, as netfilter's "ignore".
        assert_eq!(
            syn.reverse().observe(6, ACK, 2, T).map(|state| state.phase),
            Some(FirewallState::NEW)
        );
        let retransmit = syn.observe(6, SYN, 2, T).unwrap();
        let synack = retransmit.reverse().observe(6, SYN | ACK, 3, T).unwrap();
        assert_eq!(synack.phase, FirewallState::SYN_RECV);
        assert!(synack.observe(6, SYN | ACK, 4, T).is_some());
        let established = synack.reverse().observe(6, ACK, 5, T).unwrap();
        assert_eq!(established.phase, FirewallState::ESTABLISHED);
        let fin = established.observe(6, tcp_flags::FIN | ACK, 6, T).unwrap();
        assert_eq!(fin.phase, FirewallState::CLOSING);
        assert!(fin.reverse().observe(6, ACK, 7, T).is_some());
        let rst = established
            .reverse()
            .observe(6, tcp_flags::RST | ACK, 8, T)
            .unwrap();
        assert_eq!(rst.phase, FirewallState::RESET);
        assert!(rst.observe(6, ACK, 9, T).is_none());
    }

    #[test]
    fn unsolicited_tcp_and_invalid_flag_combinations_do_not_create_state() {
        for flags in [
            0,
            ACK,
            SYN | ACK,
            tcp_flags::RST,
            SYN | tcp_flags::FIN,
            SYN | tcp_flags::RST,
        ] {
            assert!(FirewallState::new(6, flags, 1).is_none(), "{flags}");
        }
    }

    #[test]
    fn each_protocol_expires_at_its_configured_deadline() {
        let custom = ConntrackTimeouts {
            tcp_syn: 2,
            tcp_established: 3,
            tcp_closing: 4,
            udp: 5,
            udp_stream: 6,
            icmp: 7,
        };
        for (proto, phase, seconds) in [
            (6, 1, 2),
            (6, 3, 3),
            (6, 4, 4),
            (17, 1, 5),
            (17, 3, 6),
            (1, 1, 7),
            (58, 1, 7),
        ] {
            let state = FirewallState {
                last_seen_ns: 100,
                age_ns: 0,
                phase,
                reply: 0,
                ..FirewallState::UNTRACKED
            };
            let end = 100 + seconds * 1_000_000_000;
            assert!(!state.expired(proto, end - 1, custom));
            assert!(state.expired(proto, end, custom));
            assert!(!state.expired(proto, 99, custom));
        }
    }

    #[test]
    fn only_the_port_the_other_side_sent_from_is_named() {
        let answered = |port| FirewallState {
            track: FirewallState::receiver_track(port),
            ..FirewallState::untracked(1, 0, FirewallState::ESTABLISHED, 1)
        };
        for port in [1, 7, 4096, PortNumber::MAX - 1, PortNumber::MAX] {
            assert!(answered(port).wanted_by(port));
            assert!(!answered(port).wanted_by(port - 1));
            assert!(!answered(port).wanted_by(port + 1));
            // Nobody has sent: neither direction nor phase vouches for it.
            assert!(!answered(0).wanted_by(port));
        }
        // A port without a number is nobody's receiver, and a number that does
        // not fit is not shortened to one that belongs to another port.
        assert!(!answered(0).wanted_by(0));
        assert_eq!(FirewallState::receiver_track(PortNumber::MAX + 1), 0);
        assert_eq!(FirewallState::receiver_track(u32::MAX), 0);
    }

    #[test]
    fn tcp_progress_and_the_port_do_not_touch_each_other() {
        let track = FirewallState::receiver_track(9);
        let mut state = FirewallState {
            track,
            ..FirewallState::untracked(1, 0, FirewallState::ESTABLISHED, 1)
        };
        state.track_segment(
            FirewallState::ESTABLISHED,
            tcp_flags::ACK | tcp_flags::FIN,
            5,
            5,
        );
        assert_ne!(state.track, track);
        assert!(state.wanted_by(9));
        // A reopened connection keeps the port and forgets the sequence space.
        state.phase = FirewallState::SYN_RECV;
        state.track_segment(FirewallState::ESTABLISHED, tcp_flags::SYN, 0, 5);
        assert_eq!(state.track, track);
        assert_eq!(
            FirewallState::join_track(FirewallState::TRACK_FIN0 | track, 0),
            FirewallState::TRACK_FIN0
        );
    }

    #[test]
    fn a_connection_opened_on_the_way_out_admits_only_its_answers() {
        let track = |state: &FirewallState, entering, opened| FirewallState {
            track: state.judged_track(entering, opened),
            ..*state
        };
        let new = FirewallState::new(17, 0, 1).unwrap();
        let left = track(&new, false, true);
        assert!(left.initiator_unjudged());
        assert!(!left.reverse().initiator_unjudged());
        // More packets out, or an answer in, do not judge the initiator.
        assert!(track(&left, false, false).initiator_unjudged());
        let answered = track(&left.reverse(), true, false);
        assert!(answered.reverse().initiator_unjudged());
        // A packet of the initiator that the rules let in does, for good.
        let judged = track(&left, true, false);
        assert!(!judged.initiator_unjudged());
        assert!(!track(&judged, false, false).initiator_unjudged());
        // A connection that came in was judged from the start.
        assert!(!track(&new, true, true).initiator_unjudged());
    }

    #[test]
    fn a_packet_that_misses_its_entry_opens_nothing_while_the_other_end_is_the_opener() {
        const T: ConntrackTimeouts = ConntrackTimeouts::DEFAULT;
        let opener = FirewallState::new(ip_proto::UDP, 0, 1).unwrap();
        assert!(opener.opened_against(ip_proto::UDP, 2, T));
        // The entry of an answering end does not say otherwise: this packet is the
        // opener's own.
        assert!(!opener.reverse().opened_against(ip_proto::UDP, 2, T));
        // A connection that has gone idle is over, and TCP opens with a SYN only.
        let idle = opener.timeout_ns(ip_proto::UDP, T) + 1;
        assert!(!opener.opened_against(ip_proto::UDP, idle, T));
        assert!(!opener.opened_against(ip_proto::TCP, 2, T));
    }

    #[test]
    fn who_was_judged_and_the_port_do_not_touch_each_other() {
        let port = FirewallState::receiver_track(PortNumber::MAX);
        assert_eq!(port & FirewallState::TRACK_OPENED_LEAVING, 0);
        let joined = FirewallState::join_track(
            FirewallState::TRACK_OPENED_LEAVING | FirewallState::receiver_track(3),
            port,
        );
        assert_eq!(joined, FirewallState::TRACK_OPENED_LEAVING | port);
        let state = FirewallState {
            track: joined,
            ..FirewallState::untracked(1, 0, FirewallState::ESTABLISHED, 0)
        };
        assert!(state.wanted_by(PortNumber::MAX));
        assert!(state.initiator_unjudged());
        // The other entry's mark is not taken over with its port.
        assert_eq!(FirewallState::join_track(0, joined), port);
    }

    #[test]
    fn udp_reply_extends_state_and_echo_reply_cannot_open_a_flow() {
        let udp = FirewallState::new(17, 0, 1).unwrap();
        let reply = udp.reverse().observe(17, 0, 2, T).unwrap();
        assert_eq!(reply.phase, FirewallState::ESTABLISHED);
        assert!(reply.timeout_ns(17, T) > udp.timeout_ns(17, T));
        for (proto, request, answer) in [(1, 8, 0), (58, 128, 129)] {
            assert!(FirewallState::new(proto, answer, 1).is_none());
            let req = FirewallState::new(proto, request, 1).unwrap();
            assert!(req.reverse().observe(proto, request, 2, T).is_none());
            assert!(req.reverse().observe(proto, answer, 2, T).is_some());
        }
    }

    #[test]
    fn keys_isolate_family_policy_and_echo_identifier() {
        let a = FirewallKey::ipv4(FlowKey::new(7, [192, 0, 2, 1], [192, 0, 2, 2], 123, 8, 1));
        assert_eq!(a.reverse().dst_port, 0);
        assert_eq!(a.reverse().src_port, 123);
        assert_eq!(a.reverse().reverse(), a);
        assert_ne!(a, FirewallKey { policy: 8, ..a });
        assert_ne!(a, FirewallKey { family: 6, ..a });
        assert_ne!(a, FirewallKey { src_port: 124, ..a });
        assert_eq!(core::mem::size_of::<FirewallKey>(), 44);
        assert_eq!(core::mem::size_of::<FirewallState>(), 40);
    }

    fn closing() -> FirewallState {
        FirewallState {
            last_seen_ns: 1,
            age_ns: 0,
            phase: FirewallState::CLOSING,
            reply: 0,
            ..FirewallState::UNTRACKED
        }
    }

    #[test]
    fn a_closing_tuple_opener_needs_new_policy_not_established_admission() {
        assert_eq!(closing().classify(6, tcp_flags::SYN, 2, T), 0);
        assert!(closing().next_phase(6, tcp_flags::SYN).is_none());
        assert_eq!(
            FirewallState {
                reply: 1,
                ..closing()
            }
            .classify(6, tcp_flags::SYN, 2, T),
            0
        );
        assert_eq!(closing().classify(6, tcp_flags::ACK, 2, T), 1);
    }

    #[test]
    fn active_connections_forward_an_initiator_syn_without_changing_state() {
        let state = FirewallState {
            phase: FirewallState::ESTABLISHED,
            reply: 0,
            ..closing()
        };
        // DP-25b: a SYN reusing a silently dead tuple is forwarded, but the
        // established state stays until the responder answers with a SYN-ACK.
        assert_eq!(state.classify(6, tcp_flags::SYN, 2, T), 1);
        assert_eq!(
            state.next_phase(6, tcp_flags::SYN),
            Some(FirewallState::ESTABLISHED)
        );
        // The responder never opens with a bare SYN on a live tuple.
        let responder = FirewallState { reply: 1, ..state };
        assert_eq!(responder.classify(6, tcp_flags::SYN, 2, T), 2);
    }

    #[test]
    fn malformed_syn_flags_cannot_reopen_closing_or_reset_state() {
        for phase in [FirewallState::CLOSING, FirewallState::RESET] {
            let state = FirewallState { phase, ..closing() };
            for flags in [
                tcp_flags::SYN | tcp_flags::FIN,
                tcp_flags::SYN | tcp_flags::RST,
                tcp_flags::SYN | tcp_flags::ACK,
            ] {
                assert_eq!(state.classify(6, flags, 2, T), 2);
            }
            assert_eq!(state.classify(6, tcp_flags::SYN, 2, T), 0);
        }
    }

    #[test]
    fn live_routed_tcp_responder_keeps_its_tuple_from_synack_to_close() {
        let state = FirewallState {
            phase: FirewallState::NEW,
            reply: 1,
            ..closing()
        };
        assert!(state.is_routed_reply(6, tcp_flags::SYN | tcp_flags::ACK, 2, T));
        assert!(!FirewallState { reply: 0, ..state }.is_routed_reply(6, tcp_flags::SYN, 2, T));
        for phase in [FirewallState::ESTABLISHED, FirewallState::CLOSING] {
            let state = FirewallState { phase, ..state };
            assert!(state.is_routed_reply(6, tcp_flags::ACK, 2, T));
            assert!(!state.is_routed_reply(6, tcp_flags::SYN, 2, T));
        }
    }

    /// DP-15: what an ingress-only blocklist lets a listed address send — its
    /// side of a connection opened towards it, for any tracked protocol (the
    /// echo reply to a ping included), and never the side that opened it.
    #[test]
    fn only_the_responders_direction_of_a_live_flow_is_an_answer() {
        let state = FirewallState {
            phase: FirewallState::ESTABLISHED,
            reply: 1,
            ..closing()
        };
        assert!(state.is_answer(6, tcp_flags::ACK, 2, T));
        assert!(state.is_answer(17, 0, 2, T));
        assert!(state.is_answer(1, 0, 2, T), "echo reply");
        let opener = FirewallState { reply: 0, ..state };
        assert!(!opener.is_answer(6, tcp_flags::ACK, 2, T));
        assert!(!opener.is_answer(1, 8, 2, T), "echo request");
        let expired = 1 + T.tcp_established as u64 * 1_000_000_000;
        assert!(!state.is_answer(6, tcp_flags::ACK, expired, T));
    }

    #[test]
    fn invalid_or_untracked_looking_response_does_not_gain_nat_exemption() {
        let state = FirewallState {
            phase: FirewallState::NEW,
            reply: 1,
            ..closing()
        };
        for flags in [tcp_flags::SYN, tcp_flags::SYN | tcp_flags::FIN] {
            assert!(!state.is_routed_reply(6, flags, 2, T));
        }
        // A bare ACK answering a live SYN is the responder's TIME_WAIT ACK: it
        // must keep the tuple the initiator addressed, or the initiator never
        // matches it and never sends the RST that clears the TIME_WAIT. It
        // reveals nothing the initiator did not already address directly.
        assert!(state.is_routed_reply(6, tcp_flags::ACK, 2, T));
        let expired = 1 + T.tcp_syn as u64 * 1_000_000_000;
        assert!(!state.is_routed_reply(6, tcp_flags::ACK, expired, T));
        assert!(!state.is_routed_reply(1, 0, 2, T));
        assert!(!FirewallState { reply: 2, ..state }.is_routed_reply(17, 0, 2, T));
    }

    #[test]
    fn reply_exemption_expires_but_survives_a_concurrent_refresh() {
        let state = FirewallState {
            phase: FirewallState::ESTABLISHED,
            reply: 1,
            ..closing()
        };
        let deadline = 1 + T.tcp_established as u64 * 1_000_000_000;
        assert!(state.is_routed_reply(6, tcp_flags::ACK, deadline - 1, T));
        assert!(!state.is_routed_reply(6, tcp_flags::ACK, deadline, T));
        assert!(state.is_routed_reply(6, tcp_flags::ACK, 0, T));
    }

    #[test]
    fn a_newer_cpu_refresh_does_not_expire_a_live_connection() {
        let state = FirewallState {
            last_seen_ns: 1_000_000_001,
            age_ns: 0,
            phase: FirewallState::ESTABLISHED,
            reply: 0,
            ..FirewallState::UNTRACKED
        };
        // Deterministic interleaving: A reads the clock, B refreshes the map,
        // then A reads the map. The old subtraction expired/deleted this flow.
        let sampled_before_refresh = 1_000_000_000;
        assert_eq!(state.idle_ns(sampled_before_refresh), 0);
        assert_eq!(state.classify(6, ACK, sampled_before_refresh, T), 1);
        assert!(state.observe(6, ACK, sampled_before_refresh, T).is_some());
        // Carried peer age still applies, including at the timeout boundary.
        assert!(
            FirewallState {
                age_ns: T.tcp_established as u64 * 1_000_000_000,
                ..state
            }
            .expired(6, sampled_before_refresh, T)
        );
    }

    #[test]
    fn udp_response_metadata_is_directional_and_time_bounded() {
        let state = FirewallState {
            phase: FirewallState::NEW,
            reply: 1,
            ..closing()
        };
        assert!(state.is_routed_reply(17, 0, 2, T));
        assert!(!FirewallState { reply: 0, ..state }.is_routed_reply(17, 0, 2, T));
        assert!(!state.is_routed_reply(17, 0, 1 + T.udp as u64 * 1_000_000_000, T));
    }

    fn established(reply: u32) -> FirewallState {
        FirewallState {
            last_seen_ns: 1,
            phase: FirewallState::ESTABLISHED,
            reply,
            acks: [1_000, 5_000],
            windows: [512, 64],
            track: FirewallState::TRACK_ACK0 | FirewallState::TRACK_ACK1,
            ..FirewallState::UNTRACKED
        }
    }

    #[test]
    fn state_layout_appends_tracking_after_the_replicated_fields() {
        assert_eq!(core::mem::size_of::<FirewallState>(), 40);
        assert_eq!(core::mem::offset_of!(FirewallState, phase), 16);
        assert_eq!(core::mem::offset_of!(FirewallState, reply), 20);
        assert_eq!(core::mem::offset_of!(FirewallState, acks), 24);
        assert_eq!(core::mem::offset_of!(FirewallState, windows), 32);
        assert_eq!(core::mem::offset_of!(FirewallState, track), 36);
    }

    #[test]
    fn a_reset_is_exact_only_at_the_receivers_last_ack() {
        // Responder (reply 1) resets: judged against the initiator's ACK.
        let server = established(1);
        assert_eq!(server.reset_check(1_000), ResetCheck::Exact);
        assert_eq!(server.reset_check(1_001), ResetCheck::InWindow);
        assert_eq!(server.reset_check(999), ResetCheck::InWindow);
        assert_eq!(
            server.reset_check(1_000 + (512 << 14)),
            ResetCheck::InWindow
        );
        assert_eq!(
            server.reset_check(1_000 + (512 << 14) + 1),
            ResetCheck::Invalid
        );
        // The tcp-reset-validation fixture's blind displacement.
        assert_eq!(
            server.reset_check(1_000u32.wrapping_add(0x4000_0000)),
            ResetCheck::Invalid
        );
        // Initiator (reply 0) resets: judged against the responder's ACK/window.
        let client = established(0);
        assert_eq!(client.reset_check(5_000), ResetCheck::Exact);
        assert_eq!(client.reset_check(5_000 + (64 << 14)), ResetCheck::InWindow);
        assert_eq!(client.reset_check(5_001 + (64 << 14)), ResetCheck::Invalid);
    }

    #[test]
    fn reset_window_is_capped_and_wraps_serially() {
        let mut state = established(1);
        state.windows[0] = u16::MAX;
        state.acks[0] = u32::MAX - 10;
        assert_eq!(state.reset_check(5), ResetCheck::InWindow);
        assert_eq!(
            state.reset_check((u32::MAX - 10).wrapping_add(RESET_WINDOW_MAX + 1)),
            ResetCheck::Invalid
        );
        state.windows[0] = 0;
        assert_eq!(state.reset_check(u32::MAX - 10), ResetCheck::Exact);
        assert_eq!(state.reset_check(u32::MAX - 9), ResetCheck::Invalid);
    }

    #[test]
    fn an_unobserved_receiver_ack_gives_no_sequence_evidence() {
        let mut state = established(1);
        state.track = FirewallState::TRACK_ACK1;
        assert_eq!(state.reset_check(12_345), ResetCheck::Unknown);
        // Imported/legacy state carries no tracking at all.
        let legacy = FirewallState::untracked(1, 0, FirewallState::ESTABLISHED, 0);
        assert_eq!(legacy.reset_check(0), ResetCheck::Unknown);
    }

    #[test]
    fn tracking_records_ack_window_and_fin_per_direction_but_never_from_reset() {
        let mut state = FirewallState::untracked(1, 0, FirewallState::ESTABLISHED, 0);
        state.track_segment(FirewallState::ESTABLISHED, ACK, 77, 9);
        assert_eq!((state.acks, state.windows), ([77, 0], [9, 0]));
        assert_eq!(state.track, FirewallState::TRACK_ACK0);
        let mut reverse = state.reverse();
        reverse.track_segment(FirewallState::ESTABLISHED, ACK | tcp_flags::FIN, 88, 3);
        assert_eq!((reverse.acks, reverse.windows), ([77, 88], [9, 3]));
        assert_eq!(
            reverse.track,
            FirewallState::TRACK_ACK0 | FirewallState::TRACK_ACK1 | FirewallState::TRACK_FIN1
        );
        let before = reverse;
        reverse.track_segment(FirewallState::ESTABLISHED, tcp_flags::RST | ACK, 1, 1);
        assert_eq!(reverse, before);
    }

    #[test]
    fn retransmitted_synack_after_established_is_valid_and_keeps_state() {
        let server = established(1);
        assert_eq!(server.classify(6, SYN | ACK, 2, T), 1);
        assert_eq!(
            server.next_phase(6, SYN | ACK),
            Some(FirewallState::ESTABLISHED)
        );
    }

    /// Measured on checks.fleet (CI job 146016780058): after a reboot the box's
    /// own check-in SYN reused a tuple the controller held in TIME_WAIT; the
    /// controller's bare ACK was dropped as invalid (dropped_rule 2), the box
    /// never sent the clearing RST and curl hit its 5 s connect timeout.
    #[test]
    fn a_time_wait_ack_to_our_syn_reaches_the_initiator() {
        let now = 1_000;
        let answer = FirewallState::untracked(now, 0, FirewallState::NEW, 1);
        assert_eq!(answer.next_phase(6, ACK), Some(FirewallState::NEW));
        assert_eq!(answer.classify(6, ACK, now, T), 1);
        // Still no state from a bare ACK in the initiator's own direction.
        let initiator = FirewallState::untracked(now, 0, FirewallState::NEW, 0);
        assert_eq!(initiator.next_phase(6, ACK), None);
        // A FIN|ACK answer to a SYN stays invalid.
        assert_eq!(answer.next_phase(6, tcp_flags::FIN | ACK), None);
    }

    #[test]
    fn a_reopening_syn_becomes_a_new_connection_only_after_the_synack() {
        let mut client = established(0);
        let old = client.phase;
        client.phase = client.next_phase(6, SYN).unwrap();
        client.track_segment(old, SYN, 0, 100);
        assert_ne!(client.track & FirewallState::TRACK_REOPEN, 0);
        // A live endpoint answers with a challenge ACK: reopen is cancelled.
        let mut live = client.reverse();
        live.phase = live.next_phase(6, ACK).unwrap();
        live.track_segment(FirewallState::ESTABLISHED, ACK, 5_000, 64);
        assert_eq!(live.track & FirewallState::TRACK_REOPEN, 0);
        assert_eq!(live.phase, FirewallState::ESTABLISHED);
        // A dead endpoint's replacement answers SYN-ACK: new sequence space.
        let mut fresh = client.reverse();
        let old = fresh.phase;
        fresh.phase = fresh.next_phase(6, SYN | ACK).unwrap();
        assert_eq!(fresh.phase, FirewallState::SYN_RECV);
        fresh.track_segment(old, SYN | ACK, 4242, 10);
        assert_eq!(fresh.track, FirewallState::TRACK_ACK1);
        assert_eq!(fresh.reset_check(1), ResetCheck::Unknown);
    }

    #[test]
    fn half_close_outlives_the_closing_timeout_but_full_close_does_not() {
        let mut state = established(0);
        state.phase = FirewallState::CLOSING;
        state.track |= FirewallState::TRACK_FIN0;
        assert_eq!(
            state.timeout_ns(6, T),
            HALF_CLOSE_MIN_S as u64 * 1_000_000_000
        );
        state.track |= FirewallState::TRACK_FIN1;
        assert_eq!(state.timeout_ns(6, T), T.tcp_closing as u64 * 1_000_000_000);
        // Legacy CLOSING without FIN evidence keeps the configured timeout.
        let legacy = FirewallState::untracked(1, 0, FirewallState::CLOSING, 0);
        assert_eq!(
            legacy.timeout_ns(6, T),
            T.tcp_closing as u64 * 1_000_000_000
        );
        let long = ConntrackTimeouts {
            tcp_closing: 600,
            ..T
        };
        state.track &= !FirewallState::TRACK_FIN1;
        assert_eq!(state.timeout_ns(6, long), 600 * 1_000_000_000);
    }

    #[test]
    fn only_real_stack_flag_combinations_are_plausible() {
        const PSH: u8 = 0x08;
        const URG: u8 = 0x20;
        for valid in [
            SYN,
            SYN | ACK,
            SYN | URG,
            ACK,
            ACK | PSH,
            ACK | URG | PSH,
            tcp_flags::RST,
            tcp_flags::RST | ACK,
            tcp_flags::FIN | ACK,
            tcp_flags::FIN | ACK | PSH,
            SYN | 0x40 | 0x80,
        ] {
            assert!(FirewallState::tcp_flags_plausible(valid), "{valid:#x}");
        }
        for invalid in [
            0,
            tcp_flags::FIN,
            tcp_flags::FIN | PSH | URG,
            SYN | tcp_flags::FIN,
            SYN | tcp_flags::RST,
            tcp_flags::RST | tcp_flags::FIN | ACK,
            PSH,
            SYN | ACK | tcp_flags::FIN,
        ] {
            assert!(!FirewallState::tcp_flags_plausible(invalid), "{invalid:#x}");
        }
    }

    #[test]
    fn nat_bindings_get_lifetimes_from_what_crossed_them() {
        use super::nat_lifetime::{EMBRYONIC, FIN, RESET, observe, opening, timeout_ns};
        let s = |n: u32| n as u64 * 1_000_000_000;
        assert_eq!(opening(6, SYN), EMBRYONIC);
        assert_eq!(opening(6, ACK), 0);
        assert_eq!(opening(17, 0), 0);
        assert_eq!(timeout_ns(EMBRYONIC, 6, T), s(T.tcp_syn));
        assert_eq!(
            timeout_ns(observe(EMBRYONIC, 6, SYN | ACK), 6, T),
            s(T.tcp_syn)
        );
        let established = observe(EMBRYONIC, 6, ACK);
        assert_eq!(established, 0);
        assert_eq!(timeout_ns(established, 6, T), s(T.tcp_established));
        assert_eq!(
            timeout_ns(observe(0, 6, tcp_flags::FIN | ACK), 6, T),
            s(HALF_CLOSE_MIN_S)
        );
        assert_eq!(
            timeout_ns(observe(FIN, 6, tcp_flags::RST), 6, T),
            s(T.tcp_closing)
        );
        assert_eq!(observe(0, 6, tcp_flags::RST) & RESET, RESET);
        // Legacy/imported (zero) bits keep the historical lifetime.
        assert_eq!(timeout_ns(0, 6, T), s(T.tcp_established));
        assert_eq!(timeout_ns(0, 17, T), s(T.udp_stream));
        assert_eq!(timeout_ns(0, 1, T), s(T.icmp));
        assert_eq!(timeout_ns(0, 47, T), s(T.udp_stream));
        assert_eq!(timeout_ns(0, 58, T), s(T.udp_stream));
        // Lost-update race: ingress reads EMBRYONIC for a SYN-ACK while egress
        // clears it for the handshake ACK. The SYN-ACK changes nothing, so it
        // writes nothing and cannot resurrect EMBRYONIC over the clear.
        use super::nat_lifetime::update;
        let read_by_ingress = EMBRYONIC;
        let after_egress = update(EMBRYONIC, 6, ACK).unwrap();
        assert_eq!(after_egress, 0);
        assert_eq!(update(read_by_ingress, 6, SYN | ACK), None);
        assert_eq!(update(0, 6, ACK), None);
        assert_eq!(update(0, 6, tcp_flags::FIN | ACK), Some(FIN));
        // A write that keeps EMBRYONIC also sets a dominating close bit.
        let w = update(EMBRYONIC, 6, SYN | tcp_flags::RST).unwrap();
        assert!(w & RESET != 0 && timeout_ns(w, 6, T) == s(T.tcp_closing));
        assert_eq!(update(0, 17, 0), None);
        // Unknown bits are discarded, non-TCP never gains bits.
        assert_eq!(observe(0xff00, 6, ACK), 0);
        assert_eq!(observe(0, 17, tcp_flags::FIN), 0);
    }

    /// A client that reuses its source port reuses the binding, and the new
    /// connection must not inherit the old one's close bits. Measured on
    /// checks.nat-cps: an earlier connection on the tuple ended in a reset,
    /// the next closed cleanly, and the binding kept RESET, so it expired
    /// after the 30 s closing timeout. The server still held that 4-tuple in
    /// TIME_WAIT (60 s on Linux) when a different client was given the same
    /// public port, answered its SYN with a TIME_WAIT ACK, and the connection
    /// hung.
    #[test]
    fn a_reopening_syn_starts_the_bindings_lifetime_afresh() {
        use super::nat_lifetime::{EMBRYONIC, FIN, RESET, reopen, timeout_ns, update};
        const REMOTE_TIME_WAIT_S: u32 = 60;
        let s = |n: u32| n as u64 * 1_000_000_000;
        // A SYN over a closed incarnation opens a new one.
        for closed in [FIN, RESET, FIN | RESET] {
            assert_eq!(reopen(closed, 6, SYN), Some(EMBRYONIC), "{closed:#x}");
        }
        // That incarnation's clean close then holds the public port at least
        // as long as the remote end keeps the 4-tuple in TIME_WAIT.
        let opened = reopen(FIN | RESET, 6, SYN).unwrap();
        let established = update(opened, 6, ACK).unwrap();
        let closed = update(established, 6, tcp_flags::FIN | ACK).unwrap();
        assert_eq!(closed, FIN);
        assert!(timeout_ns(closed, 6, T) >= s(REMOTE_TIME_WAIT_S));
        // Without the reopen the reset bit survives into the clean close.
        let inherited = update(FIN | RESET, 6, SYN).unwrap_or(FIN | RESET);
        assert_eq!(timeout_ns(inherited, 6, T), s(T.tcp_closing));
        // A SYN on a live binding changes nothing: only the responder's
        // SYN-ACK proves an established connection gone (DP-25b).
        assert_eq!(reopen(0, 6, SYN), None);
        assert_eq!(reopen(EMBRYONIC, 6, SYN), None);
        // Anything but a bare SYN keeps the ordinary update.
        for control in [
            SYN | ACK,
            ACK,
            SYN | tcp_flags::FIN,
            SYN | tcp_flags::RST,
            tcp_flags::RST,
        ] {
            assert_eq!(
                reopen(FIN | RESET, 6, control),
                update(FIN | RESET, 6, control),
                "{control:#x}"
            );
        }
        assert_eq!(reopen(FIN, 17, 0), update(FIN, 17, 0));
    }
}
