//! The numbers connection state calls guest ports by ([`PortNumber`]).
//!
//! An entry of `FW_FLOWS` says which port the guest on the other side of the
//! connection sent from, and only that port may receive what the entry admits.
//! The interface index would be the obvious name and is the wrong one: the
//! kernel gives an index out again, and state of the port that had it before
//! would then speak for the new one. So the agent numbers the ports itself, and
//! a number is not used a second time while state that holds it can exist:
//!
//! * the next free number lives in the same map (index 0 names no interface),
//!   and is moved on before a number is used;
//! * the map is pinned and adopted together with `FW_FLOWS`. If only the state
//!   survived, numbering goes on above the largest number in it;
//! * a port keeps its number across an agent restart only if its hook is still
//!   the same kernel link, which ends with the interface.
//!
//! A port without a number is served fail closed: its rules hold, and nothing
//! enters it for the sake of a connection.

use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use aya::{
    Ebpf,
    maps::{HashMap, Map, MapData, MapError},
};
use log::{error, warn};
use velstra_common::{FirewallKey, FirewallState, PortNumber};

pub const MAP: &str = "PORT_NUMBERS";

/// The key whose value holds the next free number. No interface has index 0.
const NEXT: u32 = 0;

/// Entries read from `FW_FLOWS` at a time while looking for the largest number.
const SCAN_BATCH: usize = 4096;

/// Where the numbers are kept: the kernel map, or a plain one in tests.
pub trait Store {
    fn get(&self, index: u32) -> Result<Option<PortNumber>>;
    fn set(&mut self, index: u32, port: PortNumber) -> Result<()>;
    fn remove(&mut self, index: u32) -> Result<()>;
    fn indexes(&self) -> Result<Vec<u32>>;
}

impl Store for HashMap<MapData, u32, PortNumber> {
    fn get(&self, index: u32) -> Result<Option<PortNumber>> {
        match HashMap::get(self, &index, 0) {
            Ok(port) => Ok(Some(port)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(error) => Err(error).context("reading a port number"),
        }
    }

    fn set(&mut self, index: u32, port: PortNumber) -> Result<()> {
        self.insert(index, port, 0).context("writing a port number")
    }

    fn remove(&mut self, index: u32) -> Result<()> {
        match HashMap::remove(self, &index) {
            Ok(()) | Err(MapError::KeyNotFound) => Ok(()),
            Err(error) => Err(error).context("removing a port number"),
        }
    }

    fn indexes(&self) -> Result<Vec<u32>> {
        self.keys()
            .collect::<Result<_, _>>()
            .context("listing the port numbers")
    }
}

/// What makes a port on one interface the same port: its network and the
/// hardware address it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub vni: u32,
    pub mac: [u8; 6],
}

pub struct PortNumbers<S>(S);

/// The kernel map, through a handle of its own: attaching borrows the programs.
pub type KernelPortNumbers = PortNumbers<HashMap<MapData, u32, PortNumber>>;

fn duplicate(ebpf: &Ebpf, name: &str) -> Result<MapData> {
    use std::os::fd::AsFd;
    let (Map::HashMap(data) | Map::LruHashMap(data)) = ebpf
        .map(name)
        .with_context(|| format!("{name} map missing"))?
    else {
        anyhow::bail!("{name} is not a hash map");
    };
    Ok(MapData::from_fd(data.fd().as_fd().try_clone_to_owned()?)?)
}

impl KernelPortNumbers {
    pub fn open(ebpf: &Ebpf) -> Result<Self> {
        Ok(Self(HashMap::try_from(Map::HashMap(duplicate(
            ebpf, MAP,
        )?))?))
    }

    /// Number on above everything the adopted connection state names. For state
    /// whose numbers were not adopted with it.
    pub fn skip_used(&mut self, ebpf: &Ebpf) -> Result<()> {
        let flows = duplicate(ebpf, "FW_FLOWS")?;
        let mut cursor = None;
        loop {
            let batch = crate::reclaim::lookup_batch::<FirewallKey, FirewallState>(
                &flows, cursor, SCAN_BATCH,
            )?;
            self.skip_named(batch.entries.iter().map(|(_, state)| state))?;
            match batch.next {
                Some(next) => cursor = Some(next),
                None => return Ok(()),
            }
        }
    }
}

impl<S: Store> PortNumbers<S> {
    fn skip_named<'a>(&mut self, flows: impl Iterator<Item = &'a FirewallState>) -> Result<()> {
        self.start_above(flows.map(FirewallState::receiver).max().unwrap_or(0))
    }

    fn start_above(&mut self, used: u32) -> Result<()> {
        let next = self.next()?.max(used.saturating_add(1));
        self.0.set(NEXT, counter(next))
    }

    fn next(&self) -> Result<u32> {
        Ok(self.0.get(NEXT)?.map_or(1, |port| port.number.max(1)))
    }

    /// A number nobody has had.
    fn take(&mut self) -> Result<u32> {
        let number = self.next()?;
        ensure!(
            number <= PortNumber::MAX,
            "all {} port numbers are used up; end the connection state to start again",
            PortNumber::MAX
        );
        self.0.set(NEXT, counter(number + 1))?;
        Ok(number)
    }

    /// Number the guest ports, by interface index. A port that is gone loses its
    /// number for good, and so does one that is somebody else now.
    pub fn sync(&mut self, guests: &BTreeMap<u32, Identity>) -> Result<()> {
        for index in self.0.indexes()? {
            if index != NEXT && !guests.contains_key(&index) {
                self.0.remove(index)?;
            }
        }
        for (&index, &Identity { vni, mac }) in guests {
            let known = self.0.get(index)?;
            if known.is_some_and(|p| p.number != 0 && (p.vni, p.mac) == (vni, mac)) {
                continue;
            }
            let number = match self.take() {
                Ok(number) => number,
                Err(error) => {
                    error!("port at interface index {index} has no number: {error:#}");
                    0
                }
            };
            self.0.set(
                index,
                PortNumber {
                    number,
                    link: known.map_or(0, |p| p.link),
                    vni,
                    mac,
                    _pad: [0; 2],
                },
            )?;
        }
        Ok(())
    }

    /// Before a hook runs on the interface `index`: `link` is the pinned one of
    /// an earlier agent that is about to be adopted, `None` a new attachment.
    /// Unless that agent knew this very link, the port behind it is a new one.
    pub fn attaching(&mut self, index: u32, link: Option<u32>) {
        let renew = |numbers: &mut Self| -> Result<()> {
            let Some(port) = numbers.0.get(index)? else {
                return Ok(());
            };
            if port.number == 0 || link.is_some_and(|link| link == port.link) {
                return Ok(());
            }
            let number = numbers.take()?;
            numbers.0.set(
                index,
                PortNumber {
                    number,
                    link: 0,
                    ..port
                },
            )
        };
        if let Err(error) = renew(self) {
            error!("renewing the port number at interface index {index}: {error:#}");
            if let Err(error) = self.0.remove(index) {
                error!("interface index {index} keeps an old port number: {error:#}");
            }
        }
    }

    /// Remember the pinned hook `link` now on the interface `index`.
    pub fn attached(&mut self, index: u32, link: u32) {
        let result = self.0.get(index).and_then(|port| {
            if port.is_some_and(|port| port.link == link) {
                return Ok(());
            }
            self.0.set(
                index,
                PortNumber {
                    link,
                    ..port.unwrap_or_default()
                },
            )
        });
        if let Err(error) = result {
            // The next agent then takes the port for a new one.
            warn!("recording the hook at interface index {index}: {error:#}");
        }
    }
}

fn counter(number: u32) -> PortNumber {
    PortNumber {
        number,
        ..PortNumber::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Plain(BTreeMap<u32, PortNumber>);

    impl Store for Plain {
        fn get(&self, index: u32) -> Result<Option<PortNumber>> {
            Ok(self.0.get(&index).copied())
        }
        fn set(&mut self, index: u32, port: PortNumber) -> Result<()> {
            self.0.insert(index, port);
            Ok(())
        }
        fn remove(&mut self, index: u32) -> Result<()> {
            self.0.remove(&index);
            Ok(())
        }
        fn indexes(&self) -> Result<Vec<u32>> {
            Ok(self.0.keys().copied().collect())
        }
    }

    fn numbers() -> PortNumbers<Plain> {
        PortNumbers(Plain::default())
    }

    fn of(numbers: &PortNumbers<Plain>, index: u32) -> u32 {
        numbers.0.0.get(&index).map_or(0, |port| port.number)
    }

    fn guest(vni: u32, last: u8) -> Identity {
        Identity {
            vni,
            mac: [2, 0, 0, 0, 0, last],
        }
    }

    #[test]
    fn every_port_has_its_own_number_whatever_its_index_is() {
        let mut n = numbers();
        // Two networks with the same hardware address, and indexes that differ
        // only above the bits connection state has.
        let guests = BTreeMap::from([
            (7, guest(100, 1)),
            (8, guest(200, 1)),
            (7 | 1 << 27, guest(100, 2)),
            (i32::MAX as u32, guest(100, 3)),
        ]);
        n.sync(&guests).unwrap();
        let mut seen: Vec<u32> = guests.keys().map(|index| of(&n, *index)).collect();
        seen.sort();
        assert_eq!(seen, [1, 2, 3, 4]);
        // Nothing changed: nobody is renumbered.
        n.sync(&guests).unwrap();
        assert_eq!(of(&n, 7), 1);
    }

    #[test]
    fn a_port_that_is_gone_never_lends_its_number_to_the_next_one() {
        let mut n = numbers();
        n.sync(&BTreeMap::from([(7, guest(100, 1)), (8, guest(100, 2))]))
            .unwrap();
        let (first, second) = (of(&n, 7), of(&n, 8));
        n.sync(&BTreeMap::from([(7, guest(100, 1))])).unwrap();
        assert_eq!(of(&n, 8), 0);
        // The same index and even the same identity again.
        n.sync(&BTreeMap::from([(7, guest(100, 1)), (8, guest(100, 2))]))
            .unwrap();
        assert_eq!(of(&n, 7), first);
        assert!(of(&n, 8) > second);
        // The same index for somebody else, without a moment in between.
        let before = of(&n, 7);
        n.sync(&BTreeMap::from([(7, guest(200, 1))])).unwrap();
        assert!(of(&n, 7) > before);
    }

    #[test]
    fn a_new_attachment_is_a_new_port_and_an_adopted_one_is_not() {
        let mut n = numbers();
        let guests = BTreeMap::from([(7, guest(100, 1))]);
        // The interface came up later than its configuration.
        n.attaching(7, None);
        n.attached(7, 41);
        assert_eq!(of(&n, 7), 0);
        n.sync(&guests).unwrap();
        let number = of(&n, 7);
        assert_eq!(number, 1);
        // The next agent finds the same link.
        n.sync(&guests).unwrap();
        n.attaching(7, Some(41));
        n.attached(7, 41);
        assert_eq!(of(&n, 7), number);
        // Another link at the same index: the interface was replaced while no
        // agent looked, or by one that knows nothing of numbers.
        n.attaching(7, Some(42));
        assert!(of(&n, 7) > number);
        n.attached(7, 42);
        let number = of(&n, 7);
        // A hook that has to be attached afresh.
        n.attaching(7, None);
        assert!(of(&n, 7) > number);
    }

    #[test]
    fn numbering_goes_on_above_what_the_state_names() {
        let mut n = numbers();
        n.start_above(900).unwrap();
        n.sync(&BTreeMap::from([(7, guest(100, 1))])).unwrap();
        assert_eq!(of(&n, 7), 901);
        // Never backwards.
        n.start_above(5).unwrap();
        assert_eq!(n.take().unwrap(), 902);
    }

    #[test]
    fn a_port_without_a_number_left_has_none_rather_than_a_used_one() {
        let mut n = numbers();
        n.start_above(PortNumber::MAX - 1).unwrap();
        n.sync(&BTreeMap::from([(7, guest(100, 1)), (8, guest(100, 2))]))
            .unwrap();
        assert_eq!((of(&n, 7), of(&n, 8)), (PortNumber::MAX, 0));
        n.attaching(7, None);
        assert_eq!(of(&n, 7), 0);
    }

    #[test]
    fn a_new_count_starts_above_every_number_adopted_state_names() {
        let named = |number| FirewallState {
            last_seen_ns: 0,
            age_ns: 0,
            phase: 0,
            reply: 0,
            acks: [0; 2],
            windows: [0; 2],
            track: FirewallState::receiver_track(number),
        };
        let mut n = numbers();
        // Batches in any order; state of nobody in particular names zero.
        n.skip_named([named(3), named(17), named(0)].iter())
            .unwrap();
        n.skip_named([named(9)].iter()).unwrap();
        n.skip_named([].iter()).unwrap();
        n.sync(&BTreeMap::from([(7, guest(100, 1))])).unwrap();
        assert_eq!(of(&n, 7), 18);
    }
}
