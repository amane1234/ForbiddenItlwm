//! The transmit power tables of a laptop's BIOS (ACPI): WRDS, the limits, and WGDS, their corrections per region, with the
//! firmware command for the second. The Rust form of parseLimits(), parseGeo() and geoCommand() in include/ItlSar.hpp.
//! AirportItlwmV2.cpp takes the numbers out of the ACPI package; one that isn't a number arrives as NOT_A_NUMBER.

use crate::ffi::{write, BytesMut, Out, Slice};
use core::cell::Cell;

const DOMAIN_WIFI: u64 = 7;
const NOT_A_NUMBER: u64 = u64::MAX;

/// Two chains, five sub-bands, in 1/8 dBm: what version 5 of the firmware's command takes
pub type Limits = [[u8; 5]; 2];

const PROFILES: usize = 8;
const BANDS: usize = 3;

/// struct itl_sar_geo_band, ItlSar::Geo::Band
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Band {
    pub max: u8,
    pub chain: [u8; 2],
}

/// struct itl_sar_geo, ItlSar::Geo
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Geo {
    pub revision: u8,
    pub count: u8,
    /// 2.4, 5 and 6 GHz
    pub profiles: [[Band; BANDS]; PROFILES],
}

/// The Wi-Fi package of WRDS: the domain, the flags, then the values of each chain one after the other
fn limits(revision: u64, values: &[u64]) -> Option<Limits> {
    let (&[DOMAIN_WIFI, flags], table) = values.split_first_chunk()? else { return None };
    // the revisions and their length: 2 chains of 5 sub-bands, 2 of 11, 4 of 11, 4 of 12
    let bands = match (revision, table.len()) {
        (0, 10) => 5,
        (1, 22) | (2, 44) => 11,
        (3, 48) => 12,
        _ => return None,
    };
    if flags == NOT_A_NUMBER || flags & 1 == 0 || table.iter().any(|v| *v > 255) {
        return None;
    }
    let mut out = Limits::default();
    for (chain, values) in out.iter_mut().zip(table.chunks(bands)) {
        for (to, from) in chain.iter_mut().zip(values) {
            *to = *from as u8;
        }
    }
    Some(out)
}

/// The Wi-Fi package of WGDS. Revisions 0 and 1 have 3 profiles of 2 bands, 2 has 3 bands; from 3 on the number of
/// profiles (3 to 8) comes first and all 8 have their place, and 4 has a fourth band that isn't used here.
fn geo(revision: u64, values: &[u64]) -> Option<Geo> {
    let (&DOMAIN_WIFI, rest) = values.split_first()? else { return None };
    let (bands, counted) = match revision {
        0 | 1 => (2, false),
        2 => (3, false),
        3 => (3, true),
        4 => (4, true),
        _ => return None,
    };
    let (count, room, table) = if counted {
        let (&count, table) = rest.split_first()?;
        (usize::try_from(count).ok().filter(|n| (3..=PROFILES).contains(n))?, PROFILES, table)
    } else {
        (3, 3, rest)
    };
    if table.len() != room * bands * 3 {
        return None;
    }
    let mut out = Geo { revision: revision as u8, count: count as u8, ..Default::default() };
    for (profile, values) in out.profiles.iter_mut().take(count).zip(table.chunks(bands * 3)) {
        if values.iter().any(|v| *v > 255) {
            return None;
        }
        for (band, v) in profile.iter_mut().zip(values.chunks_exact(3)) {
            let &[max, a, b] = v else { return None };
            *band = Band { max: max as u8, chain: [a as u8, b as u8] };
        }
        if bands == 2 {
            profile[2] = profile[1]; // 6 GHz as 5 GHz
        }
    }
    Some(out)
}

/// PER_CHAIN_LIMIT_OFFSET_CMD in version 2 (3 profiles, 2 bands), 4 (8, 2) or 5 (8, 3). None for another version or
/// without room.
fn geo_command(version: u8, geo: &Geo, out: &[Cell<u8>]) -> Option<usize> {
    let (profiles, bands) = match version {
        2 => (3, 2),
        4 => (PROFILES, 2),
        5 => (PROFILES, BANDS),
        _ => return None,
    };
    let length = 4 + profiles * bands * 4 + 4;
    let mut all = [0; 4 + PROFILES * BANDS * 4 + 4]; // the first word 0: set the tables
    let command = all.get_mut(..length)?;
    let (_, records) = command.split_first_chunk_mut::<4>()?;
    let values = geo.profiles.iter().take(profiles).flat_map(|p| p.iter().take(bands));
    for (to, b) in records.chunks_exact_mut(4).zip(values) {
        to.copy_from_slice(&[b.max, 0, b.chain[0], b.chain[1]]);
    }
    let (_, last) = command.split_last_chunk_mut::<4>()?;
    last[0] = (geo.revision == 1).into(); // "South Korea", as iwlwifi
    write(out, command)?;
    Some(length)
}

/// False: not the Wi-Fi package of this revision, turned off, or damaged; `out` isn't written then.
#[no_mangle]
pub extern "C" fn itl_sar_limits_read(revision: u64, values: Slice<u64>, out: Option<Out<Limits>>) -> bool {
    let (Some(l), Some(out)) = (limits(revision, values.or_empty()), out) else { return false };
    out.write(l);
    true
}

/// As itl_sar_limits_read(), for the corrections
#[no_mangle]
pub extern "C" fn itl_sar_geo_read(revision: u64, values: Slice<u64>, out: Option<Out<Geo>>) -> bool {
    let (Some(g), Some(out)) = (geo(revision, values.or_empty()), out) else { return false };
    out.write(g);
    true
}

/// The length of the command, 0 for a version that isn't known (nothing is written then)
#[no_mangle]
pub extern "C" fn itl_sar_geo_command(version: u8, geo: Option<&Geo>, out: BytesMut) -> usize {
    let (Some(geo), Some(out)) = (geo, out.get()) else { return 0 };
    geo_command(version, geo, out).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::cells;

    fn numbers(head: &[u64], n: u64) -> Vec<u64> {
        head.iter().copied().chain(1..=n).collect()
    }

    #[test]
    fn limits_of_each_revision() {
        for (revision, n, second) in [(0, 10, 6), (1, 22, 12), (2, 44, 12), (3, 48, 13)] {
            let table = numbers(&[7, 1], n);
            assert_eq!(limits(revision, &table), Some([[1, 2, 3, 4, 5], std::array::from_fn(|i| second + i as u8)]));
            assert!(limits(revision + 1, &table).is_none() && limits(revision, &table[..table.len() - 1]).is_none());
            for (at, value) in [(0, 6), (1, 0), (1, NOT_A_NUMBER), (table.len() - 1, 256)] {
                let mut bad = table.clone();
                bad[at] = value;
                assert!(limits(revision, &bad).is_none());
            }
        }
        assert!(limits(0, &[7]).is_none() && limits(0, &[]).is_none());
    }

    #[test]
    fn corrections() {
        let g = geo(1, &numbers(&[7], 18)).unwrap();
        assert_eq!((g.count, g.profiles[0][2], g.profiles[2][1]), (3, Band { max: 4, chain: [5, 6] }, Band { max: 16, chain: [17, 18] }));
        let mut out = [0xee; 104];
        assert_eq!(geo_command(4, &g, cells(&mut out)), Some(72));
        assert_eq!((&out[..8], out[68], out[72]), (&[0, 0, 0, 0, 1, 0, 2, 3][..], 1, 0xee));
        assert!(geo_command(4, &g, cells(&mut out[..71])).is_none() && geo_command(3, &g, cells(&mut out)).is_none());
        assert!(geo(4, &numbers(&[7, 5], 96)).is_some() && geo(4, &numbers(&[7, 9], 96)).is_none() && geo(5, &numbers(&[7, 5], 96)).is_none());
    }
}
