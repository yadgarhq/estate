//! The `-db` classes C-18's targets are held to (yaadgaar #1475).
//!
//! A database tier `<tier>` (a `-db` gRPC Service) sits in front of exactly one
//! engine, and each engine class puts the engine behind its own Services:
//!
//! - MariaDB: the CR `<tier>-mariadb`, whose Services are `<tier>-mariadb` and
//!   its headless twin `<tier>-mariadb-internal`.
//! - CloudNativePG: the Cluster `<tier>-pg`, whose Services are `<tier>-pg-r`
//!   (every instance), `<tier>-pg-ro` (replicas) and `<tier>-pg-rw` (primary).
//!
//! THE CLASS IS READ FROM THE INVENTORY, NEVER FROM THE TARGETS. The inventory
//! is what `scripts/verdict.py` holds equal to the render, so it says which
//! engine a tier really has. Reading the class from the targets would let a
//! MariaDB tier drop its `-mariadb` target for a `-pg-rw` one and still pass,
//! which is a loosening (ADR-1898). Only suffixes are written here, never a
//! Service name, so D80 has nothing to refuse.

use std::collections::BTreeSet;

use crate::reference::Confinement;

const TIER: &str = "-db";
const MARIADB: &str = "-mariadb";
const PG: &str = "-pg";
/// The three Services CloudNativePG creates for a Cluster.
const PG_FACES: [&str; 3] = ["-r", "-ro", "-rw"];
/// The one C-18 does not dial: at one instance it selects no pod, so a dial is
/// refused by kube-proxy before any NetworkPolicy is read (a vacuous pass).
/// `verdict.py` refuses an Application that runs more than one instance.
const PG_UNDIALLED: &str = "-ro";

fn host(entry: &str) -> &str {
    entry.split(['.', ':']).next().unwrap_or(entry)
}

/// The tier a database face belongs to, if `h` is named as one.
fn face_tier(h: &str) -> Option<&str> {
    if let Some(tier) = h.strip_suffix(MARIADB) {
        return Some(tier);
    }
    PG_FACES
        .iter()
        .find_map(|f| h.strip_suffix(f).and_then(|rest| rest.strip_suffix(PG)))
}

/// Why C-18's targets do not cover every face of every database tier, one line
/// per defect. Empty means every tier is dialled on every face of the one class
/// the inventory gives it.
pub fn database_tier_gaps(c: &Confinement) -> Vec<String> {
    let inventory: BTreeSet<&str> = c.inventory.iter().map(|e| host(e)).collect();
    let targets: BTreeSet<&str> = c.targets.iter().map(|e| host(e)).collect();
    let excluded: BTreeSet<&str> = c.excluded.iter().map(|e| host(&e.target)).collect();
    let mut gaps = Vec::new();
    let mut tiers = BTreeSet::new();
    for h in inventory.union(&targets) {
        if h.ends_with(TIER) {
            tiers.insert(h.to_string());
        } else if let Some(tier) = face_tier(h) {
            if tier.ends_with(TIER) {
                tiers.insert(tier.to_string());
            } else {
                gaps.push(format!(
                    "`{h}` is named as a database face of `{tier}`, which is not a `{TIER}` tier"
                ));
            }
        }
    }
    for tier in &tiers {
        let mariadb = format!("{tier}{MARIADB}");
        let pg: Vec<String> = PG_FACES.iter().map(|f| format!("{tier}{PG}{f}")).collect();
        let is_mariadb = inventory.contains(mariadb.as_str());
        let pg_known = pg.iter().filter(|p| inventory.contains(p.as_str())).count();
        if !targets.contains(tier.as_str()) {
            gaps.push(format!("C-18 does not dial the database tier `{tier}`"));
        }
        match (is_mariadb, pg_known) {
            (true, 0) => {
                if !targets.contains(mariadb.as_str()) {
                    gaps.push(format!(
                        "C-18 names `{tier}` but not `{mariadb}`; a database tier confined on \
                         one face is reachable-unmeasured on the other"
                    ));
                }
                for p in pg.iter().filter(|p| targets.contains(p.as_str())) {
                    gaps.push(format!(
                        "C-18 dials `{p}`, but the inventory gives `{tier}` a MariaDB, not a \
                         CloudNativePG Cluster"
                    ));
                }
            }
            (false, 3) => {
                if targets.contains(mariadb.as_str()) {
                    gaps.push(format!(
                        "C-18 dials `{mariadb}`, but the inventory gives `{tier}` a \
                         CloudNativePG Cluster, not a MariaDB"
                    ));
                }
                for (face, p) in PG_FACES.iter().zip(&pg) {
                    if *face == PG_UNDIALLED {
                        if targets.contains(p.as_str()) || !excluded.contains(p.as_str()) {
                            gaps.push(format!(
                                "`{p}` must be excluded, not dialled: at one instance it has no \
                                 endpoint, so a dial is refused before any NetworkPolicy"
                            ));
                        }
                    } else if !targets.contains(p.as_str()) {
                        gaps.push(format!(
                            "C-18 names `{tier}` but not `{p}`; a database tier confined on one \
                             face is reachable-unmeasured on the other"
                        ));
                    }
                }
            }
            (false, 0) => gaps.push(format!(
                "the database tier `{tier}` has neither `{mariadb}` nor the `{tier}{PG}` \
                 Services in the inventory"
            )),
            (true, _) => gaps.push(format!(
                "the database tier `{tier}` has both `{mariadb}` and `{tier}{PG}` Services in \
                 the inventory"
            )),
            (false, n) => gaps.push(format!(
                "the inventory names {n} of the three CloudNativePG Services of `{tier}{PG}`"
            )),
        }
    }
    gaps
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reference::{Excluded, Reference};

    /// Synthetic names (`x-db`, `y-db`), not cluster Services.
    fn c(targets: &[&str], inventory: &[&str], excluded: &[&str]) -> Confinement {
        Confinement {
            targets: targets.iter().map(|s| s.to_string()).collect(),
            connect_timeout_ms: 1,
            inventory: inventory.iter().map(|s| s.to_string()).collect(),
            inventory_measured: "2026-12-31".into(),
            excluded: excluded
                .iter()
                .map(|t| Excluded {
                    target: t.to_string(),
                    reason: "x".into(),
                })
                .collect(),
        }
    }

    fn has(c: &Confinement, needle: &str) {
        let g = database_tier_gaps(c);
        assert!(
            g.iter().any(|l| l.contains(needle)),
            "{needle:?} not in {g:?}"
        );
    }

    const M_INV: [&str; 3] = ["x-db:1", "x-db-mariadb:2", "x-db-mariadb-internal:2"];
    const M_TGT: [&str; 2] = ["x-db:1", "x-db-mariadb:2"];
    const P_INV: [&str; 4] = ["y-db:1", "y-db-pg-r:3", "y-db-pg-ro:3", "y-db-pg-rw:3"];
    const P_TGT: [&str; 3] = ["y-db:1", "y-db-pg-r:3", "y-db-pg-rw:3"];

    /// Each class, pristine, alone and together.
    #[test]
    fn a_tier_dialled_on_every_face_of_its_class_has_no_gap() {
        let none = Vec::<String>::new();
        assert_eq!(database_tier_gaps(&c(&M_TGT, &M_INV, &[])), none);
        assert_eq!(
            database_tier_gaps(&c(&P_TGT, &P_INV, &["y-db-pg-ro:3"])),
            none
        );
        let tgt = [&M_TGT[..], &P_TGT[..]].concat();
        let inv = [&M_INV[..], &P_INV[..]].concat();
        assert_eq!(database_tier_gaps(&c(&tgt, &inv, &["y-db-pg-ro:3"])), none);
    }

    #[test]
    fn a_mariadb_tier_missing_a_face_is_a_gap() {
        has(
            &c(&["x-db:1"], &M_INV, &[]),
            "names `x-db` but not `x-db-mariadb`",
        );
        has(
            &c(&["x-db-mariadb:2"], &M_INV, &[]),
            "does not dial the database tier `x-db`",
        );
    }

    /// The loosening the inventory-read class exists to refuse.
    #[test]
    fn a_mariadb_tier_dialled_on_cnpg_faces_instead_is_a_gap() {
        has(
            &c(&["x-db:1", "x-db-pg-rw:3"], &M_INV, &[]),
            "names `x-db` but not `x-db-mariadb`",
        );
        has(
            &c(&["x-db:1", "x-db-pg-rw:3"], &M_INV, &[]),
            "dials `x-db-pg-rw`, but the inventory gives `x-db` a MariaDB",
        );
    }

    #[test]
    fn a_cnpg_tier_missing_a_dialled_face_is_a_gap() {
        has(
            &c(&["y-db:1", "y-db-pg-r:3"], &P_INV, &["y-db-pg-ro:3"]),
            "names `y-db` but not `y-db-pg-rw`",
        );
        has(
            &c(&["y-db:1", "y-db-pg-rw:3"], &P_INV, &["y-db-pg-ro:3"]),
            "names `y-db` but not `y-db-pg-r`",
        );
        has(
            &c(&["y-db-pg-r:3", "y-db-pg-rw:3"], &P_INV, &["y-db-pg-ro:3"]),
            "does not dial the database tier `y-db`",
        );
    }

    #[test]
    fn a_cnpg_replica_face_dialled_or_left_unexcluded_is_a_gap() {
        let all = [&P_TGT[..], &["y-db-pg-ro:3"]].concat();
        has(&c(&all, &P_INV, &[]), "`y-db-pg-ro` must be excluded");
        has(&c(&P_TGT, &P_INV, &[]), "`y-db-pg-ro` must be excluded");
    }

    #[test]
    fn a_cnpg_tier_dialled_on_a_mariadb_face_is_a_gap() {
        let tgt = [&P_TGT[..], &["y-db-mariadb:2"]].concat();
        has(
            &c(&tgt, &P_INV, &["y-db-pg-ro:3"]),
            "dials `y-db-mariadb`, but the inventory gives `y-db` a CloudNativePG Cluster",
        );
    }

    #[test]
    fn a_tier_with_neither_or_both_engines_is_a_gap() {
        has(&c(&["z-db:1"], &["z-db:1"], &[]), "`z-db` has neither");
        let inv = [
            "x-db:1",
            "x-db-mariadb:2",
            "x-db-pg-r:3",
            "x-db-pg-ro:3",
            "x-db-pg-rw:3",
        ];
        has(&c(&M_TGT, &inv, &[]), "`x-db` has both");
    }

    #[test]
    fn a_partial_cnpg_inventory_is_a_gap() {
        has(
            &c(&P_TGT, &["y-db:1", "y-db-pg-r:3", "y-db-pg-rw:3"], &[]),
            "names 2 of the three CloudNativePG Services of `y-db-pg`",
        );
    }

    #[test]
    fn a_face_whose_base_is_not_a_db_tier_is_a_gap() {
        has(
            &c(&["w-pg-rw:3"], &["w-pg-rw:3"], &[]),
            "`w-pg-rw` is named as a database face of `w`",
        );
        has(
            &c(&["w-mariadb:2"], &["w-mariadb:2"], &[]),
            "`w-mariadb` is named as a database face of `w`",
        );
    }

    /// Every database tier C-18 names is named on every face of its class.
    ///
    /// Ledger 751: the list named `task-db` and not `task-db-mariadb`, so the
    /// runner's reach to one database went unmeasured while the row reported
    /// green. yaadgaar #1475: `memory-db` is a CloudNativePG tier, so the MariaDB
    /// pairing (formerly `every_confined_database_tier_is_named_with_its_mariadb`)
    /// is one of two classes, and the class comes from the inventory.
    #[test]
    fn every_confined_database_tier_is_named_on_every_face_of_its_class() {
        let r = Reference::load().expect("reference.toml parses");
        let gaps = database_tier_gaps(&r.confinement);
        assert!(gaps.is_empty(), "{}", gaps.join("\n"));
    }
}
