//! Forged fork evidence against an honest, unforked chain is refused.
//!
//! A side of a `principal-fork` item must itself form a commit at the
//! item's height. A bundle of data actions and no transactions forms none:
//! replaying it leaves the principal's last commit the parent's, and that
//! commit must not be read as the side's own.

mod common;

use common::*;
use cyphr::replay::CommitWire;
use cyphr_net::PatchEntry;
use cyphr_net::evidence::{verify_fork_items, verify_principal_fork};
use serde_json::{Value, json};

const T: i64 = 1_700_000_100;

struct Line {
    entries: Vec<Vec<String>>,
    prs: Vec<String>,
    ids: Vec<String>,
}

async fn line(chain: &mut Chain<'_>, keys: &[&Kp]) -> Line {
    let snap = |c: &Chain<'_>| {
        (
            c.principal.pr_tagged().expect("pr"),
            c.principal
                .commits()
                .last()
                .expect("a commit")
                .tr()
                .0
                .tagged_first()
                .expect("id")
                .to_string(),
        )
    };
    let (pr, id) = snap(chain);
    let mut l = Line {
        entries: vec![chain.genesis_commit.clone()],
        prs: vec![pr],
        ids: vec![id],
    };
    for (i, k) in keys.iter().enumerate() {
        let blobs = chain.commit(k, T + i as i64).await;
        let (pr, id) = snap(chain);
        l.entries.push(blobs);
        l.prs.push(pr);
        l.ids.push(id);
    }
    l
}

fn patch_entries(l: &Line) -> Vec<PatchEntry> {
    l.entries
        .iter()
        .enumerate()
        .map(|(i, blobs)| PatchEntry {
            sequence: i as u64,
            bundle: Ok(
                serde_json::from_value::<CommitWire>(entry_bundle(i, blobs)).expect("bundle")
            ),
        })
        .collect()
}

/// An ordinary data action signed by the genesis key, as an action-only
/// bundle at `height`: actions, no transactions, no keys.
async fn action_only(g: &Kp, height: usize) -> Value {
    let mut scratch = Chain::new(g).await;
    let blob = scratch.action("cyphr.me/test/note", T + 50).await;
    entry_bundle(height, &[blob])
}

fn item(pg: &str, height: usize, pre: &str, a: Value, b: Value) -> Value {
    json!({ "kind": "principal-fork", "pg": pg, "height": height, "pre": pre, "a": a, "b": b })
}

async fn base(g: &Kp) -> cyphr::Principal<cyphr::eml::MemoryStorage> {
    cyphr::Principal::implicit(g.key().with_first_seen(1_700_000_000))
        .await
        .expect("genesis")
}

/// An honest chain of commits 0..=2 refuses an item whose side `a` is an
/// action-only bundle and whose side `b` is its real commit, at each
/// height 1 and 2, through both the single-item and the set verifier.
///
/// Turns red if a side that forms no commit is read as the parent's last
/// commit, so two different bundles compare as two different commits.
#[tokio::test]
async fn action_only_side_is_not_fork_evidence() {
    let g = Kp::generate();
    let (k1, k2) = (Kp::generate(), Kp::generate());
    let mut chain = Chain::new(&g).await;
    let honest = line(&mut chain, &[&k1, &k2]).await;
    let pg = format!("SHA-512:{}", g.tmb.to_b64());
    let id: cyphr::PrincipalGenesis = pg.parse().expect("labelled id");
    let entries = patch_entries(&honest);
    let chain_ids: Vec<Option<cyphr::state::TaggedDigest>> = honest
        .ids
        .iter()
        .map(|id| Some(id.parse().expect("a commit id")))
        .collect();

    for h in [1usize, 2] {
        let forged = item(
            &pg,
            h,
            &honest.prs[h - 1],
            action_only(&g, h).await,
            entry_bundle(h, &honest.entries[h]),
        );
        let single = verify_principal_fork(&forged, &id, base(&g).await, &entries).await;
        assert!(
            single.is_err(),
            "height {h}: action-only side accepted as fork evidence: {single:?}"
        );

        let set = verify_fork_items(&[&forged], &id, &base(&g).await, &entries, &chain_ids).await;
        assert!(
            set.forks.is_empty(),
            "height {h}: set verifier reports a fork: {:?}",
            set.forks
        );
        assert_eq!(
            set.rejected.len(),
            1,
            "height {h}: item refused exactly once"
        );
    }
}

/// The extension path applies each side of an off-chain item to the rival
/// branch tip; a side that forms no commit is no extension, whatever the
/// parent's last commit is.
///
/// Turns red if the extension path takes `commits().last()` of an
/// action-only replay as the side's own commit, filing the rival's first
/// commit as an extension of itself.
#[tokio::test]
async fn action_only_side_is_not_an_extension() {
    let g = Kp::generate();
    let keys: Vec<Kp> = (0..4).map(|_| Kp::generate()).collect();
    let mut canon = Chain::new(&g).await;
    let honest = line(&mut canon, &[&keys[0], &keys[1]]).await;
    let mut rival_chain = Chain::new(&g).await;
    let rival = line(&mut rival_chain, &[&keys[2], &keys[3]]).await;
    let pg = format!("SHA-512:{}", g.tmb.to_b64());
    let id: cyphr::PrincipalGenesis = pg.parse().expect("labelled id");
    let entries = patch_entries(&honest);
    let chain_ids: Vec<Option<cyphr::state::TaggedDigest>> = honest
        .ids
        .iter()
        .map(|id| Some(id.parse().expect("a commit id")))
        .collect();

    let fork = item(
        &pg,
        1,
        &honest.prs[0],
        entry_bundle(1, &honest.entries[1]),
        entry_bundle(1, &rival.entries[1]),
    );
    let bogus = item(
        &pg,
        2,
        &rival.prs[1],
        action_only(&g, 2).await,
        action_only(&g, 2).await,
    );
    let set = verify_fork_items(&[&fork, &bogus], &id, &base(&g).await, &entries, &chain_ids).await;
    assert_eq!(set.forks.len(), 1, "the honest fork at 1 is still proved");
    assert!(
        set.extensions.is_empty(),
        "action-only sides filed as extensions: {:?}",
        set.extensions.iter().map(|e| &e.id).collect::<Vec<_>>()
    );
    assert_eq!(
        set.rejected.len(),
        1,
        "the bogus item is refused: {:?}",
        set.rejected
    );
}

/// Two commits on one prefix, at the height just past the holder's chain
/// (the holder holds neither). The rival bundle the set hands back is the
/// one whose commit the verifier names as the rival's id; the item is
/// either refused or the bundle, id and Principal Root all come from one
/// side. A fork is two commits on one `pre` whichever the holder holds, so
/// the item is evidence; what must not happen is a branch commit recorded
/// with one side's id and the other side's bundle.
///
/// Turns red if the rival bundle is chosen by "is side a the holder's
/// commit" while the rival id is chosen by "first commit that is not the
/// holder's": with no commit of the holder's at the height they disagree.
#[tokio::test]
async fn rival_bundle_and_id_come_from_one_side() {
    let g = Kp::generate();
    let (k1, k2, ka, kb) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let mut chain = Chain::new(&g).await;
    let honest = line(&mut chain, &[&k1, &k2]).await;
    let mut twin = Chain {
        genesis: &g,
        principal: chain.principal.fork().await.expect("fork"),
        genesis_commit: chain.genesis_commit.clone(),
    };
    let side_a = chain.commit(&ka, T + 10).await;
    let side_b = twin.commit(&kb, T + 11).await;
    let id_of = |c: &Chain<'_>| {
        c.principal
            .commits()
            .last()
            .expect("a commit")
            .tr()
            .0
            .tagged_first()
            .expect("id")
            .to_string()
    };
    let (id_a, id_b) = (id_of(&chain), id_of(&twin));
    assert_ne!(id_a, id_b, "setup: two different commits");

    let pg = format!("SHA-512:{}", g.tmb.to_b64());
    let id: cyphr::PrincipalGenesis = pg.parse().expect("labelled id");
    let entries = patch_entries(&honest);
    let chain_ids: Vec<Option<cyphr::state::TaggedDigest>> = honest
        .ids
        .iter()
        .map(|id| Some(id.parse().expect("a commit id")))
        .collect();
    let (a, b) = (entry_bundle(3, &side_a), entry_bundle(3, &side_b));
    let forked = item(&pg, 3, &honest.prs[2], a.clone(), b.clone());
    let set = verify_fork_items(&[&forked], &id, &base(&g).await, &entries, &chain_ids).await;
    assert_eq!(set.forks.len(), 1, "the item is genuine fork evidence");
    for (proof, rival) in &set.forks {
        // The id the verifier names as the rival's: the first commit that
        // is not the holder's, which at this height is every commit.
        let named = proof
            .commits
            .iter()
            .find(|c| !chain_ids.contains(&Some((*c).clone())))
            .expect("a rival id");
        let side = if named.to_string() == id_a { &a } else { &b };
        let want = serde_json::from_value::<CommitWire>(side.clone()).expect("bundle");
        assert_eq!(
            *rival, want,
            "the rival is named {named} (a is {id_a}, b is {id_b}) but its bundle is the other \
             side's"
        );
    }
}
