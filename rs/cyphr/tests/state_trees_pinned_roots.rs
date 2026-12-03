//! Named regression: the roots of one to 256 items are the ones the
//! positional tree gave.
//!
//! Moved from `arity_roots_up_to_256_items_are_pinned`, an in-source test
//! of the tree builders ST deletes. The pins are golden values captured
//! before the node cap was lifted (AR1) and are not to be regenerated:
//! they say what "no root changes up to 256 items" means. The only change
//! is the subject, which is now the owner type.

mod state_trees_support;

use cyphr::eml::MemoryStorage;
use cyphr::nonce::NonceLevel;
use cyphr::{Component, HashAlg, StateTrees};
use futures::executor::block_on;

const PIN_KT_1: &str = "0000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PIN_KT_256: &str = "b105a52d7742b86414e74bab99137409d59ee4e61ab2369cfd4d36ffc2d56826";
const PIN_KT_MIXED_256: &str = "245553cd5fc13b6acf13dbbec6abb8eb5c42232f49bb402cbcfb6fd98cb3a674";
const PIN_AT_256: &str = "1a68338dc3ff6d47d1d03456025a0bc836d51f57d3196b95851e0b5a35afe307";
const PIN_KT_256_TWO_ALGS: &str = "13ee9c71c1db9594ebbb08461a071adc76ffc2483c2ee26406fe35b4e14ae1b0f0f1c73339c0967c8be70daec5ceacd1bf19463a558446a9b3b30609b0a3b9fe";
const PIN_FP_KT_KEYS: u64 = 4_641_058_611_099_592_328;
const PIN_FP_KT_MIXED: u64 = 10_905_821_410_972_046_323;
const PIN_FP_AT: u64 = 14_728_611_661_474_525_612;

/// Distinct 32-byte thumbprints, `n` of them, differing in the first two
/// bytes so lexical order is index order.
fn tmb(i: usize) -> Vec<u8> {
    let mut v = vec![0xAA; 32];
    v[..2].copy_from_slice(&(i as u16).to_be_bytes());
    v
}

/// 32-byte nonce values, distinct per index.
fn nonce(i: usize) -> Vec<u8> {
    let mut v = vec![0xEE; 32];
    v[..2].copy_from_slice(&(i as u16).to_be_bytes());
    v
}

/// FNV-1a over the concatenation of `parts`: a dependency-free,
/// version-stable fingerprint, so one pinned value covers a root at many
/// counts.
fn fingerprint(parts: &[Vec<u8>]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in parts.iter().flatten() {
        h = (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Counts the golden pins sample: every count to 20, every ninth, and the
/// whole approach to the 256 boundary.
fn pinned_counts() -> impl Iterator<Item = usize> {
    (1..=256usize).filter(|n| *n <= 20 || n % 9 == 0 || *n >= 250)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const SHA256: HashAlg = HashAlg::Sha256;

/// The root of `component` under `alg` at each pinned count, growing one
/// item at a time: a root does not depend on the order its items arrived
/// in, so growing is the same as building each size afresh.
async fn roots_at_pinned_counts(
    algs: &[HashAlg],
    component: Component,
    alg: HashAlg,
    start: usize,
    mut grow: impl AsyncFnMut(&mut StateTrees, &mut MemoryStorage, usize),
) -> Vec<Vec<u8>> {
    let mut store = MemoryStorage::new();
    let mut trees = StateTrees::open(&mut store, algs).await.expect("open");
    let mut roots = Vec::new();
    for n in 1..=256usize {
        grow(&mut trees, &mut store, n).await;
        state_trees_support::write(&mut trees, &mut store).await;
        if n >= start && pinned_counts().any(|p| p == n) {
            roots.push(trees.root(component, alg).expect("a root"));
        }
    }
    roots
}

/// Claim: for KT of n keys, KT of one key and n-1 nonces, and AT of one
/// key's KR and n-1 nonces, at every pinned count to 256, and for a KT of
/// 256 keys under two families, the roots read from the owner type are the
/// ones captured from the positional tree.
///
/// Turns red if: a root at or below 256 items changes (a re-leveled fold, a
/// changed leaf order, a prefixed fold applied below the boundary, a
/// conversion between families). Named regression, integration level over
/// the owner type; the property form is `state_trees_differential.rs`.
#[test]
fn arity_roots_up_to_256_items_are_pinned() {
    block_on(async {
        let algs = [SHA256];
        let kt_keys = roots_at_pinned_counts(&algs, Component::Key, SHA256, 1, async |t, s, n| {
            t.add_key(s, &tmb(n - 1), SHA256).await.expect("add key");
        })
        .await;
        let kt_mixed = roots_at_pinned_counts(&algs, Component::Key, SHA256, 1, async |t, s, n| {
            if n == 1 {
                t.add_key(s, &tmb(0), SHA256).await.expect("add key");
            } else {
                t.add_nonce(s, NonceLevel::Kt, &nonce(n - 2), SHA256)
                    .await
                    .expect("add nonce");
            }
        })
        .await;
        let at = roots_at_pinned_counts(&algs, Component::Auth, SHA256, 1, async |t, s, n| {
            if n == 1 {
                t.add_key(s, &[0xAA; 32], SHA256).await.expect("add key");
            } else {
                t.add_nonce(s, NonceLevel::At, &nonce(n - 2), SHA256)
                    .await
                    .expect("add nonce");
            }
        })
        .await;
        assert_eq!(hex(&kt_keys[0]), PIN_KT_1);
        assert_eq!(hex(kt_keys.last().expect("a root")), PIN_KT_256);
        assert_eq!(hex(kt_mixed.last().expect("a root")), PIN_KT_MIXED_256);
        assert_eq!(hex(at.last().expect("a root")), PIN_AT_256);
        assert_eq!(fingerprint(&kt_keys), PIN_FP_KT_KEYS, "KT keys");
        assert_eq!(fingerprint(&kt_mixed), PIN_FP_KT_MIXED, "KT mixed");
        assert_eq!(fingerprint(&at), PIN_FP_AT, "AT nonces");

        let two = [SHA256, HashAlg::Sha512];
        let kt_two = roots_at_pinned_counts(
            &two,
            Component::Key,
            HashAlg::Sha512,
            256,
            async |t, s, n| {
                t.add_key(s, &tmb(n - 1), SHA256).await.expect("add key");
            },
        )
        .await;
        assert_eq!(hex(&kt_two[0]), PIN_KT_256_TWO_ALGS);
    });
}
