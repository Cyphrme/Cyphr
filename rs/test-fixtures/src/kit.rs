//! Helpers the integration tests share, so no test file carries its own
//! copy of a key wrapper, a clock, or a pool path.
//!
//! Test-only conveniences: they panic on a missing pool or key rather than
//! return errors, since a test that cannot set up has nothing to report.

use std::path::PathBuf;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::signer::SoftwareSigner;
use serde_json::{Value, json};

use crate::pool::NumberedKeys;
use crate::{GoldenKey, Pool, PoolKey};

/// Path to the committed key pool, `tests/keys/pool.toml` at the repo root.
#[must_use]
fn pool_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/keys/pool.toml")
}

impl Pool {
    /// The committed key pool, with its numbered keys.
    ///
    /// # Panics
    ///
    /// If the pool file is missing or malformed.
    #[must_use]
    pub fn load_default() -> Self {
        Self::load(&pool_path()).expect("the committed pool.toml loads")
    }
}

/// A signing key with its raw halves and thumbprint.
#[derive(Clone)]
pub struct Kp {
    /// Algorithm name (`Ed25519`, `ES256`, ...).
    pub alg: String,
    /// Raw public key.
    pub pubb: Vec<u8>,
    /// Raw private key; empty for a public-only pool key. Read through
    /// [`Kp::prv`], which names a public-only key instead of signing with
    /// nothing.
    prv: Vec<u8>,
    /// Thumbprint of `alg` and `pubb`.
    pub tmb: coz::Thumbprint,
}

impl Kp {
    /// The pool key `name`.
    ///
    /// # Panics
    ///
    /// If the pool has no such key or the key does not decode.
    #[must_use]
    pub fn pool(name: &str) -> Self {
        Self::of(&Pool::load_default(), name)
    }

    /// The key `name` of an already-loaded `pool`.
    ///
    /// # Panics
    ///
    /// If the pool has no such key or the key does not decode.
    #[must_use]
    pub fn of(pool: &Pool, name: &str) -> Self {
        Self::from_pool_key(
            pool.get(name)
                .unwrap_or_else(|| panic!("pool key {name} missing")),
        )
    }

    /// Numbered key `#n` of `keys`.
    ///
    /// # Panics
    ///
    /// If the key cannot be derived.
    #[must_use]
    pub fn numbered(keys: &NumberedKeys, n: u32) -> Self {
        Self::from_pool_key(&keys.key(n).expect("numbered key derives"))
    }

    /// A pool key's raw halves (an absent private half reads as empty).
    ///
    /// # Panics
    ///
    /// If a half is not base64url or the thumbprint cannot be computed.
    #[must_use]
    fn from_pool_key(pk: &PoolKey) -> Self {
        Self {
            alg: pk.alg.clone(),
            pubb: Base64UrlUnpadded::decode_vec(&pk.pub_key).expect("pub b64"),
            prv: pk
                .prv
                .as_deref()
                .map(|p| Base64UrlUnpadded::decode_vec(p).expect("prv b64"))
                .unwrap_or_default(),
            tmb: pk.compute_tmb().expect("tmb"),
        }
    }

    /// A fresh Ed25519 key, not in the pool.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_pair(&coz::Alg::Ed25519.generate_keypair())
    }

    /// A fresh key of `alg`, not in the pool.
    #[must_use]
    pub fn generate_alg(alg: coz::Alg) -> Self {
        Self::from_pair(&alg.generate_keypair())
    }

    /// The key of `alg` whose private half is `prv`: its public half and
    /// thumbprint derived.
    ///
    /// # Panics
    ///
    /// If `prv` is no private key of `alg`.
    #[must_use]
    pub fn from_private(alg: coz::Alg, prv: Vec<u8>) -> Self {
        let pubb = alg.derive_public_key(&prv).expect("derive");
        let tmb = alg.compute_thumbprint(&pubb).expect("thumbprint");
        Self {
            alg: alg.name().to_string(),
            pubb,
            prv,
            tmb,
        }
    }

    fn from_pair(kp: &coz::KeyPair) -> Self {
        Self {
            alg: kp.alg.name().to_string(),
            pubb: kp.pub_bytes.clone(),
            prv: kp.prv_bytes.clone(),
            tmb: kp
                .alg
                .compute_thumbprint(&kp.pub_bytes)
                .expect("thumbprint"),
        }
    }

    /// This key as a [`cyphr::Key`].
    ///
    /// # Panics
    ///
    /// If the thumbprint does not bind the key (never, for these keys).
    #[must_use]
    pub fn key(&self) -> cyphr::Key {
        cyphr::Key::new(self.alg.clone(), self.tmb.clone(), self.pubb.clone())
            .expect("key binds its tmb")
    }

    /// A software signer over this key.
    ///
    /// # Panics
    ///
    /// If the key is public-only: a signer whose every signature fails
    /// would let a test that expects a refusal pass for the wrong reason.
    #[must_use]
    pub fn signer(&self) -> SoftwareSigner {
        SoftwareSigner::new(&self.alg, self.prv(), &self.pubb, &self.tmb)
    }

    /// Sign `pay_json` as this key does: the signature and the pay's `cad`,
    /// as the range-checked coz signer gives them. For tests that sign a pay of their
    /// own making.
    ///
    /// # Panics
    ///
    /// If the key is public-only, or the pay is not a signable JSON object.
    #[must_use]
    pub fn sign_bytes(&self, pay_json: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (sig, cad) =
            crate::sign::sign_unchecked(&self.alg, self.prv(), pay_json).expect("sign");
        (sig, cad.as_ref().to_vec())
    }

    /// The raw private half.
    ///
    /// # Panics
    ///
    /// If the key is public-only, naming it by thumbprint.
    #[must_use]
    pub fn prv(&self) -> &[u8] {
        assert!(
            !self.prv.is_empty(),
            "key {} ({}) is public-only: it has no private half to sign with",
            self.tmb.to_b64(),
            self.alg
        );
        &self.prv
    }

    /// The implicit-genesis principal this key roots: its id is the
    /// thumbprint, labelled by the key algorithm's hash.
    ///
    /// # Panics
    ///
    /// If `alg` is not a coz algorithm or the label does not parse.
    #[must_use]
    pub fn pg(&self) -> cyphr::PrincipalGenesis {
        let hash = coz::Alg::from_str(&self.alg)
            .unwrap_or_else(|| panic!("unknown algorithm {}", self.alg))
            .hash_alg();
        format!("{hash}:{}", self.tmb.to_b64())
            .parse()
            .expect("labelled genesis id")
    }
}

/// A resync proof of possession (SPEC 13) by `signer` at `now` over the PR
/// `id`: the `{pay, sig}` wire object.
///
/// # Panics
///
/// If `signer` cannot sign.
#[must_use]
pub fn pop_over(signer: &Kp, id: &str, now: i64) -> Value {
    let pay = serde_json::to_vec(&json!({
        "alg": signer.alg, "id": id, "now": now,
        "tmb": signer.tmb.to_b64(), "typ": "cyphr.me/cyphr/resync/create"
    }))
    .expect("pay");
    let (sig, _) = crate::sign::sign_unchecked(&signer.alg, signer.prv(), &pay).expect("sign");
    json!({
        "pay": serde_json::from_slice::<Value>(&pay).expect("pay json"),
        "sig": b64(&sig),
    })
}

/// Base64url (unpadded) of `bytes`.
#[must_use]
pub fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// The wall clock in whole seconds since the epoch.
///
/// # Panics
///
/// If the clock reads before the epoch.
#[must_use]
pub fn wall_clock() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after the epoch")
            .as_secs(),
    )
    .expect("seconds fit i64")
}

/// Drive `f` to completion on a fresh current-thread runtime.
///
/// # Panics
///
/// If the runtime cannot be built.
pub fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(f)
}

/// A golden fixture's key (typed) as a [`cyphr::Key`].
///
/// # Panics
///
/// If a field is not base64url or the thumbprint does not bind the key.
#[must_use]
pub fn golden_key(gk: &GoldenKey) -> cyphr::Key {
    cyphr::Key::new(
        gk.alg.clone(),
        coz::Thumbprint::from_bytes(Base64UrlUnpadded::decode_vec(&gk.tmb).expect("tmb b64")),
        Base64UrlUnpadded::decode_vec(&gk.pub_key).expect("pub b64"),
    )
    .expect("key binds its tmb")
}

/// A golden fixture's key (raw JSON, `{alg, pub, tmb}`) as a [`cyphr::Key`].
///
/// # Panics
///
/// If the JSON is not a golden key.
#[must_use]
pub fn golden_key_json(gk: &Value) -> cyphr::Key {
    golden_key(&serde_json::from_value(gk.clone()).expect("a golden key object"))
}
