use base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr::signer::Signer;
use indexmap::IndexMap;
use serde_json::Value;

use super::common::{
    CliPrincipal, block_on, current_timestamp, generate_key, labelled_held, labelled_key,
    labelled_tmb, load_key_from_keystore, load_principal_from_engine, parse_or_create_store,
    parse_store, save_principal_to_engine,
};
use crate::keystore::KeyBackend;
use crate::net::Peer;
use crate::{Cli, KeyCommands, OutputFormat};

/// Run a key subcommand.
pub fn run(cli: &Cli, command: &KeyCommands) -> crate::Result<()> {
    match command {
        KeyCommands::Generate { algo, tag } => generate(cli, algo.name(), tag.as_deref()),
        KeyCommands::Add {
            identity,
            key,
            signer,
            upgrade,
        } => add(
            cli,
            identity,
            key.as_deref(),
            signer,
            &cli.authority,
            *upgrade,
        ),
        KeyCommands::Revoke {
            identity,
            key,
            signer,
        } => revoke(cli, identity, key, signer, &cli.authority),
        KeyCommands::Delete {
            identity,
            key,
            signer,
        } => delete(cli, identity, key, signer, &cli.authority),
        KeyCommands::Replace {
            identity,
            key,
            signer,
            now,
        } => replace(cli, identity, key.as_deref(), signer, *now, &cli.authority),
        KeyCommands::NakedRevoke { key, msg, peer } => naked_revoke(cli, key, msg.as_deref(), peer),
        KeyCommands::Request {
            identity,
            algo,
            tag,
            file,
        } => super::pair::request(cli, identity, algo.name(), tag.as_deref(), file.as_deref()),
        KeyCommands::Accept {
            identity,
            signer,
            file,
            window,
        } => super::pair::accept(cli, identity, signer, file, *window),
        KeyCommands::List { identity } => list(cli, identity.as_ref()),
    }
}

/// Generate a new keypair and store it in the keystore.
fn generate(cli: &Cli, algo: &str, tag: Option<&str>) -> crate::Result<()> {
    let mut keystore = super::common::open_backend(cli)?;

    let (_tmb, key) = generate_key(&mut keystore, algo, tag)?;

    match cli.format {
        OutputFormat::Json => {
            let output = serde_json::json!({
                "tmb": labelled_key(&key)?,
                "alg": algo,
                "tag": tag,
            });
            outln!("{}", serde_json::to_string_pretty(&output)?);
        },
        OutputFormat::Table => {
            outln!("Generated {algo} key");
            outln!("  tmb: {}", labelled_key(&key)?);
            if let Some(t) = tag {
                outln!("  tag: {t}");
            }
            outln!("  stored: {}", cli.keystore.display());
        },
    }

    Ok(())
}

/// Add a key to an identity.
fn add(
    cli: &Cli,
    identity: &PrincipalGenesis,
    key_tmb: Option<&str>,
    signer_tmb: &str,
    authority: &str,
    upgrade: bool,
) -> crate::Result<()> {
    let mut keystore = super::common::open_backend(cli)?;
    // Only the first commit of an identity makes a store.
    let store = if upgrade {
        parse_or_create_store(cli)?
    } else {
        parse_store(cli)?
    };
    let mut principal = load_principal_from_engine(&store, &keystore, identity)?;
    // Refused before a key is generated or anything is signed.
    if principal.pg().is_none() && !upgrade {
        return Err(crate::Error::NoGenesisCommit { upgradable: true });
    }

    // Get or generate the new key
    let (new_key_tmb, new_key) = match key_tmb {
        Some(tmb) => {
            let key = load_key_from_keystore(&keystore, tmb)?;
            (tmb.to_string(), key)
        },
        None => {
            // Generate new key (use same algorithm as signer)
            let signer_alg = keystore.public(signer_tmb)?.alg;
            let (tmb, key) = generate_key(&mut keystore, &signer_alg, None)?;
            (tmb, key)
        },
    };

    // The same principal moves up: its genesis commit carries only its
    // existing key, so its PG (the permanent identifier) is unchanged, and
    // the new key is then added by the ordinary commit.
    if principal.pg().is_none() {
        super::init::commit_genesis(&mut principal, &keystore, &[], authority)?;
    }
    apply_key_create(
        &mut principal,
        &keystore,
        &new_key_tmb,
        &new_key,
        signer_tmb,
        authority,
    )?;

    // Store updated state
    save_principal_to_engine(&store, &keystore, &principal)?;

    match cli.format {
        OutputFormat::Json => {
            let output = serde_json::json!({
                "identity": identity,
                "added_key": labelled_key(&new_key)?,
                "signed_by": labelled_tmb(&keystore, signer_tmb)?,
            });
            outln!("{}", serde_json::to_string_pretty(&output)?);
        },
        OutputFormat::Table => {
            outln!("Added key to identity");
            outln!("  identity: {identity}");
            outln!("  key: {}", labelled_key(&new_key)?);
            outln!("  signed by: {}", labelled_tmb(&keystore, signer_tmb)?);
        },
    }

    Ok(())
}

/// Revoke a key from an identity.
fn revoke(
    cli: &Cli,
    identity: &PrincipalGenesis,
    key_tmb: &str,
    signer_tmb: &str,
    authority: &str,
) -> crate::Result<()> {
    let keystore = super::common::open_backend(cli)?;
    let store = parse_store(cli)?;
    let mut principal = load_principal_from_engine(&store, &keystore, identity)?;

    apply_key_revoke(&mut principal, &keystore, key_tmb, signer_tmb, authority)?;

    // Store updated state
    save_principal_to_engine(&store, &keystore, &principal)?;

    match cli.format {
        OutputFormat::Json => {
            let output = serde_json::json!({
                "identity": identity,
                "revoked_key": labelled_held(&principal, key_tmb)?,
                "signed_by": labelled_tmb(&keystore, signer_tmb)?,
            });
            outln!("{}", serde_json::to_string_pretty(&output)?);
        },
        OutputFormat::Table => {
            outln!("Revoked key from identity");
            outln!("  identity: {identity}");
            outln!("  key: {}", labelled_held(&principal, key_tmb)?);
            outln!("  signed by: {}", labelled_tmb(&keystore, signer_tmb)?);
        },
    }

    Ok(())
}

/// Remove a key from an identity without marking it compromised.
fn delete(
    cli: &Cli,
    identity: &PrincipalGenesis,
    key_tmb: &str,
    signer_tmb: &str,
    authority: &str,
) -> crate::Result<()> {
    let keystore = super::common::open_backend(cli)?;
    let store = parse_store(cli)?;
    let mut principal = load_principal_from_engine(&store, &keystore, identity)?;

    apply_key_delete(&mut principal, &keystore, key_tmb, signer_tmb, authority)?;
    save_principal_to_engine(&store, &keystore, &principal)?;

    match cli.format {
        OutputFormat::Json => {
            let output = serde_json::json!({
                "identity": identity,
                "deleted_key": labelled_held(&principal, key_tmb)?,
                "signed_by": labelled_tmb(&keystore, signer_tmb)?,
            });
            outln!("{}", serde_json::to_string_pretty(&output)?);
        },
        OutputFormat::Table => {
            outln!("Deleted key from identity");
            outln!("  identity: {identity}");
            outln!("  key: {}", labelled_held(&principal, key_tmb)?);
            outln!("  signed by: {}", labelled_tmb(&keystore, signer_tmb)?);
        },
    }
    Ok(())
}

/// Swap the signing key for a new one in one commit.
fn replace(
    cli: &Cli,
    identity: &PrincipalGenesis,
    key_tmb: Option<&str>,
    signer_tmb: &str,
    now: Option<i64>,
    authority: &str,
) -> crate::Result<()> {
    let mut keystore = super::common::open_backend(cli)?;
    let store = parse_store(cli)?;
    let mut principal = load_principal_from_engine(&store, &keystore, identity)?;

    let (new_key_tmb, new_key) = match key_tmb {
        Some(tmb) => (tmb.to_string(), load_key_from_keystore(&keystore, tmb)?),
        None => {
            let signer_alg = keystore.public(signer_tmb)?.alg;
            generate_key(&mut keystore, &signer_alg, None)?
        },
    };

    apply_key_replace(
        &mut principal,
        &keystore,
        &new_key_tmb,
        &new_key,
        signer_tmb,
        authority,
        now,
    )?;
    save_principal_to_engine(&store, &keystore, &principal)?;

    match cli.format {
        OutputFormat::Json => {
            let output = serde_json::json!({
                "identity": identity,
                "replaced_key": labelled_tmb(&keystore, signer_tmb)?,
                "new_key": labelled_key(&new_key)?,
            });
            outln!("{}", serde_json::to_string_pretty(&output)?);
        },
        OutputFormat::Table => {
            outln!("Replaced key of identity");
            outln!("  identity: {identity}");
            outln!("  old key: {}", labelled_tmb(&keystore, signer_tmb)?);
            outln!("  new key: {}", labelled_key(&new_key)?);
        },
    }
    Ok(())
}

/// Sign a naked revoke (SPEC 6.4) with the key itself, outside any commit,
/// and send it to each `--peer`. It names no principal and mutates no chain:
/// a peer records the key as dead, and further use of it is refused.
fn naked_revoke(
    cli: &Cli,
    key_tmb: &str,
    msg: Option<&str>,
    peers: &[String],
) -> crate::Result<()> {
    let keystore = super::common::open_backend(cli)?;
    let signer = keystore.signer(key_tmb)?;
    let public = keystore.public(key_tmb)?;
    let now = current_timestamp();

    let mut pay_map: IndexMap<String, Value> = IndexMap::new();
    pay_map.insert("alg".to_string(), Value::String(signer.alg().to_string()));
    if let Some(m) = msg {
        pay_map.insert("msg".to_string(), Value::String(m.to_string()));
    }
    pay_map.insert("now".to_string(), Value::Number(now.into()));
    pay_map.insert("rvk".to_string(), Value::Number(now.into()));
    pay_map.insert("tmb".to_string(), Value::String(key_tmb.to_string()));
    pay_map.insert(
        "typ".to_string(),
        Value::String(format!(
            "{}/{}",
            cli.authority,
            cyphr::parsed_coz::typ::KEY_REVOKE
        )),
    );
    let mut pay = serde_json::to_value(&pay_map)?;
    let pay_bytes = cyphr::replay::canonical_pay(&mut pay)?;
    let (sig, _czd) = super::common::sign_pay(&signer, &pay_bytes)?;
    let envelope = serde_json::json!({
        "pay": pay,
        "sig": Base64UrlUnpadded::encode_string(&sig),
        "keys": [{
            "alg": public.alg,
            "pub": Base64UrlUnpadded::encode_string(&public.pub_key),
        }],
    });

    // An emergency revoke goes to every peer: one that is down must not
    // keep the rest from hearing it (SPEC 6.4). It fails only when peers
    // were named and none accepted, with the last peer's error.
    let mut accepted: Vec<&String> = Vec::new();
    let mut last_err = None;
    for url in peers {
        let sent = Peer::new(url, cli.peer_timeout_secs, cli.allow_cleartext)
            .map_err(crate::Error::from)
            .and_then(|peer| block_on(peer.post_revoke(&envelope))?.map_err(crate::Error::from));
        match sent {
            Ok(()) => accepted.push(url),
            Err(e) => {
                eprintln!("warning: naked revoke not accepted by {url}: {e}");
                last_err = Some(e);
            },
        }
    }
    if accepted.is_empty()
        && let Some(e) = last_err
    {
        return Err(e);
    }

    match cli.format {
        OutputFormat::Json => {
            let output = serde_json::json!({
                "revoked_key": labelled_tmb(&keystore, key_tmb)?,
                "peers": accepted,
                "revoke": envelope,
            });
            outln!("{}", serde_json::to_string_pretty(&output)?);
        },
        OutputFormat::Table => {
            outln!(
                "Signed a naked revoke of {}",
                labelled_tmb(&keystore, key_tmb)?
            );
            for url in &accepted {
                outln!("  accepted by: {url}");
            }
        },
    }
    Ok(())
}

/// The transaction a `commit_key_tx` signs: its `typ`, extra pay `fields`,
/// the key it introduces, and an explicit `now` (the clock when `None`).
struct KeyTx<'a> {
    typ: &'a str,
    fields: &'a [(&'a str, Value)],
    new_key: Option<cyphr::Key>,
    now: Option<i64>,
}

/// Commit one key transaction signed by `signer_tmb` onto `principal`:
/// the pay is built from `typ` and `fields`, verified and applied inside one
/// `CommitScope`, and finalized as one commit. `new_key` is the public half
/// a `key/create` or `key/replace` introduces.
fn commit_key_tx(
    principal: &mut CliPrincipal,
    keystore: &impl KeyBackend,
    signer_tmb: &str,
    authority: &str,
    tx: KeyTx<'_>,
) -> crate::Result<()> {
    let KeyTx {
        typ,
        fields,
        new_key,
        now,
    } = tx;
    super::init::require_genesis_commit(principal, false)?;
    let signer = keystore.signer(signer_tmb)?;
    let now = now.unwrap_or_else(current_timestamp);

    let mut pay_map: IndexMap<String, Value> = IndexMap::new();
    pay_map.insert("alg".to_string(), Value::String(signer.alg().to_string()));
    for (name, value) in fields {
        pay_map.insert((*name).to_string(), value.clone());
    }
    pay_map.insert("now".to_string(), Value::Number(now.into()));
    pay_map.insert("tmb".to_string(), Value::String(signer_tmb.to_string()));
    pay_map.insert(
        "typ".to_string(),
        Value::String(format!("{authority}/{typ}")),
    );

    let mut pay = serde_json::to_value(&pay_map)?;
    let pay_vec = cyphr::replay::canonical_pay(&mut pay)?;
    let (sig_bytes, czd) = super::common::sign_pay(&signer, &pay_vec)?;

    // The commit is closed by a key that is active after its transaction
    // (SPEC 6.2, 6.4): the signer, unless this transaction retired it, then
    // the key it introduced, then any other active key held in the keystore.
    let mut candidates = vec![signer_tmb.to_string()];
    candidates.extend(new_key.iter().map(|k| k.tmb().to_b64()));
    candidates.extend(principal.active_keys().map(|k| k.tmb().to_b64()));

    let mut scope = principal.begin_commit();
    scope.verify_and_apply(&pay_vec, &sig_bytes, czd, new_key)?;
    // The core refuses to prepare a commit for a signer that is not active
    // after the transaction (`UnknownKey`, `KeyRevoked`), so it, not this
    // command, judges each candidate; any other refusal is the commit's own.
    let mut finalizer = None;
    for tmb in &candidates {
        // A key this keystore does not hold cannot close the commit; any
        // other keystore failure is the command's own.
        let candidate = match keystore.signer(tmb) {
            Ok(s) => s,
            Err(cyphr_keystore::Error::NotFound(_)) => continue,
            Err(e) => return Err(e.into()),
        };
        match block_on(scope.prepare_commit(&candidate, now, authority))? {
            Ok(_) => {
                finalizer = Some(candidate);
                break;
            },
            Err(cyphr::Error::UnknownKey | cyphr::Error::KeyRevoked) => {},
            Err(e) => return Err(e.into()),
        }
    }
    let finalizer = finalizer.ok_or_else(|| {
        crate::Error::InvalidArgument(
            "no other active key held here can close this commit, and a key that this commit \
             retires signs nothing after it; a last key ends with a naked revoke: use `key \
             naked-revoke`"
                .into(),
        )
    })?;
    block_on(scope.finalize_with_signer(&finalizer, now, authority))??;
    Ok(())
}

/// Commit one `key/create` of `new_key` (thumbprint `new_key_tmb`), signed
/// by `signer_tmb`, onto `principal`.
pub(crate) fn apply_key_create(
    principal: &mut CliPrincipal,
    keystore: &impl KeyBackend,
    new_key_tmb: &str,
    new_key: &cyphr::Key,
    signer_tmb: &str,
    authority: &str,
) -> crate::Result<()> {
    commit_key_tx(
        principal,
        keystore,
        signer_tmb,
        authority,
        KeyTx {
            typ: cyphr::parsed_coz::typ::KEY_CREATE,
            fields: &[("id", Value::String(new_key_tmb.to_string()))],
            new_key: Some(new_key.clone()),
            now: None,
        },
    )
}

/// Commit one `key/delete` (SPEC 6.2) of `key_tmb`, signed by `signer_tmb`,
/// onto `principal`.
pub(crate) fn apply_key_delete(
    principal: &mut CliPrincipal,
    keystore: &impl KeyBackend,
    key_tmb: &str,
    signer_tmb: &str,
    authority: &str,
) -> crate::Result<()> {
    commit_key_tx(
        principal,
        keystore,
        signer_tmb,
        authority,
        KeyTx {
            typ: cyphr::parsed_coz::typ::KEY_DELETE,
            fields: &[("id", Value::String(key_tmb.to_string()))],
            new_key: None,
            now: None,
        },
    )
}

/// Commit one `key/replace` (SPEC 6.3): `signer_tmb` is swapped for
/// `new_key` (thumbprint `new_key_tmb`) atomically.
pub(crate) fn apply_key_replace(
    principal: &mut CliPrincipal,
    keystore: &impl KeyBackend,
    new_key_tmb: &str,
    new_key: &cyphr::Key,
    signer_tmb: &str,
    authority: &str,
    now: Option<i64>,
) -> crate::Result<()> {
    commit_key_tx(
        principal,
        keystore,
        signer_tmb,
        authority,
        KeyTx {
            typ: cyphr::parsed_coz::typ::KEY_REPLACE,
            fields: &[("id", Value::String(new_key_tmb.to_string()))],
            new_key: Some(new_key.clone()),
            now,
        },
    )
}

/// Commit one self-`key/revoke` of `signer_tmb` onto `principal`: the
/// standard revoke of SPEC 6.4, signed by the key itself inside a commit.
pub(crate) fn apply_key_revoke(
    principal: &mut CliPrincipal,
    keystore: &impl KeyBackend,
    key_tmb: &str,
    signer_tmb: &str,
    authority: &str,
) -> crate::Result<()> {
    // A commit-carried revoke is self-signed: the key being revoked must be
    // the signer. Revoking a key you do not hold is the naked revoke's
    // job (`key naked-revoke`), which the key's own holder signs.
    if key_tmb != signer_tmb {
        return Err(crate::Error::InvalidArgument(
            "key revoke is signed by the key itself: --key must equal --signer (to remove another \
             key use `key delete`)"
                .into(),
        ));
    }
    // `id` MUST be absent for a self-revoke; its presence is rejected at
    // parse time.
    let rvk = Value::Number(current_timestamp().into());
    commit_key_tx(
        principal,
        keystore,
        signer_tmb,
        authority,
        KeyTx {
            typ: cyphr::parsed_coz::typ::KEY_REVOKE,
            fields: &[("rvk", rvk)],
            new_key: None,
            now: None,
        },
    )
}

/// List keys - from keystore if identity is None, from identity if provided.
fn list(cli: &Cli, identity: Option<&PrincipalGenesis>) -> crate::Result<()> {
    match identity {
        None => list_keystore(cli),
        Some(pr) => list_identity(cli, pr),
    }
}

/// List all keys in the keystore.
fn list_keystore(cli: &Cli) -> crate::Result<()> {
    let keystore = super::common::open_backend(cli)?;
    let keys = keystore.list()?;

    if keys.is_empty() {
        match cli.format {
            OutputFormat::Json => outln!("[]"),
            OutputFormat::Table => outln!("No keys in keystore"),
        }
        return Ok(());
    }

    match cli.format {
        OutputFormat::Json => {
            let keys: Vec<serde_json::Value> = keys
                .iter()
                .map(|key| {
                    Ok(serde_json::json!({
                        "tmb": labelled_tmb(&keystore, &key.tmb)?,
                        "alg": key.alg,
                        "tag": key.tag,
                        "custody": crate::keystore::SOFTWARE_CUSTODY,
                    }))
                })
                .collect::<crate::Result<_>>()?;
            outln!("{}", serde_json::to_string_pretty(&keys)?);
        },
        OutputFormat::Table => {
            outln!("Keys in keystore:");
            for key in keys {
                let tag_str = key.tag.as_deref().unwrap_or("-");
                outln!(
                    "  {} ({}) [{}] {}",
                    labelled_tmb(&keystore, &key.tmb)?,
                    key.alg,
                    tag_str,
                    crate::keystore::SOFTWARE_CUSTODY
                );
            }
        },
    }

    Ok(())
}

/// List keys for an identity.
fn list_identity(cli: &Cli, identity: &PrincipalGenesis) -> crate::Result<()> {
    let keystore = super::common::open_backend(cli)?;
    let store = parse_store(cli)?;
    let principal = load_principal_from_engine(&store, &keystore, identity)?;

    let active: Vec<_> = principal.active_keys().collect();

    match cli.format {
        OutputFormat::Json => {
            let keys: Vec<serde_json::Value> = active
                .iter()
                .map(|k| {
                    Ok(serde_json::json!({
                        "tmb": labelled_key(k)?,
                        "alg": k.alg(),
                        "tag": k.tag(),
                    }))
                })
                .collect::<crate::Result<_>>()?;
            let output = serde_json::json!({
                "identity": identity,
                "active_keys": keys,
            });
            outln!("{}", serde_json::to_string_pretty(&output)?);
        },
        OutputFormat::Table => {
            outln!("Active keys for {identity}:");
            for key in active {
                let tag_str = key.tag().unwrap_or("-");
                outln!("  {} ({}) [{}]", labelled_key(key)?, key.alg(), tag_str);
            }
        },
    }

    Ok(())
}
