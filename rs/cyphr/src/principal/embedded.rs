//! The verifier's embedded-principal view of a principal (SPEC be0663f
//! §10.3, §10.7); the rules are in [`crate::embedded`].

use super::Principal;
use crate::embedded::{EmbedReport, TipSource, Tracking};
use crate::error::{Error, Result};
use crate::nonce::NonceLevel;
use crate::state::TaggedDigest;

impl<S: eml::Storage> Principal<S> {
    /// Reveal the KT digest `member` (tagged `ALG:digest`) as an embedded
    /// principal, its PG or a PR it held, tracked by `tracking`. The digest
    /// need not be in KT yet: it authorizes only while it is.
    ///
    /// # Errors
    ///
    /// `MalformedPayload` if `member` is not a tagged digest;
    /// `StateMismatch` if a pinned tip is not a state of `member`.
    pub fn reveal_embedded(&mut self, member: &str, tracking: Tracking) -> Result<()> {
        let id: TaggedDigest = member.parse().map_err(|_| Error::MalformedPayload)?;
        self.state.core_mut().embedded.reveal(id, tracking)
    }

    /// Reveal every Key Tree digest as an embedded principal to follow
    /// (SPEC 10.7), whatever it was revealed as: the digests no one has
    /// told from nonces stay harmless, as an unfollowed digest authorizes
    /// nothing. Lists them with [`kt_digests`](crate::PrincipalState::kt_digests).
    pub fn follow_every_kt_digest(&mut self) {
        self.state.follow_every_kt_digest();
    }

    /// Ask `source` for the tip of every followed embedding in KT, and
    /// report how every KT digest stands. Pinned and opaque digests are
    /// not retrieved. The commits already held are not judged again.
    ///
    /// Each tip fetched is refreshed in turn, its own members too, down to
    /// [`MAX_EMBED_DEPTH`](crate::MAX_EMBED_DEPTH) and across at most
    /// [`DEFAULT_RETRIEVALS`](crate::DEFAULT_RETRIEVALS) retrievals.
    pub async fn follow_embedded<T: TipSource>(&mut self, source: &mut T) -> Vec<EmbedReport> {
        self.follow_embedded_within(source, crate::DEFAULT_RETRIEVALS)
            .await
    }

    /// [`follow_embedded`](Self::follow_embedded) spending at most
    /// `retrievals` calls of `source`, once per member: the members the
    /// budget does not reach are [`Unavailable`](crate::EmbedStatus), which
    /// authorizes nothing.
    pub async fn follow_embedded_within<T: TipSource>(
        &mut self,
        source: &mut T,
        retrievals: usize,
    ) -> Vec<EmbedReport> {
        let root = self.held_prs.iter().next().cloned();
        let kt: Vec<_> = self
            .nonces
            .at_level(NonceLevel::Kt)
            .into_iter()
            .filter_map(|(bytes, alg)| {
                TaggedDigest::new(alg, bytes.to_vec())
                    .ok()
                    .map(|t| (bytes.to_vec(), t))
            })
            .collect();
        self.state
            .embedded_mut()
            .follow(&kt, root.as_ref(), source, retrievals)
            .await
    }
}
