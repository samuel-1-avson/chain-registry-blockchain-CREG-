//! Restores this validator's recorded PBFT votes when the node starts.

use anyhow::{Context, Result};
use consensus::pbft::PbftEngine;

use crate::chain_store::ChainStore;
use crate::config::NodeConfig;
use crate::validator_set_history::{recovered_vote_authority_at, superseded_vote_authority_at};

/// Check every value and vote in the signing journal against the canonical
/// chain and the certified validator history, and put those for the next height
/// back into `engine`. Any contradiction is an error: a validator that cannot
/// account for its own votes must not start.
///
/// A certified transition can take effect at the next height after votes were
/// recorded there under the set that it replaced. The running node dropped
/// those rounds when it recorded the transition, and a node that stopped
/// before the next block drops them here. A COMMIT is never dropped: no
/// transition is recorded over one.
pub fn restore_recorded_votes(
    engine: &mut PbftEngine,
    chain: &ChainStore,
    config: &NodeConfig,
) -> Result<()> {
    let tip = chain.tip_height()?;
    let tip_hash = chain.tip_hash()?;
    let next_height = tip.saturating_add(1);
    let journal = chain.pbft_safety_journal()?;
    let decided_block = |height: u64| -> Result<Option<common::Block>> {
        if height > tip {
            return Ok(None);
        }
        chain
            .get_block_by_height(height)?
            .context("the height of a recovered PBFT vote is absent from the canonical chain")
            .map(Some)
    };
    let authority_at = |height: u64, decided: Option<&common::Block>| {
        recovered_vote_authority_at(
            &config.data_dir,
            height,
            decided.map(|block| block.header.validator_set_hash.as_str()),
            &config.validator_set,
        )
        .map_err(anyhow::Error::msg)
    };
    // Asked for only when the current set does not explain a recorded vote.
    let superseded_set_at = |height: u64| {
        if height != next_height {
            return Ok(None);
        }
        superseded_vote_authority_at(&config.data_dir, height, &config.validator_set)
            .map_err(anyhow::Error::msg)
    };

    for (block, certificate) in journal.recovered_prepared()? {
        let height = block.header.height;
        let decided = decided_block(height)?;
        // `None` only for a decided height before the configured checkpoint;
        // the canonical block still has to match below.
        let mut authority = authority_at(height, decided.as_ref())?;
        let named_set = |set: &common::ValidatorSet| {
            common::canonical_validator_set_hash(set)
                .eq_ignore_ascii_case(&block.header.validator_set_hash)
        };
        let mut is_superseded = false;
        if !authority.as_ref().is_some_and(named_set) {
            if let Some(set) = superseded_set_at(height)?.filter(named_set) {
                authority = Some(set);
                is_superseded = true;
            }
        }
        let authority: Option<consensus::ValidatorSet> = authority.map(Into::into);
        let next_view = certificate
            .prepared_view
            .checked_add(1)
            .context("recovered prepared view has no successor")?;
        let vote_context = common::ViewChangeVote {
            height,
            prev_hash: block.header.prev_hash.clone(),
            new_view: next_view,
            validator_id: config.node_id.clone(),
            prepared: None,
            signature: String::new(),
        };
        if let Some(authority) = &authority {
            consensus::pbft::verify_prepared_certificate(
                &vote_context,
                &certificate,
                authority,
                engine.rules(),
            )?;
        }
        if let Some(canonical) = decided {
            if canonical.hash() != block.hash() {
                anyhow::bail!("recovered prepared value conflicts with finalized chain history");
            }
        } else if height != next_height || block.header.prev_hash != tip_hash {
            anyhow::bail!("recovered prepared value cannot be attached to the canonical tip");
        } else if is_superseded {
            tracing::warn!(
                height,
                "Dropped a recorded PBFT prepared round: a certified transition replaced its \
                 validator set"
            );
        } else {
            let authority =
                authority.context("recovered prepared value has no validator authority")?;
            engine.restore_prepared(block, certificate, authority)?;
            tracing::warn!(height, "Recovered durable PBFT prepared round");
        }
    }

    for (height, prev_hash, block_hash, signature, pq_signature) in journal.recovered_commits()? {
        if let Some(canonical) = decided_block(height)? {
            if canonical.hash() != block_hash || canonical.header.prev_hash != prev_hash {
                anyhow::bail!("recovered COMMIT conflicts with finalized chain history");
            }
            continue;
        }
        if height != next_height || prev_hash != tip_hash {
            anyhow::bail!("recovered COMMIT cannot be attached to the canonical tip");
        }
        let vote = common::BlockSignature {
            validator_id: config.node_id.clone(),
            pubkey: journal.validator_pubkey().to_owned(),
            signature,
            pq_signature,
        };
        engine
            .commit(&block_hash, &config.node_id, vote)
            .context("recovered COMMIT has no matching durable prepared round")?;
        tracing::warn!(
            event = "pbft_local_commit_recovered",
            validator_id = %config.node_id,
            chain_id = %config.chain_id,
            genesis_hash = %config.network_genesis_hash,
            height,
            parent_hash = %prev_hash,
            block_hash = %block_hash,
            "Recovered durable local PBFT COMMIT before P2P and sync services start"
        );
    }

    for vote in journal.recovered_view_change_votes()? {
        let decided = decided_block(vote.height)?;
        let Some(authority) = authority_at(vote.height, decided.as_ref())? else {
            continue; // decided before the configured checkpoint
        };
        let authority: consensus::ValidatorSet = authority.into();
        if let Err(error) =
            consensus::pbft::verify_view_change_vote(&vote, &authority, engine.rules())
        {
            // The vote names no validator set, so it is one from before the
            // transition exactly if the replaced set verifies it.
            let is_superseded = superseded_set_at(vote.height)?.is_some_and(|set| {
                consensus::pbft::verify_view_change_vote(&vote, &set.into(), engine.rules()).is_ok()
            });
            if !is_superseded {
                return Err(error);
            }
            tracing::warn!(
                height = vote.height,
                validator_id = %vote.validator_id,
                "Dropped a recorded view-change vote: a certified transition replaced its \
                 validator set"
            );
            continue;
        }
        if vote.height <= tip {
            continue;
        }
        if vote.height != next_height || vote.prev_hash != tip_hash {
            anyhow::bail!("recovered view-change vote cannot be attached to the canonical tip");
        }
        engine.receive_view_change(vote, &authority)?;
    }
    Ok(())
}
