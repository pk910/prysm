package kv

import (
	"context"
	"fmt"

	"github.com/OffchainLabs/prysm/v7/config/features"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	"github.com/OffchainLabs/prysm/v7/encoding/ssz/detect"
	"github.com/OffchainLabs/prysm/v7/proto/dbval"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/runtime/version"
	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
)

// SaveOrigin loads an ssz serialized Block & BeaconState from an io.Reader
// (ex: an open file) prepares the database so that the beacon node can begin
// syncing, using the provided values as their point of origin. This is an alternative
// to syncing from genesis, and should only be run on an empty database.
func (s *Store) SaveOrigin(ctx context.Context, serState, serBlock []byte) error {
	return s.saveOrigin(ctx, serState, serBlock, false)
}

// SaveOriginUnfinalized is like SaveOrigin but preserves the state's actual finalized and
// justified checkpoint epochs instead of deriving them from the anchor block's slot. The
// checkpoint roots are set to the anchor block root (since that is the only block/state
// available in the DB), but the epochs reflect the true chain finality at the time the
// state was produced. This is necessary for unfinalized checkpoint sync where the state
// epoch is ahead of the finalized epoch.
func (s *Store) SaveOriginUnfinalized(ctx context.Context, serState, serBlock []byte) error {
	return s.saveOrigin(ctx, serState, serBlock, true)
}

// saveOrigin is the shared implementation for SaveOrigin and SaveOriginUnfinalized.
// When unfinalized is true, it uses the state's actual finalized/justified checkpoint
// epochs (with the anchor block root) instead of deriving both epoch and root from
// the anchor block's slot.
func (s *Store) saveOrigin(ctx context.Context, serState, serBlock []byte, unfinalized bool) error {
	cf, err := detect.FromState(serState)
	if err != nil {
		return errors.Wrap(err, "could not sniff config+fork for origin state bytes")
	}
	_, ok := params.BeaconConfig().ForkVersionSchedule[cf.Version]
	if !ok {
		return fmt.Errorf("config mismatch, beacon node configured to connect to %s, detected state is for %s", params.BeaconConfig().ConfigName, cf.Config.ConfigName)
	}

	log.WithFields(logrus.Fields{
		"configName":  cf.Config.ConfigName,
		"forkName":    version.String(cf.Fork),
		"unfinalized": unfinalized,
	}).Info("Detected supported config for state & block version")

	state, err := cf.UnmarshalBeaconState(serState)
	if err != nil {
		return errors.Wrap(err, "failed to initialize origin state w/ bytes + config+fork")
	}

	wblk, err := cf.UnmarshalBeaconBlock(serBlock)
	if err != nil {
		return errors.Wrap(err, "failed to initialize origin block w/ bytes + config+fork")
	}
	blk := wblk.Block()
	slot := blk.Slot()

	blockRoot, err := blk.HashTreeRoot()
	if err != nil {
		return errors.Wrap(err, "could not compute HashTreeRoot of checkpoint block")
	}

	pr := blk.ParentRoot()
	bf := &dbval.BackfillStatus{
		LowSlot:       uint64(slot),
		LowRoot:       blockRoot[:],
		LowParentRoot: pr[:],
		OriginRoot:    blockRoot[:],
		OriginSlot:    uint64(slot),
	}

	if err = s.SaveBackfillStatus(ctx, bf); err != nil {
		return errors.Wrap(err, "unable to save backfill status data to db for checkpoint sync")
	}

	log.WithField("root", fmt.Sprintf("%#x", blockRoot)).Info("Saving checkpoint data into database")
	if err := s.SaveBlock(ctx, wblk); err != nil {
		return errors.Wrap(err, "save block")
	}

	if features.Get().EnableStateDiff {
		// initializeStateDiff will save the state, so we don't need to call SaveState here
		if err := s.initializeStateDiff(state.Slot(), state); err != nil {
			return errors.Wrap(err, "failed to initialize state diff")
		}
	} else {
		// save state
		if err = s.SaveState(ctx, state, blockRoot); err != nil {
			return errors.Wrap(err, "save state")
		}
	}

	if err = s.SaveStateSummary(ctx, &ethpb.StateSummary{
		Slot: state.Slot(),
		Root: blockRoot[:],
	}); err != nil {
		return errors.Wrap(err, "save state summary")
	}

	// mark block as head of chain, so that processing will pick up from this point
	if err = s.SaveHeadBlockRoot(ctx, blockRoot); err != nil {
		return errors.Wrap(err, "save head block root")
	}

	// save origin block root in a special key, to be used when the canonical
	// origin (start of chain, ie alternative to genesis) block or state is needed
	if err = s.SaveOriginCheckpointBlockRoot(ctx, blockRoot); err != nil {
		return errors.Wrap(err, "save origin checkpoint block root")
	}

	var justifiedChkpt, finalizedChkpt *ethpb.Checkpoint
	if unfinalized {
		// For unfinalized checkpoint sync, use the anchor block root for both finalized
		// and justified checkpoints, but with the actual epochs from the state's internal
		// checkpoints. This ensures:
		// 1. StateByRoot calls succeed (the anchor block/state are the only ones in DB)
		// 2. Fork choice has correct epoch values for attestation filtering
		// 3. SaveFinalizedCheckpoint does not walk non-existent block ancestry
		finalizedCp := state.FinalizedCheckpoint()
		justifiedCp := state.CurrentJustifiedCheckpoint()
		log.WithFields(logrus.Fields{
			"finalizedEpoch": finalizedCp.Epoch,
			"justifiedEpoch": justifiedCp.Epoch,
			"anchorSlot":     slot,
		}).Info("Using state's actual finalized/justified epochs with anchor root")
		justifiedChkpt = &ethpb.Checkpoint{Epoch: justifiedCp.Epoch, Root: blockRoot[:]}
		finalizedChkpt = &ethpb.Checkpoint{Epoch: finalizedCp.Epoch, Root: blockRoot[:]}
	} else {
		// For standard (finalized) checkpoint sync, derive epoch from the block slot
		// and use the block root for both finalized and justified checkpoints.
		slotEpoch, err := wblk.Block().Slot().SafeDivSlot(params.BeaconConfig().SlotsPerEpoch)
		if err != nil {
			return err
		}
		chkpt := &ethpb.Checkpoint{Epoch: primitives.Epoch(slotEpoch), Root: blockRoot[:]}
		justifiedChkpt = chkpt
		finalizedChkpt = chkpt
	}

	if err = s.SaveJustifiedCheckpoint(ctx, justifiedChkpt); err != nil {
		return errors.Wrap(err, "save justified checkpoint")
	}

	if err = s.SaveFinalizedCheckpoint(ctx, finalizedChkpt); err != nil {
		return errors.Wrap(err, "save finalized checkpoint")
	}
	return nil
}
