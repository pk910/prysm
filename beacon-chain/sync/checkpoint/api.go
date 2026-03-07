package checkpoint

import (
	"context"
	"fmt"
	"path"

	"github.com/OffchainLabs/prysm/v7/api/client"
	"github.com/OffchainLabs/prysm/v7/api/client/beacon"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/db"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/interfaces"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	"github.com/OffchainLabs/prysm/v7/encoding/bytesutil"
	"github.com/OffchainLabs/prysm/v7/encoding/ssz/detect"
	"github.com/OffchainLabs/prysm/v7/io/file"
	"github.com/OffchainLabs/prysm/v7/runtime/version"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
)

var errCheckpointBlockMismatch = errors.New("mismatch between checkpoint sync state and block")

// APIInitializer manages initializing the beacon node using checkpoint sync, retrieving the checkpoint state and root
// from the remote beacon node api.
type APIInitializer struct {
	c *beacon.Client
}

// NewAPIInitializer creates an APIInitializer, handling the set up of a beacon node api client
// using the provided host string.
func NewAPIInitializer(beaconNodeHost string) (*APIInitializer, error) {
	c, err := beacon.NewClient(beaconNodeHost, client.WithMaxBodySize(client.MaxBodySizeState))
	if err != nil {
		return nil, errors.Wrapf(err, "unable to parse beacon node url or hostname - %s", beaconNodeHost)
	}
	return &APIInitializer{c: c}, nil
}

// Initialize downloads origin state and block for checkpoint sync and initializes database records to
// prepare the node to begin syncing from that point.
func (dl *APIInitializer) Initialize(ctx context.Context, d db.Database) error {
	origin, err := d.OriginCheckpointBlockRoot(ctx)
	if err == nil && origin != params.BeaconConfig().ZeroHash {
		log.WithField("root", fmt.Sprintf("%#x", origin)).Info("Origin checkpoint found in the database, ignoring checkpoint sync flags")
		return nil
	}
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return errors.Wrap(err, "error while checking database for origin root")
	}
	od, err := DownloadFinalizedData(ctx, dl.c)
	if err != nil {
		return errors.Wrap(err, "Error retrieving checkpoint origin state and block")
	}
	return d.SaveOrigin(ctx, od.StateBytes(), od.BlockBytes())
}

// OriginData represents the BeaconState and ReadOnlySignedBeaconBlock necessary to start an empty Beacon Node
// using Checkpoint Sync.
type OriginData struct {
	sb []byte
	bb []byte
	st state.BeaconState
	b  interfaces.ReadOnlySignedBeaconBlock
	vu *detect.VersionedUnmarshaler
	br [32]byte
	sr [32]byte
}

// SaveBlock saves the downloaded block to a unique file in the given path.
// For readability and collision avoidance, the file name includes: type, config name, slot and root
func (o *OriginData) SaveBlock(dir string) (string, error) {
	blockPath := path.Join(dir, fname("block", o.vu, o.b.Block().Slot(), o.br))
	return blockPath, file.WriteFile(blockPath, o.BlockBytes())
}

// SaveState saves the downloaded state to a unique file in the given path.
// For readability and collision avoidance, the file name includes: type, config name, slot and root
func (o *OriginData) SaveState(dir string) (string, error) {
	statePath := path.Join(dir, fname("state", o.vu, o.st.Slot(), o.sr))
	return statePath, file.WriteFile(statePath, o.StateBytes())
}

// StateBytes returns the ssz-encoded bytes of the downloaded BeaconState value.
func (o *OriginData) StateBytes() []byte {
	return o.sb
}

// BlockBytes returns the ssz-encoded bytes of the downloaded ReadOnlySignedBeaconBlock value.
func (o *OriginData) BlockBytes() []byte {
	return o.bb
}

func fname(prefix string, vu *detect.VersionedUnmarshaler, slot primitives.Slot, root [32]byte) string {
	return fmt.Sprintf("%s_%s_%s_%d-%#x.ssz", prefix, vu.Config.ConfigName, version.String(vu.Fork), slot, root)
}

// NewAPIInitializerUnfinalized creates an APIInitializer that downloads the "checkpoint" state
// (which may be finalized or unfinalized) and auto-detects the appropriate initialization path.
// This is used when --checkpoint-sync-unfinalized is set along with --checkpoint-sync-url.
func NewAPIInitializerUnfinalized(beaconNodeHost string) (*APIInitializerUnfinalized, error) {
	c, err := beacon.NewClient(beaconNodeHost, client.WithMaxBodySize(client.MaxBodySizeState))
	if err != nil {
		return nil, errors.Wrapf(err, "unable to parse beacon node url or hostname - %s", beaconNodeHost)
	}
	return &APIInitializerUnfinalized{c: c}, nil
}

// APIInitializerUnfinalized manages initializing the beacon node using checkpoint sync, allowing
// both finalized and unfinalized states. It auto-detects the state type and delegates to the
// appropriate database initialization method.
type APIInitializerUnfinalized struct {
	c *beacon.Client
}

// Initialize downloads the checkpoint state and block, then auto-detects whether the state
// is finalized or unfinalized. For unfinalized states, it uses SaveOriginUnfinalized which
// preserves the state's actual finalized/justified checkpoint epochs. For finalized states,
// it falls back to the standard SaveOrigin path.
func (dl *APIInitializerUnfinalized) Initialize(ctx context.Context, d db.Database) error {
	origin, err := d.OriginCheckpointBlockRoot(ctx)
	if err == nil && origin != params.BeaconConfig().ZeroHash {
		log.WithField("root", fmt.Sprintf("%#x", origin)).Info("Origin checkpoint found in the database, ignoring checkpoint sync flags")
		return nil
	}
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return errors.Wrap(err, "error while checking database for origin root")
	}
	od, err := downloadOriginData(ctx, dl.c, beacon.IdCheckpoint)
	if err != nil {
		return errors.Wrap(err, "Error retrieving checkpoint origin state and block")
	}

	isUnfinalized, networkFinalizedEpoch, err := dl.detectUnfinalized(ctx, od)
	if err != nil {
		return errors.Wrap(err, "Error detecting finalization status of checkpoint state")
	}
	stateEpoch := primitives.Epoch(od.st.Slot() / params.BeaconConfig().SlotsPerEpoch)

	if isUnfinalized {
		log.WithFields(logrus.Fields{
			"stateEpoch":            stateEpoch,
			"networkFinalizedEpoch": networkFinalizedEpoch,
		}).Warn("Detected unfinalized checkpoint state - using actual finalized/justified checkpoints")
		return d.SaveOriginUnfinalized(ctx, od.StateBytes(), od.BlockBytes())
	}

	log.WithFields(logrus.Fields{
		"stateEpoch":            stateEpoch,
		"networkFinalizedEpoch": networkFinalizedEpoch,
	}).Info("Checkpoint state is finalized - using standard initialization")
	return d.SaveOrigin(ctx, od.StateBytes(), od.BlockBytes())
}

// detectUnfinalized determines whether the downloaded state is unfinalized by comparing its
// epoch against the network's current finalized epoch. The network finalized epoch is fetched
// via a separate API call because the state's internal finalized_checkpoint may be stale after
// a long period of non-finalization followed by recovery.
func (dl *APIInitializerUnfinalized) detectUnfinalized(ctx context.Context, od *OriginData) (bool, primitives.Epoch, error) {
	stateEpoch := primitives.Epoch(od.st.Slot() / params.BeaconConfig().SlotsPerEpoch)
	networkFinalizedEpoch, err := dl.c.GetFinalizedEpoch(ctx)
	if err != nil {
		return false, 0, errors.Wrap(err, "failed to fetch network finalized epoch from checkpoint sync source")
	}
	return stateEpoch > networkFinalizedEpoch, networkFinalizedEpoch, nil
}

// downloadOriginData downloads a beacon state and its corresponding block using the given state/block
// identifier. It validates that the block body root matches the state's latest block header, ensuring
// consistency between the two. This is the shared download logic used by both finalized and unfinalized
// checkpoint sync paths.
func downloadOriginData(ctx context.Context, c *beacon.Client, id beacon.StateOrBlockId) (*OriginData, error) {
	log.WithField("stateId", string(id)).Info("Downloading checkpoint state and block")
	sb, err := c.GetState(ctx, id)
	if err != nil {
		return nil, err
	}
	vu, err := detect.FromState(sb)
	if err != nil {
		return nil, errors.Wrap(err, "error detecting chain config for checkpoint state")
	}

	log.WithFields(logrus.Fields{
		"name": vu.Config.ConfigName,
		"fork": version.String(vu.Fork),
	}).Info("Detected supported config in remote checkpoint state")

	s, err := vu.UnmarshalBeaconState(sb)
	if err != nil {
		return nil, errors.Wrap(err, "error unmarshaling checkpoint state to correct version")
	}

	slot := s.LatestBlockHeader().Slot
	bb, err := c.GetBlock(ctx, id)
	if err != nil {
		return nil, errors.Wrapf(err, "error requesting checkpoint block for slot = %d", slot)
	}
	b, err := vu.UnmarshalBeaconBlock(bb)
	if err != nil {
		return nil, errors.Wrap(err, "unable to unmarshal block to a supported type using the detected fork schedule")
	}
	br, err := b.Block().HashTreeRoot()
	if err != nil {
		return nil, errors.Wrap(err, "error computing hash_tree_root of retrieved block")
	}
	bodyRoot, err := b.Block().Body().HashTreeRoot()
	if err != nil {
		return nil, errors.Wrap(err, "error computing hash_tree_root of retrieved block body")
	}

	sbr := bytesutil.ToBytes32(s.LatestBlockHeader().BodyRoot)
	if sbr != bodyRoot {
		return nil, errors.Wrapf(errCheckpointBlockMismatch, "state body root = %#x, block body root = %#x", sbr, bodyRoot)
	}
	sr, err := s.HashTreeRoot(ctx)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to compute htr for checkpoint state at slot=%d", s.Slot())
	}

	log.WithFields(logrus.Fields{
		"blockSlot": b.Block().Slot(),
		"stateSlot": s.Slot(),
		"stateRoot": hexutil.Encode(sr[:]),
		"blockRoot": hexutil.Encode(br[:]),
	}).Info("Downloaded checkpoint sync state and block")
	if s.Version() >= version.Gloas {
		if full, err := s.LatestBlockHashMatchesBidBlockHash(); err == nil && full {
			log.Warn("Checkpoint sync state has payload already applied")
		}
	}
	return &OriginData{
		st: s,
		b:  b,
		sb: sb,
		bb: bb,
		vu: vu,
		br: br,
		sr: sr,
	}, nil
}

// DownloadFinalizedData downloads the most recently finalized state, and the block most recently applied to that state.
// This pair can be used to initialize a new beacon node via checkpoint sync.
func DownloadFinalizedData(ctx context.Context, client *beacon.Client) (*OriginData, error) {
	return downloadOriginData(ctx, client, beacon.IdFinalized)
}
