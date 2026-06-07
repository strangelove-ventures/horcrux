package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	cometlog "github.com/cometbft/cometbft/libs/log"
	cometservice "github.com/cometbft/cometbft/libs/service"
	"github.com/strangelove-ventures/horcrux/v3/signer"
	"github.com/strangelove-ventures/horcrux/v3/signer/mpcproto"
	"google.golang.org/grpc"
)

// NewECDSAThresholdValidatorService builds the threshold-ECDSA (Heimdall) validator and runs it on
// a Raft cluster, mirroring NewThresholdValidator for the Ed25519 path. Each cosigner:
//   - identifies itself via its ECIES/RSA cosigner-security key,
//   - serves its MPC relay (Send / StartSign / StartPresign / SignBlock) on the shared Raft gRPC
//     server, and dials the other cosigners' Raft addresses,
//   - participates in Raft leader election; only the leader orchestrates a signature, non-leaders
//     proxy their requests to it (SignBlock), and the leader replicates its high watermark via Raft
//     so it survives leader failover.
func NewECDSAThresholdValidatorService(
	_ context.Context,
	logger cometlog.Logger,
) ([]cometservice.Service, signer.PrivValidator, error) {
	if err := config.Config.ValidateThresholdModeConfig(); err != nil {
		return nil, nil, err
	}

	thresholdCfg := config.Config.ThresholdModeConfig

	// Identify this cosigner via its cosigner-to-cosigner security key.
	var security signer.CosignerSecurity
	var eciesErr error
	security, eciesErr = config.CosignerSecurityECIES()
	if eciesErr != nil {
		var rsaErr error
		security, rsaErr = config.CosignerSecurityRSA()
		if rsaErr != nil {
			return nil, nil, fmt.Errorf("failed to initialize cosigner ECIES / RSA security : %w / %w", eciesErr, rsaErr)
		}
	}
	selfID := security.GetID()

	cosigners := make(map[int]string, len(thresholdCfg.Cosigners))
	var p2pListen string
	remoteCosigners := make([]signer.Cosigner, 0, len(thresholdCfg.Cosigners)-1)
	for _, c := range thresholdCfg.Cosigners {
		cosigners[c.ShardID] = c.P2PAddr
		if c.ShardID == selfID {
			p2pListen = c.P2PAddr
			continue
		}
		rc, err := signer.NewRemoteCosigner(c.ShardID, c.P2PAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to initialize remote cosigner: %w", err)
		}
		remoteCosigners = append(remoteCosigners, rc)
	}
	if p2pListen == "" {
		return nil, nil, fmt.Errorf("cosigner config does not exist for our shard ID %d", selfID)
	}

	// Build the validator + peer clients (no standalone server — it is served on the Raft gRPC).
	validator, _, err := signer.BuildECDSAValidatorCore(
		logger, &config, security, selfID, thresholdCfg.Threshold, cosigners,
	)
	if err != nil {
		return nil, nil, err
	}

	raftTimeout, err := time.ParseDuration(thresholdCfg.RaftTimeout)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid raftTimeout: %w", err)
	}

	// Keep the ECDSA Raft state separate from any Ed25519 Raft state.
	raftDir := filepath.Join(config.HomeDir, "raft_ecdsa")
	if err := os.MkdirAll(raftDir, 0700); err != nil {
		return nil, nil, fmt.Errorf("error creating raft directory: %w", err)
	}

	raftStore := signer.NewRaftStore(
		fmt.Sprint(selfID), raftDir, p2pListen, raftTimeout, logger, nil, remoteCosigners,
	)
	raftStore.SetServiceRegistrar(func(s *grpc.Server) {
		mpcproto.RegisterMPCServer(s, validator)
	})
	raftStore.SetLSSHandler(validator.ApplyReplicatedSignState)
	validator.SetLeader(raftStore)

	if err := raftStore.Start(); err != nil {
		return nil, nil, fmt.Errorf("error starting raft store: %w", err)
	}

	return []cometservice.Service{raftStore}, validator, nil
}
