package signer

import (
	"encoding/json"
)

const (
	raftEventLSS = "LSS"
)

func (f *fsm) getEventHandler(key string) func(string) {
	return map[string]func(string){
		raftEventLSS: f.handleLSSEvent,
	}[key]
}

func (f *fsm) shouldRetain(key string) bool {
	// Last sign state handled as events only
	return key != raftEventLSS
}

func (f *fsm) handleLSSEvent(value string) {
	lss := &ChainSignStateConsensus{}
	err := json.Unmarshal([]byte(value), lss)
	if err != nil {
		f.logger.Error(
			"LastSignState Unmarshal Error",
			"error", err,
		)
		return
	}
	// The threshold-ECDSA path installs its own handler to update its SignState.
	if f.onLSS != nil {
		f.onLSS(*lss)
		return
	}
	if err := f.thresholdValidator.LoadSignStateIfNecessary(lss.ChainID); err != nil {
		f.logger.Error(
			"Error loading sign state during raft replication",
			"chain_id", lss.ChainID,
			"error", err,
		)
		return
	}
	_ = f.thresholdValidator.SaveLastSignedState(lss.ChainID, lss.SignStateConsensus)
	_ = f.cosigner.SaveLastSignedState(lss.ChainID, lss.SignStateConsensus)
}
