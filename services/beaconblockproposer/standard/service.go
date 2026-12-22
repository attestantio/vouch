// Copyright © 2020 - 2026 Attestant Limited.
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package standard

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/attestantio/go-block-relay/services/blockauctioneer"
	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/accountmanager"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/cache"
	"github.com/attestantio/vouch/services/chaintime"
	"github.com/attestantio/vouch/services/graffitiprovider"
	"github.com/attestantio/vouch/services/signer"
	"github.com/attestantio/vouch/services/submitter"
	"github.com/attestantio/vouch/util"
	"github.com/pkg/errors"
	"github.com/rs/zerolog"
	zerologger "github.com/rs/zerolog/log"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"golang.org/x/sync/semaphore"
)

// Service is a beacon block proposer.
type Service struct {
	log                               zerolog.Logger
	proposalProvider                  eth2client.MultiForkProposalProvider
	executionConfigProvider           beaconblockproposer.ExecutionConfigProvider
	validatingAccountsProvider        accountmanager.ValidatingAccountsProvider
	executionChainHeadProvider        cache.ExecutionChainHeadProvider
	graffitiProvider                  graffitiprovider.Service
	proposalSubmitter                 submitter.ProposalSubmitter
	executionPayloadEnvelopeSubmitter submitter.ExecutionPayloadEnvelopeSubmitter
	randaoRevealSigner                signer.RANDAORevealSigner
	beaconBlockSigner                 signer.BeaconBlockSigner
	builderRequestAuthSigner          signer.BuilderRequestAuthSigner
	builderPreferencesSubmitter       submitter.BuilderPreferencesSubmitter
	executionPayloadEnvelopeSigner    signer.ExecutionPayloadEnvelopeSigner
	blobSidecarSigner                 signer.BlobSidecarSigner
	chainTime                         chaintime.Service
	gloasForkEpoch                    phase0.Epoch
	blockAuctioneer                   blockauctioneer.BlockAuctioneer
	unblindFromAllRelays              bool
	builderBoostFactor                uint64

	builderPreferences         map[builderPreferenceKey]*builderPreference
	builderPreferencesAttempts map[builderPreferencesDuty]phase0.Slot
	// builderPreferencesPublications runs builder preferences publications one at a time.
	builderPreferencesPublications *semaphore.Weighted
	builderPreferencesMu           sync.Mutex
}

// New creates a new beacon block proposer.
func New(ctx context.Context, params ...Parameter) (*Service, error) {
	parameters, err := parseAndCheckParameters(params...)
	if err != nil {
		return nil, errors.Wrap(err, "problem with parameters")
	}

	// Set logging.
	log := zerologger.With().Str("service", "beaconblockproposer").Str("impl", "standard").Logger()
	if parameters.logLevel != log.GetLevel() {
		log = log.Level(parameters.logLevel)
	}

	if err := registerMetrics(ctx, parameters.monitor); err != nil {
		return nil, errors.New("failed to register metrics")
	}

	s := &Service{
		log:                               log,
		chainTime:                         parameters.chainTime,
		gloasForkEpoch:                    parameters.chainTime.HardForkEpoch(ctx, "GLOAS_FORK_EPOCH"),
		blockAuctioneer:                   parameters.blockAuctioneer,
		proposalProvider:                  parameters.proposalProvider,
		executionConfigProvider:           parameters.executionConfigProvider,
		validatingAccountsProvider:        parameters.validatingAccountsProvider,
		executionChainHeadProvider:        parameters.executionChainHeadProvider,
		graffitiProvider:                  parameters.graffitiProvider,
		proposalSubmitter:                 parameters.proposalSubmitter,
		executionPayloadEnvelopeSubmitter: parameters.executionPayloadEnvelopeSubmitter,
		randaoRevealSigner:                parameters.randaoRevealSigner,
		beaconBlockSigner:                 parameters.beaconBlockSigner,
		builderRequestAuthSigner:          parameters.builderRequestAuthSigner,
		builderPreferencesSubmitter:       parameters.builderPreferencesSubmitter,
		executionPayloadEnvelopeSigner:    parameters.executionPayloadEnvelopeSigner,
		blobSidecarSigner:                 parameters.blobSidecarSigner,
		unblindFromAllRelays:              parameters.unblindFromAllRelays,
		builderBoostFactor:                parameters.builderBoostFactor,
		builderPreferences:                make(map[builderPreferenceKey]*builderPreference),
		builderPreferencesAttempts:        make(map[builderPreferencesDuty]phase0.Slot),
		builderPreferencesPublications:    semaphore.NewWeighted(1),
	}

	return s, nil
}

// Prepare prepares for a beacon block proposal, carrying out activities that
// can be undertaken before the time the proposal is required.
func (s *Service) Prepare(ctx context.Context, duty *beaconblockproposer.Duty) error {
	ctx, span := otel.Tracer("attestantio.vouch.services.beaconblockproposer.standard").Start(ctx, "Prepare")
	defer span.End()
	started := time.Now()

	if duty == nil {
		return errors.New("passed nil data structure")
	}
	span.SetAttributes(attribute.Int64("slot", util.SlotToInt64(duty.Slot())))

	log := s.log.With().Uint64("proposing_slot", uint64(duty.Slot())).Uint64("validator_index", uint64(duty.ValidatorIndex())).Logger()
	log.Trace().Msg("Preparing")

	dutyEpoch := s.chainTime.SlotToEpoch(duty.Slot())
	// Fetch the validating account.
	accounts, err := s.validatingAccountsProvider.ValidatingAccountsForEpochByIndex(ctx,
		dutyEpoch,
		[]phase0.ValidatorIndex{duty.ValidatorIndex()},
	)
	if err != nil {
		return errors.Wrap(err, "failed to obtain proposing validator account")
	}
	if len(accounts) != 1 {
		return fmt.Errorf("unknown proposing validator account %d", duty.ValidatorIndex())
	}
	account := accounts[duty.ValidatorIndex()]
	log.Trace().Dur("elapsed", time.Since(started)).Msg("Obtained proposing account")
	duty.SetAccount(account)

	randaoReveal, err := s.randaoRevealSigner.SignRANDAOReveal(ctx, account, duty.Slot())
	if err != nil {
		return errors.Wrap(err, "failed to sign RANDAO reveal")
	}
	log.Trace().Dur("elapsed", time.Since(started)).Msg("Signed RANDAO reveal")

	duty.SetRandaoReveal(randaoReveal)
	return nil
}
