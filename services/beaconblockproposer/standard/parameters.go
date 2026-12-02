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
	"errors"

	"github.com/attestantio/go-block-relay/services/blockauctioneer"
	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/vouch/services/accountmanager"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/cache"
	"github.com/attestantio/vouch/services/chaintime"
	"github.com/attestantio/vouch/services/graffitiprovider"
	"github.com/attestantio/vouch/services/metrics"
	"github.com/attestantio/vouch/services/signer"
	"github.com/attestantio/vouch/services/submitter"
	"github.com/rs/zerolog"
)

type parameters struct {
	monitor                           metrics.Service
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
	blockAuctioneer                   blockauctioneer.BlockAuctioneer
	logLevel                          zerolog.Level
	unblindFromAllRelays              bool
	builderBoostFactor                uint64
}

// Parameter is the interface for service parameters.
type Parameter interface {
	apply(p *parameters)
}

type parameterFunc func(*parameters)

func (f parameterFunc) apply(p *parameters) {
	f(p)
}

// WithLogLevel sets the log level for the module.
func WithLogLevel(logLevel zerolog.Level) Parameter {
	return parameterFunc(func(p *parameters) {
		p.logLevel = logLevel
	})
}

// WithChainTime sets the chaintime service.
func WithChainTime(service chaintime.Service) Parameter {
	return parameterFunc(func(p *parameters) {
		p.chainTime = service
	})
}

// WithBlockAuctioneer sets the block auctioneer.
func WithBlockAuctioneer(auctioneer blockauctioneer.BlockAuctioneer) Parameter {
	return parameterFunc(func(p *parameters) {
		p.blockAuctioneer = auctioneer
	})
}

// WithProposalDataProvider sets the proposal data provider.
func WithProposalDataProvider(provider eth2client.MultiForkProposalProvider) Parameter {
	return parameterFunc(func(p *parameters) {
		p.proposalProvider = provider
	})
}

// WithExecutionConfigProvider sets the execution configuration provider.
func WithExecutionConfigProvider(provider beaconblockproposer.ExecutionConfigProvider) Parameter {
	return parameterFunc(func(p *parameters) {
		p.executionConfigProvider = provider
	})
}

// WithMonitor sets the monitor for this module.
func WithMonitor(monitor metrics.Service) Parameter {
	return parameterFunc(func(p *parameters) {
		p.monitor = monitor
	})
}

// WithValidatingAccountsProvider sets the account manager.
func WithValidatingAccountsProvider(provider accountmanager.ValidatingAccountsProvider) Parameter {
	return parameterFunc(func(p *parameters) {
		p.validatingAccountsProvider = provider
	})
}

// WithExecutionChainHeadProvider sets the execution chain head provider.
func WithExecutionChainHeadProvider(provider cache.ExecutionChainHeadProvider) Parameter {
	return parameterFunc(func(p *parameters) {
		p.executionChainHeadProvider = provider
	})
}

// WithGraffitiProvider sets the graffiti provider.
func WithGraffitiProvider(provider graffitiprovider.Service) Parameter {
	return parameterFunc(func(p *parameters) {
		p.graffitiProvider = provider
	})
}

// WithProposalSubmitter sets the proposal submitter.
func WithProposalSubmitter(submitter submitter.ProposalSubmitter) Parameter {
	return parameterFunc(func(p *parameters) {
		p.proposalSubmitter = submitter
	})
}

// WithExecutionPayloadEnvelopeSubmitter sets the execution payload envelope submitter.
func WithExecutionPayloadEnvelopeSubmitter(submitter submitter.ExecutionPayloadEnvelopeSubmitter) Parameter {
	return parameterFunc(func(p *parameters) {
		p.executionPayloadEnvelopeSubmitter = submitter
	})
}

// WithRANDAORevealSigner sets the RANDAO reveal signer.
func WithRANDAORevealSigner(signer signer.RANDAORevealSigner) Parameter {
	return parameterFunc(func(p *parameters) {
		p.randaoRevealSigner = signer
	})
}

// WithBeaconBlockSigner sets the beacon block signer.
func WithBeaconBlockSigner(signer signer.BeaconBlockSigner) Parameter {
	return parameterFunc(func(p *parameters) {
		p.beaconBlockSigner = signer
	})
}

// WithBuilderRequestAuthSigner sets the direct-builder request authorization signer.
func WithBuilderRequestAuthSigner(authSigner signer.BuilderRequestAuthSigner) Parameter {
	return parameterFunc(func(p *parameters) {
		p.builderRequestAuthSigner = authSigner
	})
}

// WithBuilderPreferencesSubmitter sets the builder preferences submitter.  Without it no builder
// preferences are published.
func WithBuilderPreferencesSubmitter(builderPreferencesSubmitter submitter.BuilderPreferencesSubmitter) Parameter {
	return parameterFunc(func(p *parameters) {
		p.builderPreferencesSubmitter = builderPreferencesSubmitter
	})
}

// WithExecutionPayloadEnvelopeSigner sets the execution payload envelope signer.
func WithExecutionPayloadEnvelopeSigner(signer signer.ExecutionPayloadEnvelopeSigner) Parameter {
	return parameterFunc(func(p *parameters) {
		p.executionPayloadEnvelopeSigner = signer
	})
}

// WithBlobSidecarSigner sets the blob sidecar signer.
func WithBlobSidecarSigner(signer signer.BlobSidecarSigner) Parameter {
	return parameterFunc(func(p *parameters) {
		p.blobSidecarSigner = signer
	})
}

// WithUnblindFromAllRelays will unblind blocks from all relays if set.
func WithUnblindFromAllRelays(unblindFromAll bool) Parameter {
	return parameterFunc(func(p *parameters) {
		p.unblindFromAllRelays = unblindFromAll
	})
}

// WithBuilderBoostFactor will set the comparative value of relay payloads compared to locally produced payloads.
func WithBuilderBoostFactor(factor uint64) Parameter {
	return parameterFunc(func(p *parameters) {
		p.builderBoostFactor = factor
	})
}

// parseAndCheckParameters parses and checks parameters to ensure that mandatory parameters are present and correct.
// skipcq: GO-R1005
// Complexity is due to one check per mandatory parameter.
func parseAndCheckParameters(params ...Parameter) (*parameters, error) {
	parameters := parameters{
		logLevel: zerolog.GlobalLevel(),
	}
	for _, p := range params {
		if params != nil {
			p.apply(&parameters)
		}
	}

	if parameters.monitor == nil {
		return nil, errors.New("no monitor specified")
	}
	// Block auctioneer can be nil.
	if parameters.proposalProvider == nil {
		return nil, errors.New("no proposal data provider specified")
	}
	// Some items are required if the auctioneer is present.
	if parameters.blockAuctioneer != nil {
		if parameters.executionChainHeadProvider == nil {
			return nil, errors.New("no execution chain head provider specified")
		}
	}
	if parameters.chainTime == nil {
		return nil, errors.New("no chain time service specified")
	}
	if parameters.validatingAccountsProvider == nil {
		return nil, errors.New("no validating accounts provider specified")
	}
	if parameters.proposalSubmitter == nil {
		return nil, errors.New("no proposal submitter specified")
	}
	if parameters.randaoRevealSigner == nil {
		return nil, errors.New("no RANDAO reveal signer specified")
	}
	if parameters.beaconBlockSigner == nil {
		return nil, errors.New("no beacon block signer specified")
	}
	if parameters.executionPayloadEnvelopeSigner == nil {
		return nil, errors.New("no execution payload envelope signer specified")
	}
	if parameters.executionPayloadEnvelopeSubmitter == nil {
		return nil, errors.New("no execution payload envelope submitter specified")
	}
	if parameters.blobSidecarSigner == nil {
		return nil, errors.New("no blob sidecar signer specified")
	}
	if parameters.executionConfigProvider == nil {
		return nil, errors.New("no execution config provider specified")
	}
	if parameters.builderRequestAuthSigner == nil {
		return nil, errors.New("no builder request authorization signer specified")
	}

	return &parameters, nil
}
