// Copyright © 2026 Attestant Limited.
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

package best_test

import (
	"context"
	"errors"
	"math/big"
	"net/http"
	"sync"
	"testing"
	"time"

	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/mock"
	"github.com/attestantio/vouch/services/cache"
	mockcache "github.com/attestantio/vouch/services/cache/mock"
	standardchaintime "github.com/attestantio/vouch/services/chaintime/standard"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	"github.com/attestantio/vouch/strategies/beaconblockproposal/best"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/attestantio/vouch/testutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

var (
	pinnedBuilderKey = phase0.BLSPubKey{0xa1}
	otherBuilderKey  = phase0.BLSPubKey{0xb2}
)

// TestEPBSProposalRejectsUntrustedBuilderBid proves that a builder-won bid failing the fee
// recipient or builder key check is discarded, and the next valid proposal is selected.
func TestEPBSProposalRejectsUntrustedBuilderBid(t *testing.T) {
	const builderURL = "https://builder.example"
	tests := []struct {
		name         string
		feeRecipient bellatrix.ExecutionAddress
		builderKey   phase0.BLSPubKey
		buildersErr  error
		reason       string
		outcome      string
		errorMessage string
	}{
		{
			name:         "PinnedBuilder",
			feeRecipient: publishedFeeRecipient,
			builderKey:   pinnedBuilderKey,
		},
		{
			// The builder key would also fail, so the reason shows the fee is checked first.
			name:         "OtherFeeRecipient",
			feeRecipient: bellatrix.ExecutionAddress{0x02},
			builderKey:   otherBuilderKey,
			reason:       "fee_recipient_mismatch",
			errorMessage: "builder-backed ePBS proposal does not pay the published fee recipient: bid fee recipient 0x0200000000000000000000000000000000000000, published fee recipient 0x0100000000000000000000000000000000000000",
		},
		{
			name:         "UntrustedBuilder",
			feeRecipient: publishedFeeRecipient,
			builderKey:   otherBuilderKey,
			reason:       "untrusted_builder",
			errorMessage: "builder-backed ePBS proposal from a builder outside its entry's builder_pubkeys: builder 7 has key 0xb20000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		},
		{
			// A beacon node that predates the builders route must not stop the proposal.
			name:         "BuildersRouteMissing",
			feeRecipient: publishedFeeRecipient,
			buildersErr:  &api.Error{Method: "POST", StatusCode: http.StatusNotFound},
		},
		{
			// A lookup cut off by the deadline is reported as a timeout, as a proposal request is.
			name:         "BuildersLookupDeadline",
			feeRecipient: publishedFeeRecipient,
			buildersErr:  context.DeadlineExceeded,
			reason:       "deadline_reached",
			outcome:      "timeout",
			errorMessage: "failed to look up the builder of a builder-backed ePBS proposal: builder 7: context deadline exceeded",
		},
		{
			name:         "BuildersLookupFailed",
			feeRecipient: publishedFeeRecipient,
			buildersErr:  errors.New("no builders route"),
			reason:       "builder_lookup_failed",
			errorMessage: "failed to look up the builder of a builder-backed ePBS proposal: builder 7: no builders route",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			capture := logger.NewLogCapture()
			specProvider := mock.NewSpecProvider()
			chainTime, err := standardchaintime.New(ctx,
				standardchaintime.WithLogLevel(zerolog.Disabled),
				standardchaintime.WithGenesisProvider(mock.NewGenesisProvider(time.Now())),
				standardchaintime.WithSpecProvider(specProvider),
			)
			require.NoError(t, err)
			cacheSvc := mockcache.New(map[phase0.Root]phase0.Slot{})
			builderBacked := testGloasProposalWithoutPayload(100, test.feeRecipient)
			builderBacked.ExecutionValue = big.NewInt(100)
			selfBuilt := testGloasProposal(1, publishedFeeRecipient)
			selfBuilt.ExecutionValue = big.NewInt(1)
			service, err := best.New(ctx,
				best.WithLogLevel(zerolog.TraceLevel),
				best.WithClientMonitor(nullmetrics.New()),
				best.WithProcessConcurrency(1),
				best.WithChainTimeService(chainTime),
				best.WithSpecProvider(specProvider),
				best.WithProposalProviders(map[string]eth2client.MultiForkProposalProvider{
					"remote": testutil.BuilderNode(t, builderBacked, builderURL, test.builderKey, test.buildersErr),
					"local":  &testEPBSProposalProvider{proposal: selfBuilt},
				}),
				best.WithProviderReadiness(&providerReadiness{ready: map[readyDuty]bool{
					{provider: "remote", slot: 1}: true,
					{provider: "local", slot: 1}:  true,
				}}),
				best.WithTimeout(time.Second),
				best.WithBlockRootToSlotCache(cacheSvc.(cache.BlockRootToSlotProvider)),
			)
			require.NoError(t, err)

			includePayload := true
			response, err := service.EPBSProposal(ctx, &api.EPBSProposalOpts{
				Slot:           1,
				IncludePayload: &includePayload,
				BuilderConfig: &gloas.BuilderConfig{Builders: []*gloas.BuilderEntry{{
					URL:            []byte(builderURL),
					BuilderPubkeys: []phase0.BLSPubKey{pinnedBuilderKey},
				}}},
			})
			require.NoError(t, err)
			if test.reason == "" {
				require.Same(t, builderBacked, response.Data)

				return
			}
			require.Same(t, selfBuilt, response.Data)
			outcome := "rejected"
			if test.outcome != "" {
				outcome = test.outcome
			}
			require.True(t, capture.HasLog(map[string]any{
				"message":          "ePBS proposal provider completed",
				"provider":         "remote",
				"outcome":          outcome,
				"rejection_reason": test.reason,
				"error":            test.errorMessage,
			}))
		})
	}
}

// lapsingReadiness accepts a provider's preferences only on its first check.
type lapsingReadiness struct {
	checked map[string]bool
	mu      sync.Mutex
}

func (r *lapsingReadiness) ReadyFeeRecipient(provider string, _ phase0.Slot, _ phase0.ValidatorIndex) (bellatrix.ExecutionAddress, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ready := !r.checked[provider]
	r.checked[provider] = true

	return publishedFeeRecipient, ready
}

// TestEPBSProposalRechecksReadinessAtSelection proves that a builder bid whose preferences lapse
// while its builder is looked up is not selected.
func TestEPBSProposalRechecksReadinessAtSelection(t *testing.T) {
	const builderURL = "https://builder.example"
	ctx := context.Background()
	capture := logger.NewLogCapture()
	specProvider := mock.NewSpecProvider()
	chainTime, err := standardchaintime.New(ctx,
		standardchaintime.WithLogLevel(zerolog.Disabled),
		standardchaintime.WithGenesisProvider(mock.NewGenesisProvider(time.Now())),
		standardchaintime.WithSpecProvider(specProvider),
	)
	require.NoError(t, err)
	cacheSvc := mockcache.New(map[phase0.Root]phase0.Slot{})
	builderBacked := testGloasProposalWithoutPayload(100, publishedFeeRecipient)
	builderBacked.ExecutionValue = big.NewInt(100)
	selfBuilt := testGloasProposal(1, publishedFeeRecipient)
	selfBuilt.ExecutionValue = big.NewInt(1)
	service, err := best.New(ctx,
		best.WithLogLevel(zerolog.TraceLevel),
		best.WithClientMonitor(nullmetrics.New()),
		best.WithProcessConcurrency(1),
		best.WithChainTimeService(chainTime),
		best.WithSpecProvider(specProvider),
		best.WithProposalProviders(map[string]eth2client.MultiForkProposalProvider{
			"remote": testutil.BuilderNode(t, builderBacked, builderURL, pinnedBuilderKey, nil),
			"local":  &testEPBSProposalProvider{proposal: selfBuilt},
		}),
		best.WithProviderReadiness(&lapsingReadiness{checked: make(map[string]bool)}),
		best.WithTimeout(time.Second),
		best.WithBlockRootToSlotCache(cacheSvc.(cache.BlockRootToSlotProvider)),
	)
	require.NoError(t, err)

	includePayload := true
	response, err := service.EPBSProposal(ctx, &api.EPBSProposalOpts{
		Slot:           1,
		IncludePayload: &includePayload,
		BuilderConfig: &gloas.BuilderConfig{Builders: []*gloas.BuilderEntry{{
			URL:            []byte(builderURL),
			BuilderPubkeys: []phase0.BLSPubKey{pinnedBuilderKey},
		}}},
	})
	require.NoError(t, err)
	require.Same(t, selfBuilt, response.Data)
	require.True(t, capture.HasLog(map[string]any{
		"message":          "ePBS proposal provider completed",
		"provider":         "remote",
		"outcome":          "rejected",
		"rejection_reason": "provider_preferences_not_ready",
	}))
}
