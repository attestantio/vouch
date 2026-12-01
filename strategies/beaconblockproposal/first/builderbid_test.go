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

package first_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	apiv1 "github.com/attestantio/go-eth2-client/api/v1"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	"github.com/attestantio/vouch/strategies/beaconblockproposal/first"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

var (
	pinnedBuilderKey = phase0.BLSPubKey{0xa1}
	otherBuilderKey  = phase0.BLSPubKey{0xb2}
)

// buildersEPBSProposalProvider is a beacon node that also resolves builder indices to keys.
type buildersEPBSProposalProvider struct {
	epbsProposalProvider
	builderKey  phase0.BLSPubKey
	buildersErr error
}

func (p *buildersEPBSProposalProvider) Builders(_ context.Context,
	opts *api.BuildersOpts,
) (
	*api.Response[map[gloas.BuilderIndex]*apiv1.Builder],
	error,
) {
	if p.buildersErr != nil {
		return nil, p.buildersErr
	}
	data := make(map[gloas.BuilderIndex]*apiv1.Builder)
	for _, index := range opts.Indices {
		data[index] = &apiv1.Builder{Index: index, Builder: &gloas.Builder{PublicKey: p.builderKey}}
	}

	return &api.Response[map[gloas.BuilderIndex]*apiv1.Builder]{Data: data}, nil
}

// TestEPBSProposalSkipsUntrustedBuilderBid proves that a builder-won bid failing the fee
// recipient or builder key check is skipped for the next valid proposal.
func TestEPBSProposalSkipsUntrustedBuilderBid(t *testing.T) {
	const builderURL = "https://builder.example"
	tests := []struct {
		name         string
		feeRecipient bellatrix.ExecutionAddress
		builderKey   phase0.BLSPubKey
		buildersErr  error
		reason       string
		errorLog     string
	}{
		{
			name:         "PinnedBuilder",
			feeRecipient: publishedFeeRecipient,
			builderKey:   pinnedBuilderKey,
		},
		{
			// A beacon node that predates the builders route must not stop the proposal.
			name:         "BuildersRouteMissing",
			feeRecipient: publishedFeeRecipient,
			buildersErr:  &api.Error{Method: "POST", StatusCode: http.StatusNotFound},
		},
		{
			name:         "OtherFeeRecipient",
			feeRecipient: bellatrix.ExecutionAddress{0x02},
			builderKey:   pinnedBuilderKey,
			reason:       "fee_recipient_mismatch",
			errorLog:     "builder-backed ePBS proposal does not pay the published fee recipient: bid fee recipient 0x0200000000000000000000000000000000000000, published fee recipient 0x0100000000000000000000000000000000000000",
		},
		{
			name:         "UntrustedBuilder",
			feeRecipient: publishedFeeRecipient,
			builderKey:   otherBuilderKey,
			reason:       "untrusted_builder",
			errorLog:     "builder-backed ePBS proposal from a builder outside its entry's builder_pubkeys: builder 7 has key 0xb20000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		},
		{
			name:         "BuildersLookupFailed",
			feeRecipient: publishedFeeRecipient,
			buildersErr:  errors.New("connection refused"),
			reason:       "builder_lookup_failed",
			errorLog:     "failed to look up the builder of a builder-backed ePBS proposal: builder 7: connection refused",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			capture := logger.NewLogCapture()
			builderBacked := gloasEPBSProposalWithoutPayload(test.feeRecipient)
			selfBuilt := gloasEPBSProposal(publishedFeeRecipient)
			// The self-built proposal arrives second, so it is selected only if the builder bid is skipped.
			release := make(chan struct{})
			time.AfterFunc(20*time.Millisecond, func() { close(release) })
			service, err := first.New(ctx,
				first.WithLogLevel(zerolog.TraceLevel),
				first.WithClientMonitor(nullmetrics.New()),
				first.WithProposalProviders(map[string]eth2client.MultiForkProposalProvider{
					"remote": &buildersEPBSProposalProvider{
						epbsProposalProvider: epbsProposalProvider{
							proposal: builderBacked,
							metadata: map[string]any{"Eth-Builder-Url": builderURL},
						},
						builderKey:  test.builderKey,
						buildersErr: test.buildersErr,
					},
					"local": &epbsProposalProvider{proposal: selfBuilt, release: release},
				}),
				first.WithProviderReadiness(&providerReadiness{ready: map[readyDuty]bool{
					{provider: "remote", slot: 1}: true,
					{provider: "local", slot: 1}:  true,
				}}),
				first.WithTimeout(time.Second),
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
			require.True(t, capture.HasLog(map[string]any{
				"message":          "ePBS proposal provider completed",
				"provider":         "remote",
				"outcome":          "rejected",
				"rejection_reason": test.reason,
				"error":            test.errorLog,
			}))
		})
	}
}
