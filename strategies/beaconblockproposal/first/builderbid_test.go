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
	mockconsensusclient "github.com/attestantio/go-eth2-client/mock"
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

// builderNode returns a beacon node whose builder-won proposal carries builderURL, and which
// resolves every builder index to builderKey unless buildersErr is set.
func builderNode(t *testing.T,
	proposal *api.VersionedEPBSProposal,
	builderURL string,
	builderKey phase0.BLSPubKey,
	buildersErr error,
) *mockconsensusclient.Service {
	t.Helper()
	node, err := mockconsensusclient.New(context.Background())
	require.NoError(t, err)
	node.EPBSProposalFunc = func(context.Context, *api.EPBSProposalOpts) (*api.Response[*api.VersionedEPBSProposal], error) {
		return &api.Response[*api.VersionedEPBSProposal]{Data: proposal, Metadata: map[string]any{"Eth-Builder-Url": builderURL}}, nil
	}
	node.BuildersFunc = func(_ context.Context, opts *api.BuildersOpts) (*api.Response[map[gloas.BuilderIndex]*apiv1.Builder], error) {
		if buildersErr != nil {
			return nil, buildersErr
		}
		data := make(map[gloas.BuilderIndex]*apiv1.Builder)
		for _, index := range opts.Indices {
			data[index] = &apiv1.Builder{Index: index, Builder: &gloas.Builder{PublicKey: builderKey}}
		}

		return &api.Response[map[gloas.BuilderIndex]*apiv1.Builder]{Data: data}, nil
	}

	return node
}

// TestEPBSProposalSkipsUntrustedBuilderBid proves that a builder-won bid failing the fee
// recipient or builder key check is rejected, and that a node without the builders route is not.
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
			// The node is the only provider, so a skipped bid fails the selection rather than racing
			// a fallback; the strategy's fallback to the next result is covered by its other tests.
			service, err := first.New(ctx,
				first.WithLogLevel(zerolog.TraceLevel),
				first.WithClientMonitor(nullmetrics.New()),
				first.WithProposalProviders(map[string]eth2client.MultiForkProposalProvider{
					"remote": builderNode(t, builderBacked, builderURL, test.builderKey, test.buildersErr),
				}),
				first.WithProviderReadiness(&providerReadiness{ready: map[readyDuty]bool{{provider: "remote", slot: 1}: true}}),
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
			if test.reason == "" {
				require.NoError(t, err)
				require.Same(t, builderBacked, response.Data)

				return
			}
			require.Nil(t, response)
			require.EqualError(t, err, "failed to obtain ePBS beacon block proposal: remote: "+test.errorLog)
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
