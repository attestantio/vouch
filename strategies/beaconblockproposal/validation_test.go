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

package beaconblockproposal_test

import (
	"context"
	"errors"
	"math"
	"net/http"
	"testing"

	client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	apiv1 "github.com/attestantio/go-eth2-client/api/v1"
	apiv1gloas "github.com/attestantio/go-eth2-client/api/v1/gloas"
	"github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/proposerpreferences"
	"github.com/attestantio/vouch/strategies/beaconblockproposal"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/rs/zerolog"
	zerologger "github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
)

type providerReadiness struct {
	ready        bool
	feeRecipient bellatrix.ExecutionAddress
	provider     string
	slot         phase0.Slot
	index        phase0.ValidatorIndex
}

func (p *providerReadiness) ReadyFeeRecipient(provider string, slot phase0.Slot, index phase0.ValidatorIndex) (bellatrix.ExecutionAddress, bool) {
	p.provider = provider
	p.slot = slot
	p.index = index

	return p.feeRecipient, p.ready
}

func gloasBlock(builderIndex gloas.BuilderIndex) *gloas.BeaconBlock {
	return &gloas.BeaconBlock{
		ProposerIndex: 7,
		Body: &gloas.BeaconBlockBody{
			SignedExecutionPayloadBid: &gloas.SignedExecutionPayloadBid{
				Message: &gloas.ExecutionPayloadBid{BuilderIndex: builderIndex, FeeRecipient: bellatrix.ExecutionAddress{0x01}},
			},
		},
	}
}

func withoutPayload(builderIndex gloas.BuilderIndex) *api.VersionedEPBSProposal {
	return &api.VersionedEPBSProposal{Version: spec.DataVersionGloas, Gloas: gloasBlock(builderIndex)}
}

func withPayload(builderIndex gloas.BuilderIndex) *api.VersionedEPBSProposal {
	return &api.VersionedEPBSProposal{
		Version:                  spec.DataVersionGloas,
		ExecutionPayloadIncluded: true,
		GloasContents:            &apiv1gloas.BlockContents{Block: gloasBlock(builderIndex)},
	}
}

func TestValidateEPBSProposalMatchesPayloadToAuctionResult(t *testing.T) {
	requested := true
	notRequested := false
	tests := []struct {
		name           string
		proposal       *api.VersionedEPBSProposal
		includePayload *bool
		err            string
	}{
		{
			name:           "BuilderBackedWithoutPayloadRequested",
			proposal:       withoutPayload(1),
			includePayload: &requested,
		},
		{
			name:     "BuilderBackedWithoutPayloadNotRequested",
			proposal: withoutPayload(1),
		},
		{
			name:           "BuilderBackedWithPayload",
			proposal:       withPayload(1),
			includePayload: &requested,
			err:            "builder-backed ePBS proposal carries an execution payload",
		},
		{
			name:           "BuilderBackedWithPayloadNotRequested",
			proposal:       withPayload(1),
			includePayload: &notRequested,
			err:            "builder-backed ePBS proposal carries an execution payload",
		},
		{
			name:           "SelfBuiltWithPayloadRequested",
			proposal:       withPayload(gloas.BuilderIndexSelfBuild),
			includePayload: &requested,
		},
		{
			name:           "SelfBuiltWithoutPayloadRequested",
			proposal:       withoutPayload(gloas.BuilderIndexSelfBuild),
			includePayload: &requested,
			err:            "ePBS proposal excludes requested execution payload",
		},
		{
			name:           "SelfBuiltWithoutPayloadNotRequested",
			proposal:       withoutPayload(gloas.BuilderIndexSelfBuild),
			includePayload: &notRequested,
		},
		{
			name:           "NotGloasWithoutPayloadRequested",
			proposal:       &api.VersionedEPBSProposal{Version: spec.DataVersionFulu},
			includePayload: &requested,
			err:            "ePBS proposal excludes requested execution payload",
		},
		{
			name:     "NotGloasNotRequested",
			proposal: &api.VersionedEPBSProposal{Version: spec.DataVersionFulu},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := beaconblockproposal.ValidateEPBSProposal(test.proposal, test.includePayload)
			if test.err != "" {
				require.EqualError(t, err, test.err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateEPBSProposalZeroFeeRecipient(t *testing.T) {
	infinity := phase0.BLSSignature{0xc0}
	tests := []struct {
		name   string
		mutate func(*gloas.SignedExecutionPayloadBid)
		err    string
	}{
		{
			name: "SelfBuild",
			mutate: func(bid *gloas.SignedExecutionPayloadBid) {
				bid.Signature = infinity
			},
		},
		{
			name: "BuilderBacked",
			mutate: func(bid *gloas.SignedExecutionPayloadBid) {
				bid.Message.BuilderIndex = 1
				bid.Signature = infinity
			},
			err: "beacon block obtained with 0 fee recipient",
		},
		{
			name: "SelfBuildNonZeroValue",
			mutate: func(bid *gloas.SignedExecutionPayloadBid) {
				bid.Message.Value = 1
				bid.Signature = infinity
			},
			err: "beacon block obtained with 0 fee recipient",
		},
		{
			name: "SelfBuildNonZeroExecutionPayment",
			mutate: func(bid *gloas.SignedExecutionPayloadBid) {
				bid.Message.ExecutionPayment = 1
				bid.Signature = infinity
			},
			err: "beacon block obtained with 0 fee recipient",
		},
		{
			name:   "SelfBuildNonInfinitySignature",
			mutate: func(*gloas.SignedExecutionPayloadBid) {},
			err:    "beacon block obtained with 0 fee recipient",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			proposal := withoutPayload(gloas.BuilderIndexSelfBuild)
			signedBid := proposal.Gloas.Body.SignedExecutionPayloadBid
			signedBid.Message.FeeRecipient = bellatrix.ExecutionAddress{}
			test.mutate(signedBid)

			err := beaconblockproposal.ValidateEPBSProposal(proposal, nil)
			if test.err != "" {
				require.EqualError(t, err, test.err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateBuilderBidReadiness(t *testing.T) {
	tests := []struct {
		name      string
		readiness *providerReadiness
		proposal  *api.VersionedEPBSProposal
		err       string
		checked   bool
	}{
		{
			name:     "NoReadinessBuilder",
			proposal: withoutPayload(1),
			err:      "builder-backed ePBS proposal from provider without current preferences",
		},
		{
			name:     "NoReadinessSelfBuild",
			proposal: withoutPayload(gloas.BuilderIndexSelfBuild),
		},
		{
			name:      "NotGloas",
			readiness: &providerReadiness{},
			proposal:  &api.VersionedEPBSProposal{Version: spec.DataVersionFulu},
		},
		{
			name:      "SelfBuildUnready",
			readiness: &providerReadiness{},
			proposal:  withoutPayload(gloas.BuilderIndexSelfBuild),
		},
		{
			name:      "SelfBuildWithPayloadUnready",
			readiness: &providerReadiness{},
			proposal:  withPayload(gloas.BuilderIndexSelfBuild),
		},
		{
			name:      "BuilderReady",
			readiness: &providerReadiness{ready: true, feeRecipient: bellatrix.ExecutionAddress{0x01}},
			proposal:  withoutPayload(1),
			checked:   true,
		},
		{
			name:      "BuilderOtherFeeRecipient",
			readiness: &providerReadiness{ready: true, feeRecipient: bellatrix.ExecutionAddress{0x02}},
			proposal:  withoutPayload(1),
			err:       "builder-backed ePBS proposal does not pay the published fee recipient: bid fee recipient 0x0100000000000000000000000000000000000000, published fee recipient 0x0200000000000000000000000000000000000000",
			checked:   true,
		},
		{
			name:      "BuilderWithPayloadOtherFeeRecipient",
			readiness: &providerReadiness{ready: true, feeRecipient: bellatrix.ExecutionAddress{0x02}},
			proposal:  withPayload(1),
			err:       "builder-backed ePBS proposal does not pay the published fee recipient: bid fee recipient 0x0100000000000000000000000000000000000000, published fee recipient 0x0200000000000000000000000000000000000000",
			checked:   true,
		},
		{
			name:      "SelfBuildOtherFeeRecipient",
			readiness: &providerReadiness{ready: true, feeRecipient: bellatrix.ExecutionAddress{0x02}},
			proposal:  withoutPayload(gloas.BuilderIndexSelfBuild),
		},
		{
			name:      "BuilderUnready",
			readiness: &providerReadiness{},
			proposal:  withoutPayload(1),
			err:       "builder-backed ePBS proposal from provider without current preferences",
			checked:   true,
		},
		{
			name:      "BuilderWithPayloadUnready",
			readiness: &providerReadiness{},
			proposal:  withPayload(1),
			err:       "builder-backed ePBS proposal from provider without current preferences",
			checked:   true,
		},
		{
			name:      "BuilderBelowSelfBuildUnready",
			readiness: &providerReadiness{},
			proposal:  withoutPayload(gloas.BuilderIndex(math.MaxUint64 - 1)),
			err:       "builder-backed ePBS proposal from provider without current preferences",
			checked:   true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var readiness proposerpreferences.ProviderReadiness
			if test.readiness != nil {
				readiness = test.readiness
			}
			err := beaconblockproposal.ValidateBuilderBidReadiness(readiness, "node", 64, test.proposal)
			if test.err != "" {
				require.EqualError(t, err, test.err)
			} else {
				require.NoError(t, err)
			}
			if test.checked {
				require.Equal(t, "node", test.readiness.provider)
				require.Equal(t, phase0.Slot(64), test.readiness.slot)
				require.Equal(t, phase0.ValidatorIndex(7), test.readiness.index)
			} else if test.readiness != nil {
				require.Empty(t, test.readiness.provider)
			}
		})
	}
}

func TestBuilderIndexSelfBuildIsUint64Max(t *testing.T) {
	require.Equal(t, gloas.BuilderIndex(math.MaxUint64), gloas.BuilderIndexSelfBuild)
}

func TestRejectionReason(t *testing.T) {
	includePayload := true
	zeroFeeRecipient := withoutPayload(1)
	zeroFeeRecipient.Gloas.Body.SignedExecutionPayloadBid.Message.FeeRecipient = bellatrix.ExecutionAddress{}
	tests := []struct {
		name      string
		proposal  *api.VersionedEPBSProposal
		readiness *providerReadiness
		reason    string
	}{
		{name: "Nil", reason: "empty_response"},
		{name: "Malformed", proposal: &api.VersionedEPBSProposal{Version: spec.DataVersionGloas}, reason: "malformed_proposal"},
		{name: "ZeroFeeRecipient", proposal: zeroFeeRecipient, reason: "zero_fee_recipient"},
		{name: "BuilderPayloadIncluded", proposal: withPayload(1), reason: "builder_payload_included"},
		{name: "RequestedPayloadMissing", proposal: withoutPayload(gloas.BuilderIndexSelfBuild), reason: "requested_payload_missing"},
		{name: "ProviderNotReady", proposal: withoutPayload(1), reason: "provider_preferences_not_ready"},
		{name: "FeeRecipientMismatch", proposal: withoutPayload(1), readiness: &providerReadiness{ready: true}, reason: "fee_recipient_mismatch"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := beaconblockproposal.ValidateEPBSProposal(test.proposal, &includePayload)
			if err == nil {
				readiness := test.readiness
				if readiness == nil {
					readiness = &providerReadiness{}
				}
				err = beaconblockproposal.ValidateBuilderBidReadiness(readiness, "provider", 1, test.proposal)
			}
			require.Error(t, err)
			require.Equal(t, test.reason, beaconblockproposal.RejectionReason(err))
		})
	}
	require.Equal(t, "untrusted_builder", beaconblockproposal.RejectionReason(validateBuilderBidKey(&buildersProvider{keys: map[gloas.BuilderIndex]phase0.BLSPubKey{1: otherKey}})))
	require.Equal(t, "builder_lookup_failed", beaconblockproposal.RejectionReason(validateBuilderBidKey(&buildersProvider{err: errors.New("route not found")})))
	require.Equal(t, "invalid_proposal", beaconblockproposal.RejectionReason(errors.New("other")))
}

func TestEPBSProposalSource(t *testing.T) {
	builderURL := map[string]any{"eth-builder-url": "https://builder.example"}
	tests := []struct {
		name     string
		proposal *api.VersionedEPBSProposal
		metadata map[string]any
		source   string
	}{
		{name: "PreGloas", proposal: &api.VersionedEPBSProposal{Version: spec.DataVersionFulu}, metadata: builderURL, source: "self_build"},
		{name: "SelfBuild", proposal: withPayload(gloas.BuilderIndexSelfBuild), metadata: builderURL, source: "self_build"},
		{name: "BuilderAPI", proposal: withoutPayload(1), metadata: builderURL, source: "builder_api"},
		{name: "P2PBuilder", proposal: withoutPayload(1), source: "p2p_builder"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.source, beaconblockproposal.EPBSProposalSource(test.proposal, test.metadata))
		})
	}
}

func TestEPBSSelectionMetadata(t *testing.T) {
	tests := []struct {
		name     string
		proposal *api.VersionedEPBSProposal
		metadata map[string]any
		expected map[string]any
	}{
		{
			name:     "BuilderAPI",
			proposal: withoutPayload(1),
			metadata: map[string]any{"Eth-Builder-Url": "https://builder.example", "Eth-Consensus-Version": "gloas"},
			expected: map[string]any{
				"vouch.strategy":    "best",
				"vouch.provider":    "beacon-node-1",
				"vouch.source":      "builder_api",
				"vouch.builder_url": "https://builder.example",
			},
		},
		{
			name:     "P2PBuilder",
			proposal: withoutPayload(1),
			expected: map[string]any{
				"vouch.strategy":    "best",
				"vouch.provider":    "beacon-node-1",
				"vouch.source":      "p2p_builder",
				"vouch.builder_url": "",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.expected, beaconblockproposal.EPBSSelectionMetadata("best", "beacon-node-1", test.proposal, test.metadata))
		})
	}
}

var (
	pinnedKey = phase0.BLSPubKey{0xa1}
	otherKey  = phase0.BLSPubKey{0xb2}
)

type buildersProvider struct {
	keys       map[gloas.BuilderIndex]phase0.BLSPubKey
	nilBuilder bool
	err        error
	calls      []*api.BuildersOpts
}

func (p *buildersProvider) Builders(_ context.Context,
	opts *api.BuildersOpts,
) (
	*api.Response[map[gloas.BuilderIndex]*apiv1.Builder],
	error,
) {
	p.calls = append(p.calls, opts)
	if p.err != nil {
		return nil, p.err
	}
	data := make(map[gloas.BuilderIndex]*apiv1.Builder)
	for _, index := range opts.Indices {
		if p.nilBuilder {
			data[index] = &apiv1.Builder{Index: index}
		}
		if key, exists := p.keys[index]; exists {
			data[index] = &apiv1.Builder{Index: index, Builder: &gloas.Builder{PublicKey: key}}
		}
	}

	return &api.Response[map[gloas.BuilderIndex]*apiv1.Builder]{Data: data}, nil
}

func builderEntry(url string, keys ...phase0.BLSPubKey) *gloas.BuilderEntry {
	return &gloas.BuilderEntry{URL: []byte(url), BuilderPubkeys: keys}
}

// validateBuilderBidKey checks a bid from builder 1 won through an entry pinned to pinnedKey.
func validateBuilderBidKey(builders *buildersProvider) error {
	opts := &api.EPBSProposalOpts{Slot: 64, BuilderConfig: &gloas.BuilderConfig{Builders: []*gloas.BuilderEntry{builderEntry("https://builder.example", pinnedKey)}}}

	return beaconblockproposal.ValidateBuilderBidKey(context.Background(), zerolog.Nop(), builders, opts, &api.Response[*api.VersionedEPBSProposal]{Data: withoutPayload(1), Metadata: map[string]any{"Eth-Builder-Url": "https://builder.example"}})
}

func TestValidateBuilderBidKey(t *testing.T) {
	const (
		builderURL          = "https://builder.example"
		routeMissingWarning = "Beacon node has no builders route; accepting builder-won bid without checking its builder key"
		unmatchedWarning    = "Builder URL matches no direct builder; not checking the builder key"
	)
	tests := []struct {
		name      string
		entries   []*gloas.BuilderEntry
		builders  *buildersProvider
		noBuilder bool
		proposal  *api.VersionedEPBSProposal
		metadata  map[string]any
		err       string
		reason    string
		warning   int
		unmatched bool
		lookups   int
	}{
		{
			name:     "PinnedKey",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, otherKey, pinnedKey)},
			builders: &buildersProvider{keys: map[gloas.BuilderIndex]phase0.BLSPubKey{1: pinnedKey}},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
			lookups:  1,
		},
		{
			name:     "UnpinnedKey",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{keys: map[gloas.BuilderIndex]phase0.BLSPubKey{1: otherKey}},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
			reason:   "untrusted_builder",
			err:      "builder-backed ePBS proposal from a builder outside its entry's builder_pubkeys: builder 1 has key 0xb20000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
			lookups:  1,
		},
		{
			name:     "UnpinnedKeyWithPayload",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{keys: map[gloas.BuilderIndex]phase0.BLSPubKey{1: otherKey}},
			proposal: withPayload(1),
			metadata: map[string]any{"eth-builder-url": builderURL},
			reason:   "untrusted_builder",
			err:      "builder-backed ePBS proposal from a builder outside its entry's builder_pubkeys: builder 1 has key 0xb20000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
			lookups:  1,
		},
		{
			// Lighthouse returns the URL it parsed, so an entry without a path comes back with one.
			name:     "UnpinnedKeyNormalizedURL",
			entries:  []*gloas.BuilderEntry{builderEntry("https://Builder.example:443", pinnedKey)},
			builders: &buildersProvider{keys: map[gloas.BuilderIndex]phase0.BLSPubKey{1: otherKey}},
			metadata: map[string]any{"Eth-Builder-Url": "https://builder.example/"},
			reason:   "untrusted_builder",
			err:      "builder-backed ePBS proposal from a builder outside its entry's builder_pubkeys: builder 1 has key 0xb20000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
			lookups:  1,
		},
		{
			name:     "EmptyList",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL)},
			builders: &buildersProvider{err: errors.New("unexpected lookup")},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
		},
		{
			name:     "SharedURLKeyInOneList",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey, otherKey), builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{keys: map[gloas.BuilderIndex]phase0.BLSPubKey{1: otherKey}},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
			reason:   "untrusted_builder",
			err:      "builder-backed ePBS proposal from a builder outside its entry's builder_pubkeys: builder 1 has key 0xb20000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
			lookups:  1,
		},
		{
			name:     "SharedURLEmptyListDoesNotWaivePin",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL), builderEntry(builderURL+"/", pinnedKey)},
			builders: &buildersProvider{keys: map[gloas.BuilderIndex]phase0.BLSPubKey{1: otherKey}},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
			reason:   "untrusted_builder",
			err:      "builder-backed ePBS proposal from a builder outside its entry's builder_pubkeys: builder 1 has key 0xb20000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
			lookups:  1,
		},
		{
			name:     "P2P",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{err: errors.New("unexpected lookup")},
		},
		{
			name:      "UnmatchedURL",
			entries:   []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders:  &buildersProvider{err: errors.New("unexpected lookup")},
			metadata:  map[string]any{"Eth-Builder-Url": "https://other.example"},
			unmatched: true,
		},
		{
			name:     "UnmatchedURLNoPins",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL)},
			builders: &buildersProvider{err: errors.New("unexpected lookup")},
			metadata: map[string]any{"Eth-Builder-Url": "https://other.example"},
		},
		{
			name:     "SelfBuild",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{err: errors.New("unexpected lookup")},
			proposal: withPayload(gloas.BuilderIndexSelfBuild),
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
		},
		{
			name:     "NotGloas",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{err: errors.New("unexpected lookup")},
			proposal: &api.VersionedEPBSProposal{Version: spec.DataVersionFulu},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
		},
		{
			name:     "Malformed",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{err: errors.New("unexpected lookup")},
			proposal: &api.VersionedEPBSProposal{Version: spec.DataVersionGloas},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
			err:      "ePBS proposal has no execution payload bid",
		},
		{
			name:     "LookupFailed",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{err: errors.New("route not found")},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
			reason:   "builder_lookup_failed",
			err:      "failed to look up the builder of a builder-backed ePBS proposal: builder 1: route not found",
			lookups:  1,
		},
		{
			// A node that predates the builders route must not stop the proposal.
			name:     "RouteMissing",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{err: &api.Error{Method: "POST", Endpoint: "/eth/v1/beacon/states/head/builders", StatusCode: http.StatusNotFound}},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
			warning:  http.StatusNotFound,
			lookups:  1,
		},
		{
			name:     "RouteNotAllowed",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{err: &api.Error{Method: "POST", StatusCode: http.StatusMethodNotAllowed}},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
			warning:  http.StatusMethodNotAllowed,
			lookups:  1,
		},
		{
			name:     "RouteNotImplemented",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{err: &api.Error{Method: "POST", StatusCode: http.StatusNotImplemented}},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
			warning:  http.StatusNotImplemented,
			lookups:  1,
		},
		{
			name:     "BuilderMissingFromResponse",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{nilBuilder: true},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
			reason:   "builder_lookup_failed",
			err:      "failed to look up the builder of a builder-backed ePBS proposal: builder 1: not in the head state",
			lookups:  1,
		},
		{
			name:     "UnpinnedKeyHTTPDefaultPort",
			entries:  []*gloas.BuilderEntry{builderEntry("http://builder.example:80", pinnedKey)},
			builders: &buildersProvider{keys: map[gloas.BuilderIndex]phase0.BLSPubKey{1: otherKey}},
			metadata: map[string]any{"Eth-Builder-Url": "http://builder.example/"},
			reason:   "untrusted_builder",
			err:      "builder-backed ePBS proposal from a builder outside its entry's builder_pubkeys: builder 1 has key 0xb20000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
			lookups:  1,
		},
		{
			name:     "EmptyURL",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{err: errors.New("unexpected lookup")},
			metadata: map[string]any{"Eth-Builder-Url": ""},
		},
		{
			name:     "URLNotString",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{err: errors.New("unexpected lookup")},
			metadata: map[string]any{"Eth-Builder-Url": 1},
		},
		{
			name:     "URLInOtherMetadata",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{err: errors.New("unexpected lookup")},
			metadata: map[string]any{"Location": builderURL},
		},
		{
			name:     "UnparsableURL",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{err: errors.New("unexpected lookup")},
			metadata: map[string]any{"Eth-Builder-Url": "https://[builder.example"},

			unmatched: true,
		},
		{
			name:     "OtherPath",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL+"/a", pinnedKey)},
			builders: &buildersProvider{err: errors.New("unexpected lookup")},
			metadata: map[string]any{"Eth-Builder-Url": builderURL + "/b"},

			unmatched: true,
		},
		{
			name:     "ServerError",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{err: &api.Error{Method: "POST", Endpoint: "/eth/v1/beacon/states/head/builders", StatusCode: http.StatusInternalServerError}},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
			reason:   "builder_lookup_failed",
			err:      "failed to look up the builder of a builder-backed ePBS proposal: builder 1: POST failed with status 500",
			lookups:  1,
		},
		{
			name:     "BuilderUnknown",
			entries:  []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			builders: &buildersProvider{},
			metadata: map[string]any{"Eth-Builder-Url": builderURL},
			reason:   "builder_lookup_failed",
			err:      "failed to look up the builder of a builder-backed ePBS proposal: builder 1: not in the head state",
			lookups:  1,
		},
		{
			name:      "NoBuildersProvider",
			entries:   []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)},
			noBuilder: true,
			metadata:  map[string]any{"Eth-Builder-Url": builderURL},
			reason:    "builder_lookup_failed",
			err:       "failed to look up the builder of a builder-backed ePBS proposal: builder 1: beacon node does not provide builders",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			proposal := test.proposal
			if proposal == nil {
				proposal = withoutPayload(1)
			}
			opts := &api.EPBSProposalOpts{Slot: 64, BuilderConfig: &gloas.BuilderConfig{Builders: test.entries}}
			var builders client.BuildersProvider
			if !test.noBuilder {
				builders = test.builders
			}

			capture := logger.NewLogCapture()
			err := beaconblockproposal.ValidateBuilderBidKey(context.Background(), zerologger.Logger, builders, opts, &api.Response[*api.VersionedEPBSProposal]{Data: proposal, Metadata: test.metadata})
			if test.warning != 0 {
				require.True(t, capture.HasLog(map[string]any{
					"level":         "warn",
					"message":       routeMissingWarning,
					"builder_index": uint64(1),
					"status_code":   test.warning,
				}))
			} else {
				require.False(t, capture.HasLog(map[string]any{"message": routeMissingWarning}))
			}
			if test.err != "" {
				require.EqualError(t, err, test.err)
			} else {
				require.NoError(t, err)
			}
			if test.reason != "" {
				require.Equal(t, test.reason, beaconblockproposal.RejectionReason(err))
			}
			if test.unmatched {
				require.True(t, capture.HasLog(map[string]any{"level": "warn", "message": unmatchedWarning, "builder_index": uint64(1)}))
			} else {
				require.False(t, capture.HasLog(map[string]any{"message": unmatchedWarning}))
			}
			if test.builders != nil {
				require.Len(t, test.builders.calls, test.lookups)
				for _, call := range test.builders.calls {
					require.Equal(t, &api.BuildersOpts{State: "head", Indices: []gloas.BuilderIndex{1}}, call)
				}
			}
		})
	}

	t.Run("NilResponse", func(t *testing.T) {
		builders := &buildersProvider{err: errors.New("unexpected lookup")}
		opts := &api.EPBSProposalOpts{Slot: 64, BuilderConfig: &gloas.BuilderConfig{Builders: []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)}}}
		require.NoError(t, beaconblockproposal.ValidateBuilderBidKey(context.Background(), zerolog.Nop(), builders, opts, nil))
		require.Empty(t, builders.calls)
	})
	t.Run("NilProposal", func(t *testing.T) {
		builders := &buildersProvider{err: errors.New("unexpected lookup")}
		opts := &api.EPBSProposalOpts{Slot: 64, BuilderConfig: &gloas.BuilderConfig{Builders: []*gloas.BuilderEntry{builderEntry(builderURL, pinnedKey)}}}
		require.NoError(t, beaconblockproposal.ValidateBuilderBidKey(context.Background(), zerolog.Nop(), builders, opts, &api.Response[*api.VersionedEPBSProposal]{Metadata: map[string]any{"Eth-Builder-Url": builderURL}}))
		require.Empty(t, builders.calls)
	})
	t.Run("NoBuilderConfig", func(t *testing.T) {
		builders := &buildersProvider{err: errors.New("unexpected lookup")}
		require.NoError(t, beaconblockproposal.ValidateBuilderBidKey(context.Background(), zerolog.Nop(), builders, &api.EPBSProposalOpts{Slot: 64}, &api.Response[*api.VersionedEPBSProposal]{Data: withoutPayload(1), Metadata: map[string]any{"Eth-Builder-Url": builderURL}}))
		require.Empty(t, builders.calls)
	})
}
