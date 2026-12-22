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

// Package beaconblockproposal provides validation shared by proposal selection and publication.
package beaconblockproposal

import (
	"context"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strings"

	client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/proposerpreferences"
	"github.com/attestantio/vouch/util"
	"github.com/pkg/errors"
	"github.com/rs/zerolog"
)

var (
	errNoProposal              = errors.New("beacon node returned no ePBS proposal")
	errRequestedPayloadMissing = errors.New("ePBS proposal excludes requested execution payload")
	errMalformedProposal       = errors.New("ePBS proposal has no execution payload bid")
	errZeroFeeRecipient        = errors.New("beacon block obtained with 0 fee recipient")
	errBuilderPayloadIncluded  = errors.New("builder-backed ePBS proposal carries an execution payload")
	errProviderNotReady        = errors.New("builder-backed ePBS proposal from provider without current preferences")
	errFeeRecipientMismatch    = errors.New("builder-backed ePBS proposal does not pay the published fee recipient")
	errUntrustedBuilder        = errors.New("builder-backed ePBS proposal from a builder outside its entry's builder_pubkeys")
	errBuilderLookupFailed     = errors.New("failed to look up the builder of a builder-backed ePBS proposal")
)

// RejectionReason returns the bounded telemetry label for an error from ValidateEPBSProposal,
// ValidateBuilderBidReadiness or ValidateBuilderBidKey.
func RejectionReason(err error) string {
	switch {
	case errors.Is(err, errNoProposal):
		return "empty_response"
	case errors.Is(err, errRequestedPayloadMissing):
		return "requested_payload_missing"
	case errors.Is(err, errMalformedProposal):
		return "malformed_proposal"
	case errors.Is(err, errZeroFeeRecipient):
		return "zero_fee_recipient"
	case errors.Is(err, errBuilderPayloadIncluded):
		return "builder_payload_included"
	case errors.Is(err, errProviderNotReady):
		return "provider_preferences_not_ready"
	case errors.Is(err, errFeeRecipientMismatch):
		return "fee_recipient_mismatch"
	case errors.Is(err, errUntrustedBuilder):
		return "untrusted_builder"
	case errors.Is(err, errBuilderLookupFailed):
		return "builder_lookup_failed"
	default:
		return "invalid_proposal"
	}
}

// ValidateEPBSProposal confirms that an ePBS proposal is usable.  A requested execution payload
// is required only of a self-built Gloas proposal, and a builder-backed one must not carry it.
func ValidateEPBSProposal(proposal *api.VersionedEPBSProposal, includePayload *bool) error {
	if proposal == nil {
		return errNoProposal
	}
	payloadRequested := includePayload != nil && *includePayload
	if proposal.Version != spec.DataVersionGloas {
		if payloadRequested && !proposal.ExecutionPayloadIncluded {
			return errRequestedPayloadMissing
		}

		return nil
	}

	signedBid, err := EPBSProposalBid(proposal)
	if err != nil {
		return err
	}
	bid := signedBid.Message
	// A self-built bid pays nothing, so it may leave its fee recipient unset.  The payload
	// envelope's own fee recipient is checked before signing.
	selfBuiltWithoutPayment := bid.BuilderIndex == gloas.BuilderIndexSelfBuild &&
		bid.Value == 0 &&
		bid.ExecutionPayment == 0 &&
		signedBid.Signature.IsInfinity()
	if bid.FeeRecipient.IsZero() && !selfBuiltWithoutPayment {
		return errZeroFeeRecipient
	}

	return validateEPBSPayload(bid.BuilderIndex, proposal.ExecutionPayloadIncluded, payloadRequested)
}

// EPBSProposalBid returns the signed execution payload bid of a Gloas proposal.
func EPBSProposalBid(proposal *api.VersionedEPBSProposal) (*gloas.SignedExecutionPayloadBid, error) {
	block := proposal.Gloas
	if proposal.ExecutionPayloadIncluded {
		if proposal.GloasContents == nil {
			return nil, errMalformedProposal
		}
		block = proposal.GloasContents.Block
	}
	if block == nil || block.Body == nil || block.Body.SignedExecutionPayloadBid == nil || block.Body.SignedExecutionPayloadBid.Message == nil {
		return nil, errMalformedProposal
	}

	return block.Body.SignedExecutionPayloadBid, nil
}

// EPBSProposalValue returns an ePBS proposal's total value, or nil when its execution value is unknown.
// go-eth2-client counts an unknown execution value as zero in Value(), which would rank an
// unverified proposal against a known zero.
func EPBSProposalValue(proposal *api.VersionedEPBSProposal) *big.Int {
	if proposal == nil || proposal.ExecutionValue == nil {
		return nil
	}

	return proposal.Value()
}

// EPBSProposalSource returns the bounded source label of an ePBS proposal's execution payload bid.
func EPBSProposalSource(proposal *api.VersionedEPBSProposal, metadata map[string]any) string {
	// A proposal from before Gloas carries no bid, so there was no auction and the beacon node
	// built it itself.  ValidateEPBSProposal has already rejected a Gloas proposal with no bid,
	// so a missing bid here can only be that pre-Gloas case.
	if signedBid, err := EPBSProposalBid(proposal); err != nil || signedBid.Message.BuilderIndex == gloas.BuilderIndexSelfBuild {
		return beaconblockproposer.SourceSelfBuild
	}
	if beaconblockproposer.BuilderURLPresent(metadata) {
		return beaconblockproposer.SourceBuilderAPI
	}

	return beaconblockproposer.SourceP2PBuilder
}

// EPBSSelectionMetadata returns the response metadata that a strategy passes to the proposer for the
// ePBS proposal it selected.
func EPBSSelectionMetadata(strategy string,
	provider string,
	proposal *api.VersionedEPBSProposal,
	responseMetadata map[string]any,
) map[string]any {
	return map[string]any{
		beaconblockproposer.MetadataStrategy:   strategy,
		beaconblockproposer.MetadataProvider:   provider,
		beaconblockproposer.MetadataSource:     EPBSProposalSource(proposal, responseMetadata),
		beaconblockproposer.MetadataBuilderURL: beaconblockproposer.BuilderURL(responseMetadata),
	}
}

// validateEPBSPayload matches a Gloas proposal's payload to its auction result.  The beacon node
// cannot return a builder's payload, so only a self-built proposal can carry the requested one.
func validateEPBSPayload(builderIndex gloas.BuilderIndex, payloadIncluded bool, payloadRequested bool) error {
	if builderIndex != gloas.BuilderIndexSelfBuild {
		if payloadIncluded {
			return errBuilderPayloadIncluded
		}

		return nil
	}
	if payloadRequested && !payloadIncluded {
		return errRequestedPayloadMissing
	}

	return nil
}

// ValidateBuilderBidReadiness rejects a builder-backed Gloas proposal from a provider that has not
// accepted the current proposer preferences, or whose bid does not pay the fee recipient in them.
// Self-built proposals are always accepted.
// Without readiness no provider is ready, so builder-backed proposals are rejected.
// The proposal must already have passed ValidateEPBSProposal.
func ValidateBuilderBidReadiness(readiness proposerpreferences.ProviderReadiness,
	provider string,
	slot phase0.Slot,
	proposal *api.VersionedEPBSProposal,
) error {
	if proposal.Version != spec.DataVersionGloas {
		return nil
	}
	block := proposal.Gloas
	if proposal.ExecutionPayloadIncluded {
		block = proposal.GloasContents.Block
	}
	bid := block.Body.SignedExecutionPayloadBid.Message
	if bid.BuilderIndex == gloas.BuilderIndexSelfBuild {
		return nil
	}
	if readiness == nil {
		return errProviderNotReady
	}
	feeRecipient, ready := readiness.ReadyFeeRecipient(provider, slot, block.ProposerIndex)
	if !ready {
		return errProviderNotReady
	}
	// Every bid, P2P or direct, must pay the fee recipient in the proposer preferences.
	if bid.FeeRecipient != feeRecipient {
		return fmt.Errorf("%w: bid fee recipient %s, published fee recipient %s", errFeeRecipientMismatch, bid.FeeRecipient, feeRecipient)
	}

	return nil
}

// ValidateBuilderBidKey rejects a builder-won Gloas proposal whose builder is outside the non-empty
// builder_pubkeys of an entry its Eth-Builder-Url names.  The bid carries only the builder index,
// so builders resolves it to a key.  A failed lookup rejects the proposal: a non-empty list is the
// operator's pin, and an unverified builder must not pass it.  The exception is a beacon node
// without the builders route, which must not stop the proposal: its bid is accepted with a
// warning, leaving the pin to the beacon node.  P2P bids and URLs that name no entry are not
// checked.
func ValidateBuilderBidKey(ctx context.Context,
	log zerolog.Logger,
	builders client.BuildersProvider,
	opts *api.EPBSProposalOpts,
	response *api.Response[*api.VersionedEPBSProposal],
) error {
	if response == nil || response.Data == nil || response.Data.Version != spec.DataVersionGloas || opts.BuilderConfig == nil {
		return nil
	}
	signedBid, err := EPBSProposalBid(response.Data)
	if err != nil {
		return err
	}
	if signedBid.Message.BuilderIndex == gloas.BuilderIndexSelfBuild {
		return nil
	}
	builderIndex := signedBid.Message.BuilderIndex
	pinned, matched := pinnedEntries(opts.BuilderConfig, response.Metadata)
	if !matched && beaconblockproposer.BuilderURLPresent(response.Metadata) && slices.ContainsFunc(opts.BuilderConfig.Builders, func(entry *gloas.BuilderEntry) bool {
		return len(entry.BuilderPubkeys) > 0
	}) {
		// The URL is not logged: it comes from the beacon node and may hold credentials.
		log.Warn().Uint64("builder_index", uint64(builderIndex)).Msg("Builder URL matches no direct builder; not checking the builder key")
	}
	if len(pinned) == 0 {
		return nil
	}
	if builders == nil {
		return fmt.Errorf("%w: builder %d: beacon node does not provide builders", errBuilderLookupFailed, builderIndex)
	}
	// An index is reused only after its builder has exited and withdrawn, so the head state names
	// the same builder as the proposal's parent for any bid that could be valid.
	buildersResponse, err := builders.Builders(ctx, &api.BuildersOpts{State: "head", Indices: []gloas.BuilderIndex{builderIndex}})
	if status := util.RouteMissingStatus(err); status != 0 {
		log.Warn().Uint64("builder_index", uint64(builderIndex)).Int("status_code", status).Msg("Beacon node has no builders route; accepting builder-won bid without checking its builder key")

		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: builder %d: %w", errBuilderLookupFailed, builderIndex, err)
	}
	builder := buildersResponse.Data[builderIndex]
	if builder == nil || builder.Builder == nil {
		return fmt.Errorf("%w: builder %d: not in the head state", errBuilderLookupFailed, builderIndex)
	}
	for _, entry := range pinned {
		if !slices.Contains(entry.BuilderPubkeys, builder.Builder.PublicKey) {
			return fmt.Errorf("%w: builder %d has key %#x", errUntrustedBuilder, builderIndex, builder.Builder.PublicKey)
		}
	}

	return nil
}

// pinnedEntries returns the entries with a non-empty builder_pubkeys that the response's
// Eth-Builder-Url names, and whether the URL names any entry.  The URL can name several entries,
// and each one's list applies.
func pinnedEntries(config *gloas.BuilderConfig, metadata map[string]any) ([]*gloas.BuilderEntry, bool) {
	pinned := make([]*gloas.BuilderEntry, 0)
	matched := false
	for key, value := range metadata {
		if !strings.EqualFold(key, "Eth-Builder-Url") {
			continue
		}
		builderURL, _ := value.(string)
		for _, entry := range config.Builders {
			if !sameBuilderURL(string(entry.URL), builderURL) {
				continue
			}
			matched = true
			if len(entry.BuilderPubkeys) > 0 {
				pinned = append(pinned, entry)
			}
		}
	}

	return pinned, matched
}

// sameBuilderURL reports whether two builder URLs are equal once normalized the way Lighthouse
// re-serializes Eth-Builder-Url.
func sameBuilderURL(a string, b string) bool {
	normalizedA, validA := normalizedBuilderURL(a)
	normalizedB, validB := normalizedBuilderURL(b)

	return validA && validB && normalizedA == normalizedB
}

// normalizedBuilderURL lowercases the scheme and host, drops the scheme's default port and writes
// an empty path as a slash.
func normalizedBuilderURL(builderURL string) (string, bool) {
	parsed, err := url.Parse(builderURL)
	if err != nil || parsed.Host == "" {
		return "", false
	}
	// url.Parse has already lowercased the scheme.
	parsed.Host = strings.ToLower(parsed.Host)
	switch parsed.Scheme {
	case "http":
		parsed.Host = strings.TrimSuffix(parsed.Host, ":80")
	case "https":
		parsed.Host = strings.TrimSuffix(parsed.Host, ":443")
	}
	if parsed.Path == "" {
		parsed.Path = "/"
	}

	return parsed.String(), true
}
