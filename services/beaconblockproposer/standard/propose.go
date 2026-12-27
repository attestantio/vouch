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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/attestantio/go-block-relay/services/blockauctioneer"
	builderclient "github.com/attestantio/go-builder-client"
	builderapi "github.com/attestantio/go-builder-client/api"
	consensusclient "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	apiv1bellatrix "github.com/attestantio/go-eth2-client/api/v1/bellatrix"
	apiv1capella "github.com/attestantio/go-eth2-client/api/v1/capella"
	apiv1deneb "github.com/attestantio/go-eth2-client/api/v1/deneb"
	apiv1electra "github.com/attestantio/go-eth2-client/api/v1/electra"
	apiv1fulu "github.com/attestantio/go-eth2-client/api/v1/fulu"
	"github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/altair"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/capella"
	"github.com/attestantio/go-eth2-client/spec/deneb"
	"github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/submitter"
	"github.com/attestantio/vouch/strategies/beaconblockproposal"
	"github.com/attestantio/vouch/util"
	"github.com/pkg/errors"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"
)

// Propose proposes a block.
func (s *Service) Propose(ctx context.Context, duty *beaconblockproposer.Duty) error {
	ctx, requestID := beaconblockproposer.EnsureRequestID(ctx)
	ctx, span := otel.Tracer("attestantio.vouch.services.beaconblockproposer.standard").Start(ctx, "Propose", trace.WithAttributes(
		attribute.String("request_id", requestID),
		attribute.String("provider", "unknown"),
		attribute.String("proposal_root", "unknown"),
	))
	defer span.End()
	started := time.Now()

	slot, err := validateDuty(duty)
	if err != nil {
		monitorBeaconBlockProposalCompleted(started, slot, s.chainTime.StartOfSlot(slot), "failed")

		return err
	}
	span.SetAttributes(attribute.Int64("slot", util.SlotToInt64(slot)))
	log := s.log.With().Uint64("proposing_slot", uint64(slot)).Uint64("validator_index", uint64(duty.ValidatorIndex())).Logger()
	log.Trace().Msg("Proposing")

	graffiti, err := s.obtainGraffiti(ctx, slot, duty.ValidatorIndex())
	if err != nil {
		log.Warn().Err(err).Msg("Failed to obtain graffiti")
		graffiti = [32]byte{}
	}

	log.Trace().Dur("elapsed", time.Since(started)).Msg("Obtained graffiti")
	span.AddEvent("Ready to propose")

	if err := s.proposeBlock(ctx, duty, graffiti); err != nil {
		monitorBeaconBlockProposalCompleted(started, slot, s.chainTime.StartOfSlot(slot), "failed")

		return errors.Wrap(err, "failed to propose block")
	}

	log.Trace().Dur("elapsed", time.Since(started)).Msg("Submitted proposal")
	monitorBeaconBlockProposalCompleted(started, slot, s.chainTime.StartOfSlot(slot), "succeeded")

	return nil
}

// validateDuty validates that the information supplied to us in a duty is suitable for proposing.
func validateDuty(duty *beaconblockproposer.Duty) (phase0.Slot, error) {
	if duty == nil {
		return 0, errors.New("no duty supplied")
	}

	if duty.RANDAOReveal().IsZero() {
		return duty.Slot(), errors.New("duty missing RANDAO reveal")
	}

	if duty.Account() == nil {
		return duty.Slot(), errors.New("duty missing account")
	}

	return duty.Slot(), nil
}

// obtainGraffiti obtains the graffiti for the proposal.
func (s *Service) obtainGraffiti(ctx context.Context,
	slot phase0.Slot,
	validatorIndex phase0.ValidatorIndex,
) (
	[32]byte,
	error,
) {
	var res [32]byte

	if s.graffitiProvider == nil {
		return res, nil
	}

	graffiti, err := s.graffitiProvider.Graffiti(ctx, slot, validatorIndex)
	if err != nil {
		return res, errors.Wrap(err, "graffiti provider failed")
	}

	if bytes.Contains(graffiti, []byte("{{CLIENT}}")) {
		if nodeClientProvider, isProvider := s.proposalProvider.(consensusclient.NodeClientProvider); isProvider {
			nodeClientResponse, err := nodeClientProvider.NodeClient(ctx)
			if err != nil {
				s.log.Warn().Err(err).Msg("Failed to obtain node client; not updating graffiti")
			} else {
				graffiti = bytes.ReplaceAll(graffiti, []byte("{{CLIENT}}"), []byte(nodeClientResponse.Data))
			}
		}
	}

	copy(res[:], graffiti)

	return res, nil
}

// proposeBlock proposes a beacon block.
func (s *Service) proposeBlock(ctx context.Context,
	duty *beaconblockproposer.Duty,
	graffiti [32]byte,
) error {
	if s.chainTime.SlotToEpoch(duty.Slot()) >= s.gloasForkEpoch {
		return s.proposeEPBSBlock(ctx, duty, graffiti)
	}

	var auctionResults *blockauctioneer.Results
	var err error
	if s.blockAuctioneer != nil {
		auctionResults, err = s.auctionBlock(ctx, duty)
		if err != nil {
			s.log.Error().Err(err).Msg("Failed to auction block")
		} else {
			monitorBestBidRelayCount(len(auctionResults.Providers))
		}
	}

	proposalResponse, err := s.proposalProvider.Proposal(ctx, &api.ProposalOpts{
		Slot:               duty.Slot(),
		RandaoReveal:       duty.RANDAOReveal(),
		Graffiti:           graffiti,
		BuilderBoostFactor: &s.builderBoostFactor,
	})
	if err != nil {
		return errors.Wrap(err, "failed to obtain proposal")
	}
	proposal := proposalResponse.Data
	if proposal.Blinded {
		monitorBeaconBlockProposalSource("relay")
	} else {
		monitorBeaconBlockProposalSource("local")
	}

	if err := s.confirmProposalData(ctx, proposal, duty); err != nil {
		return err
	}

	signedProposal, err := s.signProposalData(ctx, proposal, duty)
	if err != nil {
		return err
	}

	if signedProposal.Blinded {
		providers, err := s.unblindingProviders(auctionResults)
		if err != nil {
			return err
		}
		if err := s.unblindProposal(ctx, signedProposal, providers); err != nil {
			return errors.Wrap(err, "failed to unblind block")
		}
	}

	if err := s.proposalSubmitter.SubmitProposal(ctx, &api.SubmitProposalOpts{Proposal: signedProposal}); err != nil {
		return errors.Wrap(err, "failed to submit proposal")
	}

	return nil
}

// unblindingProviders returns the relays that can unblind a proposal.
func (s *Service) unblindingProviders(auctionResults *blockauctioneer.Results) ([]builderclient.UnblindedProposalProvider, error) {
	// Select the relays to unblind the proposal.
	providers := make([]builderclient.UnblindedProposalProvider, 0, len(auctionResults.AllProviders))
	unblindingCandidates := auctionResults.Providers
	if len(unblindingCandidates) == 0 || s.unblindFromAllRelays {
		s.log.Trace().Int("providers", len(auctionResults.AllProviders)).Msg("Unblinding from all providers")
		unblindingCandidates = auctionResults.AllProviders
	}

	for _, provider := range unblindingCandidates {
		unblindedProposalProvider, isProvider := provider.(builderclient.UnblindedProposalProvider)
		if !isProvider {
			s.log.Warn().Str("provider", provider.Name()).Msg("Auctioneer cannot unblind the proposal")
			continue
		}
		providers = append(providers, unblindedProposalProvider)
	}

	if len(providers) == 0 {
		return nil, errors.New("no relays to unblind the block")
	}

	s.log.Trace().Int("providers", len(providers)).Msg("Obtained relays that can unblind the proposal")

	return providers, nil
}

// proposeEPBSBlock proposes a Gloas block.
// skipcq: GO-R1005
func (s *Service) proposeEPBSBlock(ctx context.Context,
	duty *beaconblockproposer.Duty,
	graffiti [32]byte,
) error {
	if s.executionPayloadEnvelopeSigner == nil {
		return errors.New("no execution payload envelope signer available")
	}
	if s.executionPayloadEnvelopeSubmitter == nil {
		return errors.New("no execution payload envelope submitter available")
	}
	if s.blockAuctioneer != nil {
		s.log.Warn().Msg("Ignoring configured block auctioneer on Gloas proposal path")
	}

	// A Gloas block never carries an execution payload: it commits to a bid, and the
	// payload is revealed separately as an envelope.  IncludePayload selects whether
	// that envelope travels back with the block or stays cached on the producing node,
	// so asking for it is what keeps the reveal publishable through any beacon node
	// rather than only the one that built the payload.
	includePayload := true
	builderConfig, err := s.builderConfig(ctx, duty)
	if err != nil {
		return err
	}
	proposalResponse, err := s.obtainEPBSProposal(ctx, &api.EPBSProposalOpts{
		Slot:           duty.Slot(),
		RandaoReveal:   duty.RANDAOReveal(),
		Graffiti:       graffiti,
		IncludePayload: &includePayload,
		BuilderConfig:  builderConfig,
	})
	if err != nil {
		return errors.Wrap(err, "failed to obtain ePBS proposal")
	}
	if proposalResponse == nil {
		return errors.New("beacon node returned no ePBS proposal response")
	}
	proposal := proposalResponse.Data
	if err := beaconblockproposal.ValidateEPBSProposal(proposal, &includePayload); err != nil {
		return err
	}

	if err := s.confirmEPBSProposalData(ctx, proposal, duty); err != nil {
		return err
	}

	signedBid, err := beaconblockproposal.EPBSProposalBid(proposal)
	if err != nil {
		return err
	}
	bid := signedBid.Message
	if bid.Slot != duty.Slot() {
		return errors.New("ePBS execution payload bid for incorrect slot")
	}
	parentRoot, err := proposal.ParentRoot()
	if err != nil {
		return errors.Wrap(err, "failed to obtain parent root of ePBS block proposal")
	}
	if bid.ParentBlockRoot != parentRoot {
		return errors.New("ePBS execution payload bid for incorrect parent block")
	}
	strategy := responseMetadataString(proposalResponse.Metadata, beaconblockproposer.MetadataStrategy)
	// The strategy has already named the provider stably; naming it again could remap it.
	provider := responseMetadataString(proposalResponse.Metadata, beaconblockproposer.MetadataProvider)
	source := responseMetadataString(proposalResponse.Metadata, beaconblockproposer.MetadataSource)
	if source == beaconblockproposer.SourceUnknown && bid.BuilderIndex == gloas.BuilderIndexSelfBuild {
		// The bid shows self-building for certain.  For a builder-backed bid leave the label
		// "unknown" rather than guessing from vouch.builder_url: a strategy that stops setting
		// vouch.source should show up in the metric instead of being counted under another source.
		source = beaconblockproposer.SourceSelfBuild
	}
	publicationPath := "block_only"
	if bid.BuilderIndex == gloas.BuilderIndexSelfBuild {
		publicationPath = "block_and_envelope"
	}
	builderURL := ""
	if bid.BuilderIndex != gloas.BuilderIndexSelfBuild {
		builderURL = s.echoedBuilderURL(ctx, proposalResponse.Metadata, builderConfig, bid.BuilderIndex, source)
	}
	requestedPreference := gloasRequestedPreference(builderConfig.BuilderBoostFactor)
	executionValue := "unknown"
	if proposal.ExecutionValue != nil {
		executionValue = proposal.ExecutionValue.String()
	}
	proposalRootString := "unknown"
	if proposalRoot, err := proposal.Root(); err == nil {
		proposalRootString = proposalRoot.String()
	}
	s.log.Info().
		Uint64("slot", uint64(duty.Slot())).
		Str("request_id", beaconblockproposer.RequestID(ctx)).
		Str("strategy", strategy).
		Str("selected_provider", provider).
		Str("proposal_root", proposalRootString).
		Str("source", source).
		Uint64("requested_min_bid", uint64(builderConfig.MinBid)).
		Uint64("builder_boost_factor", builderConfig.BuilderBoostFactor).
		Str("requested_preference", requestedPreference).
		Bool("value_known", proposal.ExecutionValue != nil).
		Str("execution_value", executionValue).
		Str("publication_path", publicationPath).
		Uint64("builder_index", uint64(bid.BuilderIndex)).
		Str("builder_url", loggableBuilderURL(builderURL)).
		Msg("Selected Gloas proposal")
	trace.SpanFromContext(ctx).SetAttributes(
		attribute.String("provider", provider),
		attribute.String("proposal_root", proposalRootString),
	)
	monitorGloasProposalSelection(strategy, requestedPreference, source)

	// The bid's builder index is the auction result: a self-built proposal reveals its own
	// payload envelope, whereas the winning builder of a builder-backed proposal reveals
	// the payload itself, so the block is the entirety of the duty.
	// ValidateEPBSProposal has already matched the payload to the auction result and rejected a
	// zero bid fee recipient.
	if bid.BuilderIndex != gloas.BuilderIndexSelfBuild {
		return s.proposeBuilderBackedEPBSBlock(ctx, proposal, duty, provider, builderURL)
	}

	return s.proposeSelfBuiltEPBSBlock(ctx, proposal, duty, bid, provider)
}

// echoedBuilderURL returns the builder URL to echo when publishing a builder-won proposal.  The
// beacon-APIs require the echo, so a URL that matches no requested builder is still echoed, with a
// warning.  A URL that matches a requested builder only after normalisation is echoed as Vouch
// requested it, because some beacon nodes forward only to the exact URL they requested bids from.
func (s *Service) echoedBuilderURL(ctx context.Context,
	metadata map[string]any,
	builderConfig *gloas.BuilderConfig,
	builderIndex gloas.BuilderIndex,
	source string,
) string {
	log := s.log.With().
		Str("request_id", beaconblockproposer.RequestID(ctx)).
		Uint64("builder_index", uint64(builderIndex)).
		Logger()
	builderURL, _ := metadata[beaconblockproposer.MetadataBuilderURL].(string)
	if builderURL == "" {
		if source != beaconblockproposer.SourceP2PBuilder {
			monitorBuilderURLEcho("missing")
			log.Warn().Str("source", source).Msg("Builder-backed proposal has no builder URL to echo; the proposal strategy did not pass it on")
		}

		return ""
	}
	exact := slices.ContainsFunc(builderConfig.Builders, func(builder *gloas.BuilderEntry) bool { return string(builder.URL) == builderURL })
	// Check validity before matching: the config check is looser, so a requested URL can fail it.
	parsed, valid := parsedBuilderURL(builderURL)
	if !valid {
		monitorBuilderURLEcho("invalid")
		// loggableBuilderURL returns ASCII, so the cut cannot split a UTF-8 sequence.
		loggable := loggableBuilderURL(builderURL)
		message := "Beacon node returned an invalid builder URL; not echoing it"
		if exact {
			// The fix is in the direct-builder config, not the beacon node.
			message = "Beacon node returned a requested builder URL that is invalid; not echoing it"
		}
		log.Warn().Str("builder_url", loggable[:min(len(loggable), maxLoggedInvalidBuilderURLSize)]).Int("builder_url_length", len(builderURL)).Msg(message)

		return ""
	}
	if exact {
		monitorBuilderURLEcho("exact")

		return builderURL
	}

	normalized := normalizedBuilderURL(*parsed)
	requested := make([]string, 0, len(builderConfig.Builders))
	matches := make(map[string]struct{})
	match := ""
	for _, builder := range builderConfig.Builders {
		requestedURL := string(builder.URL)
		requested = append(requested, loggableBuilderURL(requestedURL))
		// A match echoes the requested bytes, so they must pass the same check.
		if candidate, valid := parsedBuilderURL(requestedURL); valid && normalizedBuilderURL(*candidate) == normalized {
			matches[requestedURL] = struct{}{}
			match = requestedURL
		}
	}
	if len(matches) == 1 {
		monitorBuilderURLEcho("normalized")
		// Echo the URL as requested rather than as returned: Lighthouse re-serialises the URL it
		// returns, and Lodestar forwards the block only to the exact URL it requested bids from.
		return match
	}

	// An unmatched or ambiguous URL comes from one beacon node but is echoed to every node Vouch
	// publishes through, because blocks.v2 uses the echo to let a node that did not serve the request
	// forward the block.  A node that forwards sends only the builder-API submitSignedBeaconBlock
	// request, which carries the public signed block, to the URL.  blocks.v2 says it MUST NOT follow
	// redirects, and SHOULD reject private addresses when it serves callers beyond its own validator
	// clients.  Echoing the URL only to the node that returned it needs per-node options in the
	// multinode submitter, and is left to a follow-up change.
	event := log.Warn().
		Str("builder_url", loggableBuilderURL(builderURL)).
		Strs("requested_builder_urls", requested)
	if len(matches) > 1 {
		monitorBuilderURLEcho("ambiguous")
		event.Msg("Beacon node returned a builder URL that matches more than one requested builder; echoing it as returned")
	} else {
		monitorBuilderURLEcho("unmatched")
		event.Msg("Beacon node returned a builder URL that matches no requested builder; echoing it as returned")
	}

	return builderURL
}

// maxBuilderURLSize is the beacon-APIs MAX_BUILDER_URL_SIZE.
const maxBuilderURLSize = 2048

// maxLoggedInvalidBuilderURLSize bounds the log line for an invalid builder URL, which has no size limit.
const maxLoggedInvalidBuilderURLSize = 256

// parsedBuilderURL parses a builder URL returned by a beacon node.  It accepts only an absolute
// http(s) URL of printable ASCII, without spaces, within the builder URL size limit, so that echoing it cannot make
// a publication request invalid.
func parsedBuilderURL(builderURL string) (*url.URL, bool) {
	if len(builderURL) > maxBuilderURLSize {
		return nil, false
	}
	for i := range len(builderURL) {
		if builderURL[i] < 0x21 || builderURL[i] > 0x7e {
			return nil, false
		}
	}
	parsed, err := url.Parse(builderURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return nil, false
	}

	return parsed, true
}

// normalizedBuilderURL lowercases the scheme and host, drops the scheme's default port and
// writes an empty path as a slash, as Lighthouse does when it returns Eth-Builder-Url.
//
// It is no narrower because each rule covers a real case, such as a configured URL with an explicit
// :443.  It is no broader because matching every rewrite Lighthouse's URL parser makes (dot
// segments, short IPv4 and long IPv6 forms, IDNA, an empty port) would mean reimplementing the URL
// Standard, and decoding more would equate different paths such as /a%2Fb and /a/b.  A missed match
// still echoes the URL, with an "unmatched" warning that tells the operator to write the URL in
// canonical form, so it costs only Lodestar's forward.
func normalizedBuilderURL(parsed url.URL) string {
	// url.Parse has already lowercased the scheme.  An IPv6 literal's zone names a network
	// interface and can be case-sensitive, so keep its case.
	address, zoneAndPort := parsed.Host, ""
	if i := strings.Index(address, "%"); i >= 0 && strings.HasPrefix(address, "[") {
		address, zoneAndPort = address[:i], address[i:]
	}
	parsed.Host = strings.ToLower(address) + zoneAndPort
	switch parsed.Scheme {
	case "http":
		parsed.Host = strings.TrimSuffix(parsed.Host, ":80")
	case "https":
		parsed.Host = strings.TrimSuffix(parsed.Host, ":443")
	}
	if parsed.Path == "" {
		parsed.Path = "/"
	}

	return parsed.String()
}

// loggableBuilderURL keeps only a builder URL's scheme and host.  Userinfo, path, query and
// fragment can all hold credentials, and builder_index identifies the winning builder.
func loggableBuilderURL(builderURL string) string {
	if builderURL == "" {
		return ""
	}
	parsed, err := url.Parse(builderURL)
	// Without a host, url.Parse can read userinfo as part of the path or opaque value.
	if err != nil || parsed.Host == "" {
		return "<invalid>"
	}

	return (&url.URL{Scheme: parsed.Scheme, Host: parsed.Host}).String()
}

func (s *Service) obtainEPBSProposal(ctx context.Context,
	opts *api.EPBSProposalOpts,
) (
	*api.Response[*api.VersionedEPBSProposal],
	error,
) {
	payloadRequested := opts.IncludePayload != nil && *opts.IncludePayload
	ctx, span := otel.Tracer("attestantio.vouch.services.beaconblockproposer.standard").Start(ctx, "selectGloasProposal", trace.WithAttributes(
		attribute.Int64("slot", util.SlotToInt64(opts.Slot)),
		attribute.String("request_id", beaconblockproposer.RequestID(ctx)),
		attribute.String("provider", "unknown"),
		attribute.String("proposal_root", "unknown"),
		attribute.String("source", "unknown"),
		attribute.String("requested_min_bid", strconv.FormatUint(uint64(opts.BuilderConfig.MinBid), 10)),
		attribute.String("builder_boost_factor", strconv.FormatUint(opts.BuilderConfig.BuilderBoostFactor, 10)),
		attribute.String("requested_preference", gloasRequestedPreference(opts.BuilderConfig.BuilderBoostFactor)),
		attribute.Bool("payload_requested", payloadRequested),
	))
	defer span.End()

	response, err := s.proposalProvider.EPBSProposal(ctx, opts)
	if err != nil {
		recordSpanError(span, err, "failed to obtain ePBS proposal")

		return nil, err
	}
	if response != nil && response.Data != nil {
		span.SetAttributes(
			attribute.String("provider", responseMetadataString(response.Metadata, beaconblockproposer.MetadataProvider)),
			attribute.String("source", responseMetadataString(response.Metadata, beaconblockproposer.MetadataSource)),
		)
		if proposalRoot, err := response.Data.Root(); err == nil {
			span.SetAttributes(attribute.String("proposal_root", proposalRoot.String()))
		}
	}

	return response, nil
}

func responseMetadataString(metadata map[string]any, key string) string {
	value, exists := metadata[key]
	if !exists {
		return "unknown"
	}
	result, isString := value.(string)
	if !isString || result == "" {
		return "unknown"
	}
	return result
}

// recordSpanError marks span as failed without exporting endpoint details from err.
func recordSpanError(span trace.Span, err error, description string) {
	span.RecordError(errors.New(beaconblockproposer.SafeError(err)))
	span.SetStatus(codes.Error, description)
}

func gloasRequestedPreference(boost uint64) string {
	switch {
	case boost < 100:
		return "self_build_preferred"
	case boost > 100:
		return "builder_preferred"
	default:
		return "value_maximizing"
	}
}

// proposeBuilderBackedEPBSBlock signs and publishes a proposal whose payload a builder won.
// The builder reveals that payload, so there is no envelope work to do here.  A non-empty
// builderURL is echoed so that each beacon node forwards the signed block to that builder.
func (s *Service) proposeBuilderBackedEPBSBlock(ctx context.Context,
	proposal *api.VersionedEPBSProposal,
	duty *beaconblockproposer.Duty,
	provider string,
	builderURL string,
) error {
	bodyRoot, err := proposal.BodyRoot()
	if err != nil {
		return errors.Wrap(err, "failed to calculate hash tree root of ePBS block body")
	}
	signedProposal, err := s.signEPBSProposalData(ctx, proposal, duty, bodyRoot)
	if err != nil {
		return err
	}
	proposalRoot := "unknown"
	if root, err := proposal.Root(); err == nil {
		proposalRoot = root.String()
	}
	publicationAttributes := []attribute.KeyValue{
		attribute.Int64("slot", util.SlotToInt64(duty.Slot())),
		attribute.String("request_id", beaconblockproposer.RequestID(ctx)),
		attribute.String("provider", provider),
		attribute.String("proposal_root", proposalRoot),
	}
	publicationCtx, publicationSpan := otel.Tracer("attestantio.vouch.services.beaconblockproposer.standard").Start(ctx, "publishGloasBlock", trace.WithAttributes(publicationAttributes...))
	err = s.proposalSubmitter.SubmitProposal(publicationCtx, &api.SubmitProposalOpts{
		Proposal:   signedProposal,
		BuilderURL: builderURL,
	})
	if err != nil {
		recordSpanError(publicationSpan, err, "failed to submit proposal")
	}
	publicationSpan.End()
	if err != nil {
		s.log.Warn().Str("error", beaconblockproposer.SafeError(err)).Str("request_id", beaconblockproposer.RequestID(ctx)).Time("proposal_submission_completed_at", time.Now()).Msg("Failed to submit builder-backed ePBS beacon block proposal")

		return errors.Wrap(err, "failed to submit proposal")
	}
	s.log.Trace().Str("request_id", beaconblockproposer.RequestID(ctx)).Time("proposal_submission_completed_at", time.Now()).Msg("Submitted builder-backed ePBS beacon block proposal")
	monitorBeaconBlockProposalSource("builder")

	return nil
}

// proposeSelfBuiltEPBSBlock signs and publishes a proposal the beacon node built itself,
// along with the execution payload envelope that reveals its payload.
//
//nolint:godox // The FIXME below is tracked as follow-up work, not left as a loose end.
func (s *Service) proposeSelfBuiltEPBSBlock(ctx context.Context,
	proposal *api.VersionedEPBSProposal,
	duty *beaconblockproposer.Duty,
	bid *gloas.ExecutionPayloadBid,
	provider string,
) error {
	envelope, bodyRoot, err := s.epbsProposalEnvelope(proposal, bid)
	if err != nil {
		return err
	}
	log := s.log.With().
		Str("beacon_block_root", envelope.BeaconBlockRoot.String()).
		Str("request_id", beaconblockproposer.RequestID(ctx)).
		Uint64("slot", uint64(duty.Slot())).
		Logger()

	var signedProposal *api.VersionedSignedProposal
	var signature phase0.BLSSignature
	signingGroup, signingCtx := errgroup.WithContext(ctx)
	signingGroup.Go(func() error {
		var err error
		signedProposal, err = s.signEPBSProposalData(signingCtx, proposal, duty, bodyRoot)

		return err
	})
	signingGroup.Go(func() error {
		var err error
		signature, err = s.executionPayloadEnvelopeSigner.SignExecutionPayloadEnvelope(signingCtx, duty.Account(), duty.Slot(), envelope)
		if err != nil {
			return errors.Wrap(err, "failed to sign execution payload envelope")
		}

		return nil
	})
	if err := signingGroup.Wait(); err != nil {
		return err
	}
	kzgProofs, err := proposal.KZGProofs()
	if err != nil {
		return errors.Wrap(err, "failed to obtain execution payload envelope KZG proofs")
	}
	blobs, err := proposal.Blobs()
	if err != nil {
		return errors.Wrap(err, "failed to obtain execution payload envelope blobs")
	}

	publicationCtx, publicationSpan := otel.Tracer("attestantio.vouch.services.beaconblockproposer.standard").Start(ctx, "publishGloasBlock", trace.WithAttributes(
		attribute.Int64("slot", util.SlotToInt64(duty.Slot())),
		attribute.String("request_id", beaconblockproposer.RequestID(ctx)),
		attribute.String("provider", provider),
		attribute.String("proposal_root", envelope.BeaconBlockRoot.String()),
	))
	err = s.proposalSubmitter.SubmitProposal(publicationCtx, &api.SubmitProposalOpts{Proposal: signedProposal})
	if err != nil {
		recordSpanError(publicationSpan, err, "failed to submit proposal")
	}
	publicationSpan.End()
	if err != nil {
		log.Warn().Str("error", beaconblockproposer.SafeError(err)).Time("proposal_submission_completed_at", time.Now()).Msg("Failed to submit ePBS beacon block proposal")

		return errors.Wrap(err, "failed to submit proposal")
	}
	log.Trace().Time("proposal_submission_completed_at", time.Now()).Msg("Submitted ePBS beacon block proposal")

	envelopeSubmissionOpts := &api.SubmitExecutionPayloadEnvelopeOpts{
		SignedExecutionPayloadEnvelope: &spec.VersionedSignedExecutionPayloadEnvelope{
			Version: spec.DataVersionGloas,
			Gloas: &gloas.SignedExecutionPayloadEnvelope{
				Message:   envelope,
				Signature: signature,
			},
		},
		KZGProofs: kzgProofs,
		Blobs:     blobs,
	}
	if err := s.submitExecutionPayloadEnvelope(ctx, log, duty.Slot(), provider, envelopeSubmissionOpts); err != nil {
		// FIXME: The block is already published, so this is a partial failure, but it is reported as a failed proposal: the metric records "failed" and multi-instance failover deactivates this proposer.
		return err
	}
	monitorBeaconBlockProposalSource("local")

	return nil
}

const (
	// envelopeSubmissionAttempts is the number of times envelope submission is attempted.  The
	// envelope cannot be submitted by anyone else, so a failure because beacon nodes do not yet
	// know its block is retried rather than abandoned.
	envelopeSubmissionAttempts = 3
	// envelopeSubmissionRetryInterval is the delay between envelope submission attempts.
	envelopeSubmissionRetryInterval = 250 * time.Millisecond
)

// submitExecutionPayloadEnvelope submits the execution payload envelope of a published block.
// It emits exactly one terminal record on every path out, so an envelope whose submission has
// started always has a recorded outcome.
func (s *Service) submitExecutionPayloadEnvelope(ctx context.Context,
	log zerolog.Logger,
	slot phase0.Slot,
	provider string,
	opts *api.SubmitExecutionPayloadEnvelopeOpts,
) error {
	ctx, span := otel.Tracer("attestantio.vouch.services.beaconblockproposer.standard").Start(ctx, "publishExecutionPayloadEnvelope", trace.WithAttributes(
		attribute.Int64("slot", util.SlotToInt64(slot)),
		attribute.String("request_id", beaconblockproposer.RequestID(ctx)),
		attribute.String("provider", provider),
		attribute.String("proposal_root", opts.SignedExecutionPayloadEnvelope.Gloas.Message.BeaconBlockRoot.String()),
	))
	defer span.End()

	err := s.attemptExecutionPayloadEnvelopeSubmission(ctx, log, opts)
	if err != nil {
		recordSpanError(span, err, "failed to submit execution payload envelope")
		log.Warn().Str("error", beaconblockproposer.SafeError(err)).Str("status", "failed").Bool("envelope_submission_succeeded", false).Msg("Execution payload envelope submission completed")

		return errors.Wrap(err, "failed to submit execution payload envelope after block publication")
	}
	log.Trace().Bool("envelope_submission_succeeded", true).Msg("Execution payload envelope submission completed")

	return nil
}

// attemptExecutionPayloadEnvelopeSubmission submits the envelope, retrying while beacon nodes do not
// yet know its block.  It returns the final attempt's error, or the context error if the context is
// cancelled while backing off.
func (s *Service) attemptExecutionPayloadEnvelopeSubmission(ctx context.Context,
	log zerolog.Logger,
	opts *api.SubmitExecutionPayloadEnvelopeOpts,
) error {
	var err error
	for attempt := 1; attempt <= envelopeSubmissionAttempts; attempt++ {
		if attempt > 1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(envelopeSubmissionRetryInterval):
			}
		}
		log.Trace().Int("attempt", attempt).Msg("Submitting execution payload envelope")
		err = s.executionPayloadEnvelopeSubmitter.SubmitExecutionPayloadEnvelope(ctx, opts)
		if err == nil {
			log.Trace().Int("attempt", attempt).Bool("envelope_submission_succeeded", true).Msg("Execution payload envelope submission attempt completed")

			return nil
		}
		remaining := envelopeSubmissionAttempts - attempt
		retryable := isUnknownBeaconBlockError(err)
		if !retryable {
			remaining = 0
		}
		log.Warn().Str("error", beaconblockproposer.SafeError(err)).Int("attempt", attempt).Int("attempts_remaining", remaining).Bool("envelope_submission_succeeded", false).Msg("Execution payload envelope submission attempt completed")
		if !retryable {
			return err
		}
	}

	return err
}

func isUnknownBeaconBlockError(err error) bool {
	var submissionErrors *submitter.SubmissionError
	if errors.As(err, &submissionErrors) {
		for _, submissionErr := range submissionErrors.Unwrap() {
			if containsUnknownBeaconBlockError(submissionErr) {
				return true
			}
		}

		return false
	}

	return containsUnknownBeaconBlockError(err)
}

func containsUnknownBeaconBlockError(err error) bool {
	if joinedErr, isJoined := err.(interface{ Unwrap() []error }); isJoined {
		for _, childErr := range joinedErr.Unwrap() {
			if containsUnknownBeaconBlockError(childErr) {
				return true
			}
		}

		return false
	}
	if wrappedErr, isWrapped := err.(interface{ Unwrap() error }); isWrapped {
		return containsUnknownBeaconBlockError(wrappedErr.Unwrap())
	}

	var apiErr *api.Error
	if !errors.As(err, &apiErr) || (apiErr.StatusCode != http.StatusBadRequest && apiErr.StatusCode != http.StatusNotFound) {
		return false
	}

	var response struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(apiErr.Data, &response); err != nil {
		return false
	}
	message := strings.ToLower(response.Message)

	return strings.Contains(message, "block") &&
		(strings.Contains(message, "unknown") || strings.Contains(message, "not found"))
}

// epbsProposalEnvelope obtains the execution payload envelope and body root for a proposal,
// confirming that the envelope is for the proposed block and pays a fee recipient.
func (*Service) epbsProposalEnvelope(proposal *api.VersionedEPBSProposal,
	bid *gloas.ExecutionPayloadBid,
) (*gloas.ExecutionPayloadEnvelope, phase0.Root, error) {
	envelope, err := proposal.ExecutionPayloadEnvelope()
	if err != nil {
		return nil, phase0.Root{}, errors.Wrap(err, "failed to obtain execution payload envelope")
	}
	if envelope.Payload == nil {
		return nil, phase0.Root{}, errors.New("ePBS execution payload envelope has no payload")
	}
	// The bid's fee recipient is the one the strategies check, but a self-built bid pays
	// nothing: the spec requires bid.value to be zero and records no builder payment for
	// it.  The payload's own fee recipient collects the slot's priority fees and MEV, so
	// it is the one that has to be checked before this envelope is signed.
	if envelope.Payload.FeeRecipient.IsZero() {
		return nil, phase0.Root{}, errors.New("ePBS execution payload envelope has 0 fee recipient")
	}
	if envelope.BuilderIndex != bid.BuilderIndex {
		return nil, phase0.Root{}, errors.New("ePBS execution payload envelope is for incorrect builder index")
	}
	bodyRoot, err := proposal.BodyRoot()
	if err != nil {
		return nil, phase0.Root{}, errors.Wrap(err, "failed to calculate hash tree root of ePBS block body")
	}
	// Use proposal.Root() rather than hashing GloasContents.Block ourselves: the
	// generated block hasher inlines mainnet preset sizes, so it is wrong on any
	// other preset.  Root() derives the block root from the same body root that
	// is signed below, and is the same derivation the beacon node client used to
	// check the envelope, so this guard and the signature cannot disagree.
	blockRoot, err := proposal.Root()
	if err != nil {
		return nil, phase0.Root{}, errors.Wrap(err, "failed to calculate hash tree root of ePBS block")
	}
	if blockRoot != envelope.BeaconBlockRoot {
		return nil, phase0.Root{}, errors.New("ePBS execution payload envelope is for incorrect block")
	}

	return envelope, bodyRoot, nil
}

func (*Service) confirmProposalData(_ context.Context,
	proposal *api.VersionedProposal,
	duty *beaconblockproposer.Duty,
) error {
	proposalSlot, err := proposal.Slot()
	if err != nil {
		return errors.Wrap(err, "failed to obtain proposal slot")
	}
	if proposalSlot != duty.Slot() {
		return errors.New("proposal data for incorrect slot")
	}

	// RANDAO reveal can be different in DVT situations, so do not check it.  It wil have already been checked by the underlying
	// library that obtained the proposal, which is DVT-aware.

	// Graffiti can be different if the consensus nodes rewrites it, e.g. to add node version information, so do not check it.

	return nil
}

func (*Service) confirmEPBSProposalData(_ context.Context,
	proposal *api.VersionedEPBSProposal,
	duty *beaconblockproposer.Duty,
) error {
	proposalSlot, err := proposal.Slot()
	if err != nil {
		return errors.Wrap(err, "failed to obtain ePBS proposal slot")
	}
	if proposalSlot != duty.Slot() {
		return errors.New("ePBS proposal data for incorrect slot")
	}
	proposalProposerIndex, err := proposal.ProposerIndex()
	if err != nil {
		return errors.Wrap(err, "failed to obtain ePBS proposal proposer index")
	}
	if proposalProposerIndex != duty.ValidatorIndex() {
		return errors.New("ePBS proposal data for incorrect proposer index")
	}

	return nil
}

// skipcq: GO-R1005
// Complexity is due to handling all Ethereum protocol versions.
// Each version requires specific signing logic for blinded/unblinded proposals.
func (s *Service) signProposalData(ctx context.Context,
	proposal *api.VersionedProposal,
	duty *beaconblockproposer.Duty,
) (
	*api.VersionedSignedProposal,
	error,
) {
	bodyRoot, err := proposal.BodyRoot()
	if err != nil {
		return nil, errors.Wrap(err, "failed to calculate hash tree root of block body proposal")
	}

	parentRoot, err := proposal.ParentRoot()
	if err != nil {
		return nil, errors.Wrap(err, "failed to obtain parent root of block proposal")
	}

	stateRoot, err := proposal.StateRoot()
	if err != nil {
		return nil, errors.Wrap(err, "failed to obtain state root of block proposal")
	}

	sig, err := s.beaconBlockSigner.SignBeaconBlockProposal(ctx,
		duty.Account(),
		duty.Slot(),
		duty.ValidatorIndex(),
		parentRoot,
		stateRoot,
		bodyRoot)
	if err != nil {
		return nil, errors.Wrap(err, "failed to sign beacon block proposal")
	}

	signedProposal := &api.VersionedSignedProposal{
		Version:        proposal.Version,
		Blinded:        proposal.Blinded,
		ExecutionValue: proposal.ExecutionValue,
		ConsensusValue: proposal.ConsensusValue,
	}

	switch proposal.Version {
	case spec.DataVersionPhase0:
		signedProposal.Phase0 = &phase0.SignedBeaconBlock{
			Message:   proposal.Phase0,
			Signature: sig,
		}
	case spec.DataVersionAltair:
		signedProposal.Altair = &altair.SignedBeaconBlock{
			Message:   proposal.Altair,
			Signature: sig,
		}
	case spec.DataVersionBellatrix:
		if proposal.Blinded {
			signedProposal.BellatrixBlinded = &apiv1bellatrix.SignedBlindedBeaconBlock{
				Message:   proposal.BellatrixBlinded,
				Signature: sig,
			}
		} else {
			signedProposal.Bellatrix = &bellatrix.SignedBeaconBlock{
				Message:   proposal.Bellatrix,
				Signature: sig,
			}
		}
	case spec.DataVersionCapella:
		if proposal.Blinded {
			signedProposal.CapellaBlinded = &apiv1capella.SignedBlindedBeaconBlock{
				Message:   proposal.CapellaBlinded,
				Signature: sig,
			}
		} else {
			signedProposal.Capella = &capella.SignedBeaconBlock{
				Message:   proposal.Capella,
				Signature: sig,
			}
		}
	case spec.DataVersionDeneb:
		if proposal.Blinded {
			signedProposal.DenebBlinded = &apiv1deneb.SignedBlindedBeaconBlock{
				Message:   proposal.DenebBlinded,
				Signature: sig,
			}
		} else {
			signedProposal.Deneb = &apiv1deneb.SignedBlockContents{
				SignedBlock: &deneb.SignedBeaconBlock{
					Message:   proposal.Deneb.Block,
					Signature: sig,
				},
				KZGProofs: proposal.Deneb.KZGProofs,
				Blobs:     proposal.Deneb.Blobs,
			}
		}
	case spec.DataVersionElectra:
		if proposal.Blinded {
			signedProposal.ElectraBlinded = &apiv1electra.SignedBlindedBeaconBlock{
				Message:   proposal.ElectraBlinded,
				Signature: sig,
			}
		} else {
			signedProposal.Electra = &apiv1electra.SignedBlockContents{
				SignedBlock: &electra.SignedBeaconBlock{
					Message:   proposal.Electra.Block,
					Signature: sig,
				},
				KZGProofs: proposal.Electra.KZGProofs,
				Blobs:     proposal.Electra.Blobs,
			}
		}
	case spec.DataVersionFulu:
		if proposal.Blinded {
			signedProposal.FuluBlinded = &apiv1electra.SignedBlindedBeaconBlock{
				Message:   proposal.FuluBlinded,
				Signature: sig,
			}
		} else {
			signedProposal.Fulu = &apiv1fulu.SignedBlockContents{
				SignedBlock: &electra.SignedBeaconBlock{
					Message:   proposal.Fulu.Block,
					Signature: sig,
				},
				KZGProofs: proposal.Fulu.KZGProofs,
				Blobs:     proposal.Fulu.Blobs,
			}
		}
	default:
		return nil, errors.New("unhandled proposal version")
	}

	return signedProposal, nil
}

func (s *Service) signEPBSProposalData(ctx context.Context,
	proposal *api.VersionedEPBSProposal,
	duty *beaconblockproposer.Duty,
	bodyRoot phase0.Root,
) (
	*api.VersionedSignedProposal,
	error,
) {
	if proposal.Version != spec.DataVersionGloas {
		return nil, errors.New("unhandled ePBS proposal version")
	}

	parentRoot, err := proposal.ParentRoot()
	if err != nil {
		return nil, errors.Wrap(err, "failed to obtain parent root of ePBS block proposal")
	}

	stateRoot, err := proposal.StateRoot()
	if err != nil {
		return nil, errors.Wrap(err, "failed to obtain state root of ePBS block proposal")
	}

	sig, err := s.beaconBlockSigner.SignBeaconBlockProposal(ctx,
		duty.Account(),
		duty.Slot(),
		duty.ValidatorIndex(),
		parentRoot,
		stateRoot,
		bodyRoot)
	if err != nil {
		return nil, errors.Wrap(err, "failed to sign ePBS beacon block proposal")
	}

	block := proposal.Gloas
	if proposal.ExecutionPayloadIncluded {
		block = proposal.GloasContents.Block
	}

	return &api.VersionedSignedProposal{
		Version:        proposal.Version,
		ExecutionValue: proposal.ExecutionValue,
		ConsensusValue: proposal.ConsensusValue,
		Gloas: &gloas.SignedBeaconBlock{
			Message:   block,
			Signature: sig,
		},
	}, nil
}

func (s *Service) auctionBlock(ctx context.Context,
	duty *beaconblockproposer.Duty,
) (
	*blockauctioneer.Results,
	error,
) {
	hash, height := s.executionChainHeadProvider.ExecutionChainHead(ctx)
	s.log.Trace().Str("hash", fmt.Sprintf("%#x", hash)).Uint64("height", height).Msg("Current execution chain state")
	auctionResults, err := s.blockAuctioneer.AuctionBlock(ctx,
		duty.Slot(),
		hash,
		util.ValidatorPubkey(duty.Account()))
	if err != nil {
		return nil, err
	}

	if e := s.log.Trace(); e.Enabled() {
		data, err := json.Marshal(auctionResults)
		if err == nil {
			e.RawJSON("results", data).Msg("Auction complete")
		}
	}

	return auctionResults, nil
}

// skipcq: GO-R1005
// Complexity is due to handling all Ethereum protocol versions.
// Each version requires specific logic to convert blinded to unblinded blocks.
func (s *Service) unblindProposal(ctx context.Context,
	proposal *api.VersionedSignedProposal,
	providers []builderclient.UnblindedProposalProvider,
) error {
	// We do not create a cancelable context, as if we do cancel the later-returning providers they will mark themselves
	// as failed even if they are just running a little slow, which isn't a useful thing to do.  Instead, we use a
	// semaphore to track if a signed block has been returned by any provider.
	sem := semaphore.NewWeighted(1)

	respCh := make(chan *api.VersionedSignedProposal, 1)
	var wg sync.WaitGroup
	for _, provider := range providers {
		wg.Add(1)
		go func(ctx context.Context, provider builderclient.UnblindedProposalProvider, ch chan *api.VersionedSignedProposal) {
			defer wg.Done()

			log := s.log.With().Str("provider", provider.Address()).Logger()
			log.Trace().Msg("Unblinding block with provider")

			// As we cannot fall back we move to a retry system.
			retryInterval := 250 * time.Millisecond

			var signedProposalResponse *builderapi.Response[*api.VersionedSignedProposal]
			var err error
			for retries := 3; retries > 0; retries-- {
				// Unblind the blinded block.
				signedProposalResponse, err = provider.UnblindProposal(ctx, &builderapi.UnblindProposalOpts{
					Proposal: &api.VersionedSignedBlindedProposal{
						Version:   proposal.Version,
						Bellatrix: proposal.BellatrixBlinded,
						Capella:   proposal.CapellaBlinded,
						Deneb:     proposal.DenebBlinded,
						Electra:   proposal.ElectraBlinded,
						Fulu:      proposal.FuluBlinded,
					},
				})

				if !sem.TryAcquire(1) {
					// We failed to acquire the semaphore, which means another relay has responded already.
					// As such, we can leave without going any further.
					log.Trace().Msg("Another relay has already responded")
					return
				}
				sem.Release(1)

				if err != nil {
					log.Debug().Err(err).Int("retries", retries).Msg("Failed to unblind block")
					if strings.Contains(err.Error(), "POST failed with status 400") {
						log.Debug().Msg("Responded with 400; not trying again as relay does not know of the payload")
						return
					}
					time.Sleep(retryInterval)
					continue
				}
				break
			}
			if signedProposalResponse == nil {
				log.Debug().Msg("No signed block received")
				return
			}

			log.Trace().Msg("Unblinded block")
			// Acquire the semaphore to confirm that a block has been received.
			// Use TryAcquire in case two providers return the block at the same time.
			sem.TryAcquire(1)
			ch <- signedProposalResponse.Data
		}(ctx, provider, respCh)
	}
	// Close the channel once every provider has finished, so that we do not wait for a block that cannot arrive.
	go func() {
		wg.Wait()
		close(respCh)
	}()

	select {
	case <-ctx.Done():
		s.log.Warn().Msg("Failed to obtain unblinded block")
		return errors.New("failed to obtain unblinded block")
	case signedBlock, ok := <-respCh:
		if !ok {
			s.log.Warn().Msg("Failed to obtain unblinded block")
			return errors.New("failed to obtain unblinded block")
		}
		if e := s.log.Trace(); e.Enabled() {
			data, err := json.Marshal(signedBlock)
			if err == nil {
				e.RawJSON("signed_block", data).Msg("Recomposed block to submit")
			}
		}
		switch proposal.Version {
		case spec.DataVersionBellatrix:
			proposal.BellatrixBlinded = nil
			proposal.Bellatrix = signedBlock.Bellatrix
		case spec.DataVersionCapella:
			proposal.CapellaBlinded = nil
			proposal.Capella = signedBlock.Capella
		case spec.DataVersionDeneb:
			proposal.DenebBlinded = nil
			proposal.Deneb = signedBlock.Deneb
		case spec.DataVersionElectra:
			proposal.ElectraBlinded = nil
			proposal.Electra = signedBlock.Electra
		case spec.DataVersionFulu:
			proposal.FuluBlinded = nil
			proposal.Fulu = signedBlock.Fulu
		default:
			return fmt.Errorf("unsupported version %v", proposal.Version)
		}
		proposal.Blinded = false

		return nil
	}
}
