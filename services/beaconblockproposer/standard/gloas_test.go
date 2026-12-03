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

package standard_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	mockblockauctioneer "github.com/attestantio/go-block-relay/services/blockauctioneer/mock"
	consensusapi "github.com/attestantio/go-eth2-client/api"
	mockconsensusclient "github.com/attestantio/go-eth2-client/mock"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/deneb"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/beaconblockproposer/standard"
	"github.com/attestantio/vouch/services/cache"
	mockcache "github.com/attestantio/vouch/services/cache/mock"
	"github.com/attestantio/vouch/services/chaintime"
	"github.com/attestantio/vouch/services/metrics"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	prometheusmetrics "github.com/attestantio/vouch/services/metrics/prometheus"
	"github.com/attestantio/vouch/services/signer"
	mocksigner "github.com/attestantio/vouch/services/signer/mock"
	"github.com/attestantio/vouch/services/submitter"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	e2types "github.com/wealdtech/go-eth2-types/v2"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// skipcq: GO-R1005
func TestProposeGloas(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name                       string
		executionPayloadIncluded   bool
		nilProposalResponse        bool
		nilProposalData            bool
		blockAuctioneer            bool
		proposerIndexMismatch      bool
		builderIndexMismatch       bool
		foreignBuilderIndex        bool
		envelopeRootMismatch       bool
		envelopePayloadMissing     bool
		envelopeZeroFeeRecipient   bool
		bidZeroFeeRecipient        bool
		bidInfinitySignature       bool
		executionPayloadBidMissing bool
		envelopeSignerErr          error
		proposalSubmitterErr       error
		envelopeSubmitterErr       error
		envelopeSubmissionAttempts int
		cancelEnvelopeSubmission   bool
		forkEpochAtConstruction    phase0.Epoch
		err                        string
	}{
		{
			name:                     "PayloadIncluded",
			executionPayloadIncluded: true,
		},
		{
			name:                "NilProposalResponse",
			nilProposalResponse: true,
			err:                 "failed to propose block: beacon node returned no ePBS proposal response",
		},
		{
			name:            "NilProposalData",
			nilProposalData: true,
			err:             "failed to propose block: beacon node returned no ePBS proposal",
		},
		{
			name:                     "ConfiguredAuctioneer",
			executionPayloadIncluded: true,
			blockAuctioneer:          true,
		},
		{
			name:                     "MismatchedProposerIndex",
			executionPayloadIncluded: true,
			proposerIndexMismatch:    true,
			err:                      "failed to propose block: ePBS proposal data for incorrect proposer index",
		},
		{
			name:                     "MismatchedEnvelopeBuilderIndex",
			executionPayloadIncluded: true,
			builderIndexMismatch:     true,
			err:                      "failed to propose block: ePBS execution payload envelope is for incorrect builder index",
		},
		{
			name:                     "ForeignBuilderIndex",
			executionPayloadIncluded: true,
			foreignBuilderIndex:      true,
			err:                      "failed to propose block: builder-backed ePBS proposal carries an execution payload",
		},
		{
			name:                     "MissingEnvelopePayload",
			executionPayloadIncluded: true,
			envelopePayloadMissing:   true,
			err:                      "failed to propose block: ePBS execution payload envelope has no payload",
		},
		{
			name:                     "ZeroPayloadFeeRecipient",
			executionPayloadIncluded: true,
			envelopeZeroFeeRecipient: true,
			err:                      "failed to propose block: ePBS execution payload envelope has 0 fee recipient",
		},
		{
			name:                     "ZeroBidFeeRecipient",
			executionPayloadIncluded: true,
			bidZeroFeeRecipient:      true,
			err:                      "failed to propose block: beacon block obtained with 0 fee recipient",
		},
		{
			name:                     "ZeroBidFeeRecipientUnpaidSelfBuild",
			executionPayloadIncluded: true,
			bidZeroFeeRecipient:      true,
			bidInfinitySignature:     true,
		},
		{
			name:                       "MissingExecutionPayloadBid",
			executionPayloadIncluded:   true,
			executionPayloadBidMissing: true,
			err:                        "failed to propose block: ePBS proposal has no execution payload bid",
		},
		{
			name:                     "BuilderBackedZeroFeeRecipient",
			executionPayloadIncluded: false,
			err:                      "failed to propose block: beacon block obtained with 0 fee recipient",
		},
		{
			name:                     "MismatchedEnvelopeRoot",
			executionPayloadIncluded: true,
			envelopeRootMismatch:     true,
			err:                      "failed to propose block: ePBS execution payload envelope is for incorrect block",
		},
		{
			name:                     "EnvelopeSigningFailure",
			executionPayloadIncluded: true,
			envelopeSignerErr:        errors.New("envelope signing failed"),
			err:                      "failed to propose block: failed to sign execution payload envelope: envelope signing failed",
		},
		{
			name:                     "ProposalSubmissionFailure",
			executionPayloadIncluded: true,
			proposalSubmitterErr:     errors.New("proposal submission failed"),
			err:                      "failed to propose block: failed to submit proposal: proposal submission failed",
		},
		{
			name:                       "EnvelopeSubmissionFailure",
			executionPayloadIncluded:   true,
			envelopeSubmitterErr:       errors.New("envelope submission failed"),
			envelopeSubmissionAttempts: 1,
			err:                        "failed to propose block: failed to submit execution payload envelope after block publication: envelope submission failed",
		},
		{
			name:                     "InvalidEnvelopeSubmissionFailure",
			executionPayloadIncluded: true,
			envelopeSubmitterErr: &consensusapi.Error{
				StatusCode: 400,
				Data:       []byte(`{"code":400,"message":"invalid envelope signature"}`),
			},
			envelopeSubmissionAttempts: 1,
			err:                        `failed to propose block: failed to submit execution payload envelope after block publication:  failed with status 400: {"code":400,"message":"invalid envelope signature"}`,
		},
		{
			name:                     "UnknownBlockEnvelopeSubmissionFailure",
			executionPayloadIncluded: true,
			envelopeSubmitterErr: errors.Join(
				errors.New("failed to submit execution payload envelope"),
				&consensusapi.Error{
					StatusCode: 400,
					Data:       []byte(`{"code":400,"message":"unknown beacon block"}`),
				},
			),
			envelopeSubmissionAttempts: 3,
			err: "failed to propose block: failed to submit execution payload envelope after block publication: " +
				"failed to submit execution payload envelope\n failed with status 400: {\"code\":400,\"message\":\"unknown beacon block\"}",
		},
		{
			name:                     "UnknownBlockMultinodeEnvelopeSubmissionFailure",
			executionPayloadIncluded: true,
			envelopeSubmitterErr: submitter.NewSubmissionError(
				errors.Join(
					errors.New("failed to submit execution payload envelope"),
					&consensusapi.Error{
						StatusCode: 400,
						Data:       []byte(`{"code":400,"message":"unknown beacon block"}`),
					},
				),
				errors.Join(
					errors.New("failed to submit execution payload envelope"),
					&consensusapi.Error{
						StatusCode: 404,
						Data:       []byte(`{"code":404,"message":"beacon block not found"}`),
					},
				),
			),
			envelopeSubmissionAttempts: 3,
			err: "failed to propose block: failed to submit execution payload envelope after block publication: " +
				"failed to submit execution payload envelope\n failed with status 400: {\"code\":400,\"message\":\"unknown beacon block\"}\n" +
				"failed to submit execution payload envelope\n failed with status 404: {\"code\":404,\"message\":\"beacon block not found\"}",
		},
		{
			name:                     "MixedEnvelopeSubmissionFailure",
			executionPayloadIncluded: true,
			envelopeSubmitterErr: submitter.NewSubmissionError(
				errors.Join(
					errors.New("failed to submit execution payload envelope"),
					&consensusapi.Error{
						StatusCode: 400,
						Data:       []byte(`{"code":400,"message":"unknown beacon block"}`),
					},
				),
				errors.New("invalid envelope signature"),
			),
			envelopeSubmissionAttempts: 3,
			err: "failed to propose block: failed to submit execution payload envelope after block publication: " +
				"failed to submit execution payload envelope\n failed with status 400: {\"code\":400,\"message\":\"unknown beacon block\"}\ninvalid envelope signature",
		},
		{
			name:                     "UnknownBlockAndTimeoutEnvelopeSubmissionFailure",
			executionPayloadIncluded: true,
			envelopeSubmitterErr: submitter.NewSubmissionError(
				&consensusapi.Error{
					StatusCode: 404,
					Data:       []byte(`{"code":404,"message":"beacon block not found"}`),
				},
				errors.New("no successful submissions before timeout"),
			),
			envelopeSubmissionAttempts: 3,
			err: "failed to propose block: failed to submit execution payload envelope after block publication: " +
				" failed with status 404: {\"code\":404,\"message\":\"beacon block not found\"}\nno successful submissions before timeout",
		},
		{
			name:                     "CanceledEnvelopeSubmissionBackoff",
			executionPayloadIncluded: true,
			envelopeSubmitterErr: &consensusapi.Error{
				StatusCode: 404,
				Data:       []byte(`{"code":404,"message":"beacon block not found"}`),
			},
			cancelEnvelopeSubmission: true,
			err:                      "failed to propose block: failed to submit execution payload envelope after block publication: context canceled",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			capture := logger.NewLogCapture()
			proposalClient, err := mockconsensusclient.New(ctx)
			require.NoError(t, err)
			proposalClient.ProposalFunc = func(context.Context, *consensusapi.ProposalOpts) (*consensusapi.Response[*consensusapi.VersionedProposal], error) {
				return nil, errors.New("legacy proposal endpoint called")
			}
			responseClient, err := mockconsensusclient.New(ctx)
			require.NoError(t, err)
			var epbsOpts *consensusapi.EPBSProposalOpts
			var responseProposal *consensusapi.VersionedEPBSProposal
			proposalClient.EPBSProposalFunc = func(ctx context.Context, opts *consensusapi.EPBSProposalOpts) (*consensusapi.Response[*consensusapi.VersionedEPBSProposal], error) {
				epbsOpts = opts
				if test.nilProposalResponse {
					return nil, nil
				}
				if test.nilProposalData {
					return &consensusapi.Response[*consensusapi.VersionedEPBSProposal]{}, nil
				}
				responseOpts := *opts
				responseOpts.IncludePayload = &test.executionPayloadIncluded

				response, err := responseClient.EPBSProposal(ctx, &responseOpts)
				if err == nil && response.Data.ExecutionPayloadIncluded {
					if test.proposerIndexMismatch {
						response.Data.GloasContents.Block.ProposerIndex++
					}
					response.Data.GloasContents.KZGProofs = []deneb.KZGProof{{0x04}}
					response.Data.GloasContents.Blobs = []deneb.Blob{{0x05}}
					setSelfBuildProposal(t, response.Data)
					if test.bidZeroFeeRecipient {
						executionPayloadBid(t, response.Data).FeeRecipient = bellatrix.ExecutionAddress{}
					}
					if test.bidInfinitySignature {
						response.Data.GloasContents.Block.Body.SignedExecutionPayloadBid.Signature = phase0.BLSSignature{0xc0}
					}
					bodyRoot, err := response.Data.GloasContents.Block.Body.HashTreeRoot()
					require.NoError(t, err)
					convertedBodyRoot := phase0.Root(bodyRoot)
					response.Data.BeaconBlockBodyRoot = &convertedBodyRoot
					blockRoot, err := response.Data.GloasContents.Block.HashTreeRoot()
					require.NoError(t, err)
					response.Data.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot = blockRoot
					if test.envelopeRootMismatch {
						response.Data.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot[0] ^= 0xff
					}
					if test.builderIndexMismatch {
						response.Data.GloasContents.ExecutionPayloadEnvelope.BuilderIndex++
					}
					if test.foreignBuilderIndex {
						response.Data.GloasContents.Block.Body.SignedExecutionPayloadBid.Message.BuilderIndex++
						response.Data.GloasContents.ExecutionPayloadEnvelope.BuilderIndex = response.Data.GloasContents.Block.Body.SignedExecutionPayloadBid.Message.BuilderIndex
					}
					if test.envelopePayloadMissing {
						response.Data.GloasContents.ExecutionPayloadEnvelope.Payload = nil
					}
					if test.envelopeZeroFeeRecipient {
						response.Data.GloasContents.ExecutionPayloadEnvelope.Payload.FeeRecipient = bellatrix.ExecutionAddress{}
					}
					if test.executionPayloadBidMissing {
						response.Data.GloasContents.Block.Body.SignedExecutionPayloadBid = nil
					}
				}
				if err == nil {
					responseProposal = response.Data
				}
				return response, err
			}

			proposalSubmitter := &capturingProposalSubmitter{err: test.proposalSubmitterErr}
			signer := mocksigner.New()
			signature := phase0.BLSSignature{0x01}
			blockSigner := &capturingBeaconBlockSigner{signature: signature}
			envelopeSignature := phase0.BLSSignature{0x03}
			envelopeSigner := &capturingExecutionPayloadEnvelopeSigner{signature: envelopeSignature, err: test.envelopeSignerErr}
			envelopeSubmitter := &capturingExecutionPayloadEnvelopeSubmitter{err: test.envelopeSubmitterErr}
			proposeCtx := ctx

			chainTime := &forkChainTime{gloasForkEpoch: test.forkEpochAtConstruction}
			var monitor metrics.Service = nullmetrics.New()

			params := []standard.Parameter{
				standard.WithLogLevel(zerolog.TraceLevel),
				standard.WithMonitor(monitor),
				standard.WithProposalDataProvider(proposalClient),
				standard.WithChainTime(chainTime),
				standard.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
				standard.WithProposalSubmitter(proposalSubmitter),
				standard.WithRANDAORevealSigner(signer),
				standard.WithBeaconBlockSigner(blockSigner),
				standard.WithExecutionPayloadEnvelopeSigner(envelopeSigner),
				standard.WithBlobSidecarSigner(signer),
				standard.WithExecutionConfigProvider(&recordingExecutionConfigProvider{}),
				standard.WithBuilderRequestAuthSigner(&capturingBuilderRequestAuthSigner{}),
			}
			if test.cancelEnvelopeSubmission {
				var cancel context.CancelFunc
				proposeCtx, cancel = context.WithCancel(ctx)
				defer cancel()
				params = append(params, standard.WithExecutionPayloadEnvelopeSubmitter(&cancelingExecutionPayloadEnvelopeSubmitter{
					cancel: cancel,
					err:    test.envelopeSubmitterErr,
				}))
			} else {
				params = append(params, standard.WithExecutionPayloadEnvelopeSubmitter(envelopeSubmitter))
			}
			if test.blockAuctioneer {
				cacheService := mockcache.New(map[phase0.Root]phase0.Slot{})
				params = append(params,
					standard.WithBlockAuctioneer(mockblockauctioneer.New()),
					standard.WithExecutionChainHeadProvider(cacheService.(cache.ExecutionChainHeadProvider)),
				)
			}
			service, err := standard.New(ctx, params...)
			require.NoError(t, err)
			require.Equal(t, 1, chainTime.hardForkEpochCalls)
			require.Equal(t, "GLOAS_FORK_EPOCH", chainTime.hardForkName)
			duty := beaconblockproposer.NewDuty(1, 0)
			duty.SetAccount(&testAccount{})
			duty.SetRandaoReveal(phase0.BLSSignature{0x02})

			err = service.Propose(proposeCtx, duty)
			require.Equal(t, 1, chainTime.hardForkEpochCalls)
			if test.blockAuctioneer {
				capture.AssertHasEntry(t, "Ignoring configured block auctioneer on Gloas proposal path")
			}
			require.NotNil(t, epbsOpts)
			require.NotNil(t, epbsOpts.IncludePayload)
			require.True(t, *epbsOpts.IncludePayload)
			require.NotNil(t, epbsOpts.BuilderConfig)
			require.Equal(t, uint64(100), epbsOpts.BuilderConfig.BuilderBoostFactor)
			require.Empty(t, epbsOpts.BuilderConfig.Builders)
			if test.err != "" {
				require.EqualError(t, err, test.err)
				if test.proposalSubmitterErr != nil {
					beaconBlockRoot := responseProposal.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot.String()
					require.True(t, hasProposalSubmissionCompletedAt(capture, "Failed to submit ePBS beacon block proposal", beaconBlockRoot))
					require.NotNil(t, proposalSubmitter.proposal)
					require.Equal(t, 1, proposalSubmitter.calls)
					require.Nil(t, envelopeSubmitter.opts)
				}
				if test.name == "EnvelopeSubmissionFailure" {
					beaconBlockRoot := responseProposal.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot.String()
					for attempt := uint64(1); attempt <= uint64(test.envelopeSubmissionAttempts); attempt++ {
						require.True(t, capture.HasLog(map[string]any{
							"message":           "Submitting execution payload envelope",
							"beacon_block_root": beaconBlockRoot,
							"attempt":           attempt,
						}))
						require.True(t, capture.HasLog(map[string]any{
							"message":                       "Execution payload envelope submission attempt completed",
							"beacon_block_root":             beaconBlockRoot,
							"attempt":                       attempt,
							"attempts_remaining":            uint64(0),
							"envelope_submission_succeeded": false,
							"error":                         "envelope submission failed",
						}))
					}
					require.True(t, capture.HasLog(map[string]any{
						"message":                       "Execution payload envelope submission completed",
						"beacon_block_root":             beaconBlockRoot,
						"envelope_submission_succeeded": false,
					}))
				}
				if test.name == "UnknownBlockEnvelopeSubmissionFailure" {
					beaconBlockRoot := responseProposal.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot.String()
					for attempt := uint64(1); attempt <= uint64(test.envelopeSubmissionAttempts); attempt++ {
						require.True(t, capture.HasLog(map[string]any{
							"message":                       "Execution payload envelope submission attempt completed",
							"beacon_block_root":             beaconBlockRoot,
							"attempt":                       attempt,
							"attempts_remaining":            uint64(test.envelopeSubmissionAttempts) - attempt,
							"envelope_submission_succeeded": false,
						}))
					}
				}
				if test.cancelEnvelopeSubmission {
					beaconBlockRoot := responseProposal.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot.String()
					require.True(t, capture.HasLog(map[string]any{
						"message":                       "Execution payload envelope submission completed",
						"beacon_block_root":             beaconBlockRoot,
						"status":                        "failed",
						"envelope_submission_succeeded": false,
					}))
				}
				if test.cancelEnvelopeSubmission {
					require.Zero(t, envelopeSubmitter.calls)
				} else if test.envelopeSubmitterErr != nil {
					require.NotNil(t, proposalSubmitter.proposal)
					require.Equal(t, 1, proposalSubmitter.calls)
					require.Equal(t, test.envelopeSubmissionAttempts, envelopeSubmitter.calls)
				} else if test.proposalSubmitterErr == nil {
					require.Nil(t, proposalSubmitter.proposal)
					require.Zero(t, proposalSubmitter.calls)
				}
				if test.envelopeRootMismatch || test.builderIndexMismatch || test.foreignBuilderIndex || test.envelopePayloadMissing || test.bidZeroFeeRecipient || test.executionPayloadBidMissing {
					require.Zero(t, blockSigner.calls)
					require.Zero(t, envelopeSigner.calls)
					require.Nil(t, envelopeSubmitter.opts)
				}
				if test.proposerIndexMismatch {
					require.Zero(t, blockSigner.calls)
					require.Zero(t, envelopeSigner.calls)
					require.Nil(t, envelopeSubmitter.opts)
				}
				if test.envelopeSignerErr != nil {
					require.Equal(t, 1, blockSigner.calls)
					require.Equal(t, 1, envelopeSigner.calls)
					require.Same(t, responseProposal.GloasContents.ExecutionPayloadEnvelope, envelopeSigner.envelope)
					require.Nil(t, envelopeSubmitter.opts)
				}
			} else {
				require.NoError(t, err)
				require.NotNil(t, proposalSubmitter.proposal)
				require.NotNil(t, proposalSubmitter.proposal.Gloas)
				require.Equal(t, signature, proposalSubmitter.proposal.Gloas.Signature)
				require.Same(t, responseProposal.GloasContents.Block, proposalSubmitter.proposal.Gloas.Message)
				require.Same(t, responseProposal.GloasContents.ExecutionPayloadEnvelope, envelopeSigner.envelope)
				require.NotNil(t, envelopeSubmitter.opts)
				require.Equal(t, envelopeSignature, envelopeSubmitter.opts.SignedExecutionPayloadEnvelope.Gloas.Signature)
				require.Same(t, responseProposal.GloasContents.ExecutionPayloadEnvelope, envelopeSubmitter.opts.SignedExecutionPayloadEnvelope.Gloas.Message)
				require.NotEmpty(t, responseProposal.GloasContents.KZGProofs)
				require.NotEmpty(t, responseProposal.GloasContents.Blobs)
				require.Equal(t, responseProposal.GloasContents.KZGProofs, envelopeSubmitter.opts.KZGProofs)
				require.Equal(t, responseProposal.GloasContents.Blobs, envelopeSubmitter.opts.Blobs)
				directBlockRoot, err := responseProposal.GloasContents.Block.HashTreeRoot()
				require.NoError(t, err)
				bodyRoot, err := responseProposal.GloasContents.Block.Body.HashTreeRoot()
				require.NoError(t, err)
				headerRoot, err := (&phase0.BeaconBlockHeader{
					Slot:          responseProposal.GloasContents.Block.Slot,
					ProposerIndex: responseProposal.GloasContents.Block.ProposerIndex,
					ParentRoot:    responseProposal.GloasContents.Block.ParentRoot,
					StateRoot:     responseProposal.GloasContents.Block.StateRoot,
					BodyRoot:      bodyRoot,
				}).HashTreeRoot()
				require.NoError(t, err)
				require.Equal(t, directBlockRoot, headerRoot)
				require.Equal(t, phase0.Root(bodyRoot), blockSigner.bodyRoot)
				if test.name == "PayloadIncluded" {
					beaconBlockRoot := responseProposal.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot.String()
					require.True(t, capture.HasLog(map[string]any{
						"message":           "Submitted ePBS beacon block proposal",
						"beacon_block_root": beaconBlockRoot,
					}))
					require.True(t, hasProposalSubmissionCompletedAt(capture, "Submitted ePBS beacon block proposal", beaconBlockRoot))
					require.True(t, capture.HasLog(map[string]any{
						"message":           "Submitting execution payload envelope",
						"beacon_block_root": beaconBlockRoot,
						"attempt":           uint64(1),
					}))
					require.True(t, capture.HasLog(map[string]any{
						"message":                       "Execution payload envelope submission attempt completed",
						"beacon_block_root":             beaconBlockRoot,
						"attempt":                       uint64(1),
						"envelope_submission_succeeded": true,
					}))
					require.True(t, capture.HasLog(map[string]any{
						"message":                       "Execution payload envelope submission completed",
						"beacon_block_root":             beaconBlockRoot,
						"envelope_submission_succeeded": true,
					}))
				}
			}
		})
	}
}

func hasProposalSubmissionCompletedAt(capture *logger.LogCapture, message string, beaconBlockRoot string) bool {
	for _, entry := range capture.Entries() {
		if entry["message"] != message || entry["beacon_block_root"] != beaconBlockRoot {
			continue
		}
		if _, exists := entry["proposal_submission_completed_at"]; exists {
			return true
		}
	}

	return false
}

type cancelingExecutionPayloadEnvelopeSubmitter struct {
	cancel context.CancelFunc
	err    error
}

func (s *cancelingExecutionPayloadEnvelopeSubmitter) SubmitExecutionPayloadEnvelope(_ context.Context, _ *consensusapi.SubmitExecutionPayloadEnvelopeOpts) error {
	s.cancel()

	return s.err
}

func TestProposeGloasSelectionObservability(t *testing.T) {
	ctx := context.Background()
	capture := logger.NewLogCapture()
	spanRecorder := tracetest.NewSpanRecorder()
	tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spanRecorder))
	previousTracerProvider := otel.GetTracerProvider()
	otel.SetTracerProvider(tracerProvider)
	t.Cleanup(func() {
		otel.SetTracerProvider(previousTracerProvider)
		require.NoError(t, tracerProvider.Shutdown(ctx))
	})
	monitor, err := prometheusmetrics.New(ctx,
		prometheusmetrics.WithLogLevel(zerolog.Disabled),
		prometheusmetrics.WithAddress("localhost:0"),
	)
	require.NoError(t, err)
	before := gloasSelectionCount(t, "best", "value_maximizing", "self_build")
	service, duty, _, _, _, _ := newGloasProposerForProposalSource(ctx, t, true, monitor)

	require.NoError(t, service.Propose(ctx, duty))
	require.Equal(t, before+1, gloasSelectionCount(t, "best", "value_maximizing", "self_build"))
	require.True(t, capture.HasLog(map[string]any{
		"message":              "Selected Gloas proposal",
		"slot":                 uint64(1),
		"strategy":             "best",
		"selected_provider":    "stable-provider",
		"source":               "self_build",
		"requested_min_bid":    uint64(11),
		"builder_boost_factor": uint64(100),
		"value_known":          true,
		"execution_value":      "2",
		"publication_path":     "block_and_envelope",
		"requested_preference": "value_maximizing",
	}), "%v", capture.Entries())
	for _, entry := range capture.Entries() {
		require.NotContains(t, entry, "fallback")
	}

	spanAttributes := make(map[string]map[string]any)
	for _, recordedSpan := range spanRecorder.Ended() {
		attributes := make(map[string]any)
		for _, attr := range recordedSpan.Attributes() {
			attributes[string(attr.Key)] = attr.Value.AsInterface()
		}
		spanAttributes[recordedSpan.Name()] = attributes
	}
	for _, spanName := range []string{"Propose", "selectGloasProposal", "publishGloasBlock", "publishExecutionPayloadEnvelope"} {
		attributes, exists := spanAttributes[spanName]
		require.True(t, exists, "missing span %s", spanName)
		require.Equal(t, int64(1), attributes["slot"])
		require.NotEmpty(t, attributes["request_id"])
		require.Equal(t, "stable-provider", attributes["provider"])
		require.NotEmpty(t, attributes["proposal_root"])
		require.Equal(t, spanAttributes["selectGloasProposal"]["proposal_root"], attributes["proposal_root"], spanName)
		require.Equal(t, spanAttributes["selectGloasProposal"]["request_id"], attributes["request_id"], spanName)
	}
	require.Equal(t, "11", spanAttributes["selectGloasProposal"]["requested_min_bid"])
	require.Equal(t, "100", spanAttributes["selectGloasProposal"]["builder_boost_factor"])
	require.Equal(t, "value_maximizing", spanAttributes["selectGloasProposal"]["requested_preference"])
	require.Equal(t, true, spanAttributes["selectGloasProposal"]["payload_requested"])
}

func TestProposeGloasBuilderSelectionObservability(t *testing.T) {
	ctx := context.Background()
	capture := logger.NewLogCapture()
	monitor, err := prometheusmetrics.New(ctx,
		prometheusmetrics.WithLogLevel(zerolog.Disabled),
		prometheusmetrics.WithAddress("localhost:0"),
	)
	require.NoError(t, err)
	before := gloasSelectionCount(t, "best", "value_maximizing", "p2p_builder")
	service, duty, _, _, _, _ := newGloasProposerForProposalSource(ctx, t, false, monitor)

	require.NoError(t, service.Propose(ctx, duty))
	require.Equal(t, before+1, gloasSelectionCount(t, "best", "value_maximizing", "p2p_builder"))
	require.True(t, capture.HasLog(map[string]any{
		"message":           "Selected Gloas proposal",
		"source":            "p2p_builder",
		"publication_path":  "block_only",
		"selected_provider": "stable-provider",
	}))
}

func TestProposeGloasBuilderURLEcho(t *testing.T) {
	ctx := context.Background()
	monitor, err := prometheusmetrics.New(ctx,
		prometheusmetrics.WithLogLevel(zerolog.Disabled),
		prometheusmetrics.WithAddress("localhost:0"),
	)
	require.NoError(t, err)
	const builderURL = "https://builder.example/gloas"
	const secretBuilderURL = "https://user:secret@secret.example/gloas?key=secret#secret"
	const noMatch = "Beacon node returned a builder URL that matches no requested builder; echoing it as returned"
	const ambiguous = "Beacon node returned a builder URL that matches more than one requested builder; echoing it as returned"
	const invalid = "Beacon node returned an invalid builder URL; not echoing it"
	const invalidRequested = "Beacon node returned a requested builder URL that is invalid; not echoing it"
	const missing = "Builder-backed proposal has no builder URL to echo; the proposal strategy did not pass it on"
	maxLengthBuilderURL := "https://builder.example/" + strings.Repeat("a", 2048-len("https://builder.example/"))
	// An invalid URL whose logged form, its scheme and host, is exactly the 256-byte log cap.
	logCapInvalidBuilderURL := "ftp://" + strings.Repeat("a", 256-len("ftp://")) + "/gloas"
	builders := []*beaconblockproposer.EPBSBuilder{
		{URL: "https://other.example"},
		{URL: builderURL},
		{URL: secretBuilderURL},
		{URL: "https://lighthouse.example"},
		{URL: "https://Mixed.Example/Gloas"},
		{URL: "https://port.example:443/gloas"},
		{URL: "http://plain.example:8080"},
		{URL: "http://port80.example:80"},
		{URL: "https://dup.example"},
		{URL: "https://DUP.example:443/"},
		{URL: "https://escaped.example/team%2Fa"},
		{URL: "http://[fe80::1%25Build0]:8080"},
		{URL: "http://node%25tag.Example:8080"},
		{URL: "http://[fe80::3]:80"},
	}

	tests := []struct {
		name               string
		executionPayload   bool
		builders           []*beaconblockproposer.EPBSBuilder
		source             string
		returnedBuilderURL string
		echoedBuilderURL   string
		selectedLogURL     string
		warning            string
		warningLogURL      string
		result             string
	}{
		{
			name:               "ConfiguredBuilderWon",
			builders:           builders,
			returnedBuilderURL: builderURL,
			echoedBuilderURL:   builderURL,
			selectedLogURL:     "https://builder.example",
			result:             "exact",
		},
		{
			name:               "ConfiguredBuilderWithSecretsWon",
			builders:           builders,
			returnedBuilderURL: secretBuilderURL,
			echoedBuilderURL:   secretBuilderURL,
			selectedLogURL:     "https://secret.example",
			result:             "exact",
		},
		{
			// Lighthouse returns the URL normalised, with an empty path as a slash.  Lodestar
			// forwards only to the exact URL it requested bids from, so the configured bytes go out.
			name:               "LighthouseTrailingSlash",
			builders:           builders,
			returnedBuilderURL: "https://lighthouse.example/",
			echoedBuilderURL:   "https://lighthouse.example",
			selectedLogURL:     "https://lighthouse.example",
			result:             "normalized",
		},
		{
			name:               "SchemeAndHostCase",
			builders:           builders,
			returnedBuilderURL: "HTTPS://mixed.example/Gloas",
			echoedBuilderURL:   "https://Mixed.Example/Gloas",
			selectedLogURL:     "https://Mixed.Example",
			result:             "normalized",
		},
		{
			name:               "ExplicitDefaultPort",
			builders:           builders,
			returnedBuilderURL: "https://port.example/gloas",
			echoedBuilderURL:   "https://port.example:443/gloas",
			selectedLogURL:     "https://port.example:443",
			result:             "normalized",
		},
		{
			name:               "ExplicitHTTPDefaultPort",
			builders:           builders,
			returnedBuilderURL: "http://port80.example/",
			echoedBuilderURL:   "http://port80.example:80",
			selectedLogURL:     "http://port80.example:80",
			result:             "normalized",
		},
		{
			name:               "PathCaseDiffers",
			builders:           builders,
			returnedBuilderURL: "https://mixed.example/gloas",
			echoedBuilderURL:   "https://mixed.example/gloas",
			selectedLogURL:     "https://mixed.example",
			warning:            noMatch,
			warningLogURL:      "https://mixed.example",
			result:             "unmatched",
		},
		{
			name:               "NonDefaultPortKept",
			builders:           builders,
			returnedBuilderURL: "http://plain.example/",
			echoedBuilderURL:   "http://plain.example/",
			selectedLogURL:     "http://plain.example",
			warning:            noMatch,
			warningLogURL:      "http://plain.example",
			result:             "unmatched",
		},
		{
			name:               "AmbiguousNormalizedMatch",
			builders:           builders,
			returnedBuilderURL: "https://dup.example/",
			echoedBuilderURL:   "https://dup.example/",
			selectedLogURL:     "https://dup.example",
			warning:            ambiguous,
			warningLogURL:      "https://dup.example",
			result:             "ambiguous",
		},
		{
			name:               "ExactMatchBeatsNormalizedAmbiguity",
			builders:           builders,
			returnedBuilderURL: "https://dup.example",
			echoedBuilderURL:   "https://dup.example",
			selectedLogURL:     "https://dup.example",
			result:             "exact",
		},
		{
			name:               "UnconfiguredBuilderURL",
			builders:           builders,
			returnedBuilderURL: "https://unknown.example",
			echoedBuilderURL:   "https://unknown.example",
			selectedLogURL:     "https://unknown.example",
			warning:            noMatch,
			warningLogURL:      "https://unknown.example",
			result:             "unmatched",
		},
		{
			name:               "UnconfiguredBuilderURLWithSecrets",
			builders:           builders,
			returnedBuilderURL: "https://user:secret@unknown.example?key=secret",
			echoedBuilderURL:   "https://user:secret@unknown.example?key=secret",
			selectedLogURL:     "https://unknown.example",
			warning:            noMatch,
			warningLogURL:      "https://unknown.example",
			result:             "unmatched",
		},
		{
			// Some builders carry a token in the path, so logs drop it.
			name:               "TokenInPath",
			builders:           builders,
			returnedBuilderURL: "https://builder.example/secret-token",
			echoedBuilderURL:   "https://builder.example/secret-token",
			selectedLogURL:     "https://builder.example",
			warning:            noMatch,
			warningLogURL:      "https://builder.example",
			result:             "unmatched",
		},
		{
			name:               "NearMissBuilderURL",
			builders:           builders,
			returnedBuilderURL: builderURL + "/",
			echoedBuilderURL:   builderURL + "/",
			selectedLogURL:     "https://builder.example",
			warning:            noMatch,
			warningLogURL:      "https://builder.example",
			result:             "unmatched",
		},
		{
			name:               "NoBuildersConfigured",
			returnedBuilderURL: builderURL,
			echoedBuilderURL:   builderURL,
			selectedLogURL:     "https://builder.example",
			warning:            noMatch,
			warningLogURL:      "https://builder.example",
			result:             "unmatched",
		},
		{
			// The config check accepts the first URL, but url.Parse rejects its fragment, so
			// matching must skip it and go on to the next.
			name: "UnparseableConfiguredURL",
			builders: []*beaconblockproposer.EPBSBuilder{
				{URL: "https://unparseable.example/?q=1#%ZZ"},
				{URL: "https://unparseable.example"},
			},
			returnedBuilderURL: "https://unparseable.example/",
			echoedBuilderURL:   "https://unparseable.example",
			selectedLogURL:     "https://unparseable.example",
			result:             "normalized",
		},
		{
			// Only an IPv6 literal has a zone; elsewhere % is part of the host.
			name:               "PercentInHostname",
			builders:           builders,
			returnedBuilderURL: "http://node%25tag.example:8080",
			echoedBuilderURL:   "http://node%25tag.Example:8080",
			selectedLogURL:     "http://node%25tag.Example:8080",
			result:             "normalized",
		},
		{
			// The escaped path is not the same as /team/a.
			name:               "EscapedPathUnmatched",
			builders:           builders,
			returnedBuilderURL: "https://escaped.example/team/a",
			echoedBuilderURL:   "https://escaped.example/team/a",
			selectedLogURL:     "https://escaped.example",
			warning:            noMatch,
			warningLogURL:      "https://escaped.example",
			result:             "unmatched",
		},
		{
			name:               "EscapedPathExact",
			builders:           builders,
			returnedBuilderURL: "https://escaped.example/team%2Fa",
			echoedBuilderURL:   "https://escaped.example/team%2Fa",
			selectedLogURL:     "https://escaped.example",
			result:             "exact",
		},
		{
			// An IPv6 zone names a network interface, and its case can matter.
			name:               "IPv6ZoneCase",
			builders:           builders,
			returnedBuilderURL: "http://[fe80::1%25build0]:8080",
			echoedBuilderURL:   "http://[fe80::1%25build0]:8080",
			selectedLogURL:     "http://[fe80::1%25build0]:8080",
			warning:            noMatch,
			warningLogURL:      "http://[fe80::1%25build0]:8080",
			result:             "unmatched",
		},
		{
			name:               "IPv6OtherAddressSameZone",
			builders:           builders,
			returnedBuilderURL: "http://[fe80::2%25Build0]:8080",
			echoedBuilderURL:   "http://[fe80::2%25Build0]:8080",
			selectedLogURL:     "http://[fe80::2%25Build0]:8080",
			warning:            noMatch,
			warningLogURL:      "http://[fe80::2%25Build0]:8080",
			result:             "unmatched",
		},
		{
			name:               "IPv6NoZone",
			builders:           builders,
			returnedBuilderURL: "http://[FE80::3]/",
			echoedBuilderURL:   "http://[fe80::3]:80",
			selectedLogURL:     "http://[fe80::3]:80",
			result:             "normalized",
		},
		{
			name:               "IPv6HostCase",
			builders:           builders,
			returnedBuilderURL: "http://[FE80::1%25Build0]:8080/",
			echoedBuilderURL:   "http://[fe80::1%25Build0]:8080",
			selectedLogURL:     "http://[fe80::1%25Build0]:8080",
			result:             "normalized",
		},
		{
			name:               "NotHTTP",
			builders:           builders,
			returnedBuilderURL: "ftp://builder.example/gloas",
			warning:            invalid,
			warningLogURL:      "ftp://builder.example",
			result:             "invalid",
		},
		{
			name:               "NotHTTPWithCredentials",
			builders:           builders,
			returnedBuilderURL: "ftp://user:secret@secret.example/gloas?key=secret",
			warning:            invalid,
			warningLogURL:      "ftp://secret.example",
			result:             "invalid",
		},
		{
			// With no host, url.Parse reads the userinfo as part of the path.
			name:               "NoHostWithCredentials",
			builders:           builders,
			returnedBuilderURL: "https:///user:secret@builder.example/gloas",
			warning:            invalid,
			warningLogURL:      "<invalid>",
			result:             "invalid",
		},
		{
			name:               "Relative",
			builders:           builders,
			returnedBuilderURL: "/gloas",
			warning:            invalid,
			warningLogURL:      "<invalid>",
			result:             "invalid",
		},
		{
			name:               "NoHostname",
			builders:           builders,
			returnedBuilderURL: "http://:8080",
			warning:            invalid,
			warningLogURL:      "http://:8080",
			result:             "invalid",
		},
		{
			// A control character would make every node's publication fail.
			name:               "ControlCharacter",
			builders:           builders,
			returnedBuilderURL: "https://builder.example/\r\nX-Injected: 1",
			warning:            invalid,
			warningLogURL:      "<invalid>",
			result:             "invalid",
		},
		{
			name:               "NotASCII",
			builders:           builders,
			returnedBuilderURL: "https://b\u00fccher.example",
			warning:            invalid,
			warningLogURL:      "https://b%C3%BCcher.example",
			result:             "invalid",
		},
		{
			name:               "Space",
			builders:           builders,
			returnedBuilderURL: "https://builder.example/a b",
			warning:            invalid,
			warningLogURL:      "https://builder.example",
			result:             "invalid",
		},
		{
			// The config check accepts a space, but an exact match must still pass the echo check.
			name:               "SpaceConfiguredExact",
			builders:           []*beaconblockproposer.EPBSBuilder{{URL: "https://builder.example/a b"}},
			returnedBuilderURL: "https://builder.example/a b",
			warning:            invalidRequested,
			warningLogURL:      "https://builder.example",
			result:             "invalid",
		},
		{
			// Lighthouse re-serialises a configured space as %20, but the requested bytes are
			// what a normalised match echoes, so they must pass the echo check too.
			name:               "SpaceConfiguredNormalized",
			builders:           []*beaconblockproposer.EPBSBuilder{{URL: "https://builder.example/a b"}},
			returnedBuilderURL: "https://builder.example/a%20b",
			echoedBuilderURL:   "https://builder.example/a%20b",
			selectedLogURL:     "https://builder.example",
			warning:            noMatch,
			warningLogURL:      "https://builder.example",
			result:             "unmatched",
		},
		{
			name:               "Delete",
			builders:           builders,
			returnedBuilderURL: "https://builder.example/\x7f",
			warning:            invalid,
			warningLogURL:      "<invalid>",
			result:             "invalid",
		},
		{
			name:               "Unparseable",
			builders:           builders,
			returnedBuilderURL: "https://builder.example/%zz",
			warning:            invalid,
			warningLogURL:      "<invalid>",
			result:             "invalid",
		},
		{
			name:               "PrintableASCIIBounds",
			builders:           builders,
			returnedBuilderURL: "https://builder.example/!~",
			echoedBuilderURL:   "https://builder.example/!~",
			selectedLogURL:     "https://builder.example",
			warning:            noMatch,
			warningLogURL:      "https://builder.example",
			result:             "unmatched",
		},
		{
			name:               "MaxLength",
			builders:           builders,
			returnedBuilderURL: maxLengthBuilderURL,
			echoedBuilderURL:   maxLengthBuilderURL,
			selectedLogURL:     "https://builder.example",
			warning:            noMatch,
			warningLogURL:      "https://builder.example",
			result:             "unmatched",
		},
		{
			name:               "InvalidAtLogCap",
			builders:           builders,
			returnedBuilderURL: logCapInvalidBuilderURL,
			warning:            invalid,
			warningLogURL:      logCapInvalidBuilderURL[:256],
			result:             "invalid",
		},
		{
			// Logged URLs are percent-escaped, so the cut leaves valid UTF-8.
			name:               "NotASCIIOverLogCap",
			builders:           builders,
			returnedBuilderURL: "https://" + strings.Repeat("\u00e9", 200) + ".example",
			warning:            invalid,
			warningLogURL:      ("https://" + strings.Repeat("%C3%A9", 200))[:256],
			result:             "invalid",
		},
		{
			name:               "OverMaxLength",
			builders:           builders,
			returnedBuilderURL: maxLengthBuilderURL + "a",
			warning:            invalid,
			warningLogURL:      "https://builder.example",
			result:             "invalid",
		},
		{
			name:     "P2PBuilderWon",
			builders: builders,
		},
		{
			// The strategy named the source from the header but did not pass the URL on.
			name:     "MissingWithBuilderAPISource",
			builders: builders,
			source:   beaconblockproposer.SourceBuilderAPI,
			warning:  missing,
			result:   "missing",
		},
		{
			// The strategy passed on no source, so a builder API win cannot be ruled out.
			name:     "MissingWithUnknownSource",
			builders: builders,
			source:   beaconblockproposer.SourceUnknown,
			warning:  missing,
			result:   "missing",
		},
		{
			name:               "SelfBuilt",
			executionPayload:   true,
			builders:           builders,
			returnedBuilderURL: builderURL,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			expectedCounts := builderURLEchoCounts(t)
			if test.result != "" {
				expectedCounts[test.result]++
			}
			capture := logger.NewLogCapture()
			service, duty, _, _, _, proposalSubmitter := newGloasProposerForSelection(ctx, t, test.executionPayload, monitor, test.builders, func(response *consensusapi.Response[*consensusapi.VersionedEPBSProposal]) {
				response.Metadata[beaconblockproposer.MetadataBuilderURL] = test.returnedBuilderURL
				switch {
				case test.source != "":
					response.Metadata[beaconblockproposer.MetadataSource] = test.source
				case test.returnedBuilderURL != "" && !test.executionPayload:
					response.Metadata[beaconblockproposer.MetadataSource] = beaconblockproposer.SourceBuilderAPI
				}
			})

			require.NoError(t, service.Propose(ctx, duty))
			require.Equal(t, 1, proposalSubmitter.calls)
			require.Equal(t, test.echoedBuilderURL, proposalSubmitter.builderURL)
			builderIndex := uint64(7)
			if test.executionPayload {
				builderIndex = uint64(gloas.BuilderIndexSelfBuild)
			}
			require.True(t, capture.HasLog(map[string]any{
				"message":       "Selected Gloas proposal",
				"builder_url":   test.selectedLogURL,
				"builder_index": builderIndex,
			}), "%v", capture.Entries())
			for _, message := range []string{noMatch, ambiguous, invalid, invalidRequested, missing} {
				fields := map[string]any{
					"message":       message,
					"level":         "warn",
					"builder_index": builderIndex,
				}
				if test.warningLogURL != "" {
					fields["builder_url"] = test.warningLogURL
				}
				require.Equal(t, message == test.warning, capture.HasLog(fields), "%s: %v", message, capture.Entries())
			}
			if test.warning == noMatch || test.warning == ambiguous {
				for _, entry := range capture.Entries() {
					if entry["message"] == test.warning {
						require.Len(t, entry["requested_builder_urls"], len(test.builders))
					}
				}
			}
			require.Equal(t, expectedCounts, builderURLEchoCounts(t))
			for _, entry := range capture.Entries() {
				require.NotContains(t, fmt.Sprint(entry), "secret@")
				require.NotContains(t, fmt.Sprint(entry), "key=secret")
				require.NotContains(t, fmt.Sprint(entry), "#secret")
				require.NotContains(t, fmt.Sprint(entry), "secret-token")
				require.NotContains(t, fmt.Sprint(entry), "X-Injected")
				require.True(t, utf8.ValidString(fmt.Sprint(entry)), "%v", entry)
			}
		})
	}
}

func TestProposeGloasKeepsStrategyProviderName(t *testing.T) {
	ctx := context.Background()
	capture := logger.NewLogCapture()
	// A configured host that matches the strategy's stable name must not capture it.
	viper.Set("beacon-node-addresses", []string{"http://other:5052", "http://stable-provider"})
	t.Cleanup(func() { viper.Reset() })
	service, duty, _, _, _, _ := newGloasProposerForProposalSource(ctx, t, true, nullmetrics.New())

	require.NoError(t, service.Propose(ctx, duty))
	require.True(t, capture.HasLog(map[string]any{
		"message":           "Selected Gloas proposal",
		"selected_provider": "stable-provider",
	}), "%v", capture.Entries())
}

func TestProposeGloasSelectionReportsStrategyAndUnknownValue(t *testing.T) {
	ctx := context.Background()
	monitor, err := prometheusmetrics.New(ctx,
		prometheusmetrics.WithLogLevel(zerolog.Disabled),
		prometheusmetrics.WithAddress("localhost:0"),
	)
	require.NoError(t, err)

	tests := []struct {
		name     string
		strategy string
		source   string
	}{
		{
			name:     "FirstBuilderAPI",
			strategy: "first",
			source:   beaconblockproposer.SourceBuilderAPI,
		},
		{
			name:     "SimpleP2PBuilder",
			strategy: "simple",
			source:   beaconblockproposer.SourceP2PBuilder,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			capture := logger.NewLogCapture()
			before := gloasSelectionCount(t, test.strategy, "value_maximizing", test.source)
			service, duty, _, _, _, _ := newGloasProposerForSelection(ctx, t, false, monitor, nil, func(response *consensusapi.Response[*consensusapi.VersionedEPBSProposal]) {
				response.Data.ExecutionValue = nil
				response.Metadata[beaconblockproposer.MetadataStrategy] = test.strategy
				response.Metadata[beaconblockproposer.MetadataSource] = test.source
			})

			require.NoError(t, service.Propose(ctx, duty))
			require.Equal(t, before+1, gloasSelectionCount(t, test.strategy, "value_maximizing", test.source))
			require.True(t, capture.HasLog(map[string]any{
				"message":          "Selected Gloas proposal",
				"strategy":         test.strategy,
				"source":           test.source,
				"value_known":      false,
				"execution_value":  "unknown",
				"publication_path": "block_only",
			}), "%v", capture.Entries())
		})
	}
}

func TestProposeGloasSelectionRecoversOnlySelfBuildSource(t *testing.T) {
	ctx := context.Background()
	monitor, err := prometheusmetrics.New(ctx,
		prometheusmetrics.WithLogLevel(zerolog.Disabled),
		prometheusmetrics.WithAddress("localhost:0"),
	)
	require.NoError(t, err)

	tests := []struct {
		name             string
		executionPayload bool
		source           string
	}{
		{
			name:             "SelfBuilt",
			executionPayload: true,
			source:           "self_build",
		},
		{
			// The proposer does not guess a builder-backed source from vouch.builder_url.
			name:   "BuilderBacked",
			source: "unknown",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			capture := logger.NewLogCapture()
			before := gloasSelectionCount(t, "best", "value_maximizing", test.source)
			service, duty, _, _, _, _ := newGloasProposerForSelection(ctx, t, test.executionPayload, monitor, nil, func(response *consensusapi.Response[*consensusapi.VersionedEPBSProposal]) {
				delete(response.Metadata, beaconblockproposer.MetadataSource)
				response.Metadata[beaconblockproposer.MetadataBuilderURL] = "https://builder.example"
			})

			require.NoError(t, service.Propose(ctx, duty))
			require.Equal(t, before+1, gloasSelectionCount(t, "best", "value_maximizing", test.source))
			require.True(t, capture.HasLog(map[string]any{
				"message": "Selected Gloas proposal",
				"source":  test.source,
			}), "%v", capture.Entries())
		})
	}
}

func TestProposeGloasFailureCorrelation(t *testing.T) {
	ctx := context.Background()
	capture := logger.NewLogCapture()
	spanRecorder := tracetest.NewSpanRecorder()
	tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spanRecorder))
	previousTracerProvider := otel.GetTracerProvider()
	otel.SetTracerProvider(tracerProvider)
	t.Cleanup(func() {
		otel.SetTracerProvider(previousTracerProvider)
		require.NoError(t, tracerProvider.Shutdown(ctx))
	})
	service, duty, _, _, envelopeSubmitter, _ := newGloasProposerForProposalSource(ctx, t, true, nullmetrics.New())
	envelopeSubmitter.err = errors.New("submission failed")

	err := service.Propose(ctx, duty)
	require.EqualError(t, err, "failed to propose block: failed to submit execution payload envelope after block publication: submission failed")

	var terminalEntry map[string]any
	for _, entry := range capture.Entries() {
		if entry["message"] == "Execution payload envelope submission completed" {
			terminalEntry = entry
			break
		}
	}
	require.NotNil(t, terminalEntry)
	require.NotEmpty(t, terminalEntry["request_id"])
	require.NotEmpty(t, terminalEntry["beacon_block_root"])
	require.Equal(t, "failed", terminalEntry["status"])

	var blockRequestID, envelopeRequestID string
	var blockRoot, envelopeRoot string
	for _, recordedSpan := range spanRecorder.Ended() {
		attributes := make(map[string]any)
		for _, attr := range recordedSpan.Attributes() {
			attributes[string(attr.Key)] = attr.Value.AsInterface()
		}
		switch recordedSpan.Name() {
		case "publishGloasBlock":
			blockRequestID, _ = attributes["request_id"].(string)
			blockRoot, _ = attributes["proposal_root"].(string)
		case "publishExecutionPayloadEnvelope":
			envelopeRequestID, _ = attributes["request_id"].(string)
			envelopeRoot, _ = attributes["proposal_root"].(string)
		}
	}
	require.NotEmpty(t, blockRequestID)
	require.Equal(t, blockRequestID, envelopeRequestID)
	require.NotEmpty(t, blockRoot)
	require.Equal(t, blockRoot, envelopeRoot)
}

func TestProposeGloasSpansRedactEndpointsInErrors(t *testing.T) {
	ctx := context.Background()
	endpointErr := errors.New(`Post "http://user:secret@node.example:5052/eth/v2/beacon/blocks": refused`)

	tests := []struct {
		name   string
		inject func(*capturingExecutionPayloadEnvelopeSubmitter, *capturingProposalSubmitter)
	}{
		{
			name: "BlockSubmission",
			inject: func(_ *capturingExecutionPayloadEnvelopeSubmitter, proposalSubmitter *capturingProposalSubmitter) {
				proposalSubmitter.err = endpointErr
			},
		},
		{
			name: "EnvelopeSubmission",
			inject: func(envelopeSubmitter *capturingExecutionPayloadEnvelopeSubmitter, _ *capturingProposalSubmitter) {
				envelopeSubmitter.err = endpointErr
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			spanRecorder := tracetest.NewSpanRecorder()
			tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spanRecorder))
			previousTracerProvider := otel.GetTracerProvider()
			otel.SetTracerProvider(tracerProvider)
			t.Cleanup(func() {
				otel.SetTracerProvider(previousTracerProvider)
				require.NoError(t, tracerProvider.Shutdown(ctx))
			})
			service, duty, _, _, envelopeSubmitter, proposalSubmitter := newGloasProposerForProposalSource(ctx, t, true, nullmetrics.New())
			test.inject(envelopeSubmitter, proposalSubmitter)

			require.Error(t, service.Propose(ctx, duty))
			recordedErrors := 0
			for _, recordedSpan := range spanRecorder.Ended() {
				for _, event := range recordedSpan.Events() {
					for _, attr := range event.Attributes {
						if attr.Key == "exception.message" {
							recordedErrors++
							require.NotContains(t, attr.Value.AsString(), "node.example", recordedSpan.Name())
							require.NotContains(t, attr.Value.AsString(), "secret", recordedSpan.Name())
						}
					}
				}
			}
			require.NotZero(t, recordedErrors)
		})
	}
}

func TestProposeGloasProposalSource(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name                     string
		executionPayloadIncluded bool
		envelopeSubmissionErr    error
		source                   string
		expectedCountDelta       float64
		err                      string
	}{
		{
			name:                     "SelfBuiltPayload",
			executionPayloadIncluded: true,
			source:                   "local",
			expectedCountDelta:       1,
		},
		{
			name:                     "ProtocolBuilderPayload",
			executionPayloadIncluded: false,
			source:                   "builder",
			expectedCountDelta:       1,
		},
		{
			name:                     "EnvelopeSubmissionFailure",
			executionPayloadIncluded: true,
			envelopeSubmissionErr:    errors.New("submit failed"),
			source:                   "local",
			expectedCountDelta:       0,
			err:                      "failed to propose block: failed to submit execution payload envelope after block publication: submit failed",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			monitor, err := prometheusmetrics.New(ctx,
				prometheusmetrics.WithLogLevel(zerolog.Disabled),
				prometheusmetrics.WithAddress("localhost:0"),
			)
			require.NoError(t, err)
			proposalSourceCountBefore := beaconBlockProposalSourceCount(t, test.source)
			service, duty, blockSigner, envelopeSigner, envelopeSubmitter, _ := newGloasProposerForProposalSource(ctx, t, test.executionPayloadIncluded, monitor)
			envelopeSubmitter.err = test.envelopeSubmissionErr

			err = service.Propose(ctx, duty)
			if test.err != "" {
				require.EqualError(t, err, test.err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, proposalSourceCountBefore+test.expectedCountDelta, beaconBlockProposalSourceCount(t, test.source))
			if !test.executionPayloadIncluded {
				require.Equal(t, 1, blockSigner.calls)
				require.Zero(t, envelopeSigner.calls)
				require.Nil(t, envelopeSubmitter.opts)
			}
		})
	}
}

func TestProposeGloasProposalSourceSubmissionFailure(t *testing.T) {
	ctx := context.Background()

	monitor, err := prometheusmetrics.New(ctx,
		prometheusmetrics.WithLogLevel(zerolog.Disabled),
		prometheusmetrics.WithAddress("localhost:0"),
	)
	require.NoError(t, err)
	proposalSourceCountBefore := beaconBlockProposalSourceCount(t, "local")
	service, duty, _, _, envelopeSubmitter, proposalSubmitter := newGloasProposerForProposalSource(ctx, t, true, monitor)
	proposalSubmitter.err = errors.New("submit failed")

	err = service.Propose(ctx, duty)
	require.EqualError(t, err, "failed to propose block: failed to submit proposal: submit failed")
	require.Equal(t, proposalSourceCountBefore, beaconBlockProposalSourceCount(t, "local"))
	require.Nil(t, envelopeSubmitter.opts)
}

func TestProposeGloasBuilderBackedSubmissionFailure(t *testing.T) {
	ctx := context.Background()
	service, duty, _, _, _, proposalSubmitter := newGloasProposerForProposalSource(ctx, t, false, nullmetrics.New())
	proposalSubmitter.err = errors.New("submit failed")

	require.EqualError(t, service.Propose(ctx, duty), "failed to propose block: failed to submit proposal: submit failed")
}

func executionPayloadBid(t *testing.T, proposal *consensusapi.VersionedEPBSProposal) *gloas.ExecutionPayloadBid {
	t.Helper()

	require.NotNil(t, proposal)
	require.NotNil(t, proposal.GloasContents)
	require.NotNil(t, proposal.GloasContents.Block)
	require.NotNil(t, proposal.GloasContents.Block.Body)
	require.NotNil(t, proposal.GloasContents.Block.Body.SignedExecutionPayloadBid)
	require.NotNil(t, proposal.GloasContents.Block.Body.SignedExecutionPayloadBid.Message)

	return proposal.GloasContents.Block.Body.SignedExecutionPayloadBid.Message
}

// setSelfBuildProposal marks a mock proposal as self-built and gives its bid and payload
// fee recipients.  The mock leaves the fee recipients zero, which the proposer rejects.
func setSelfBuildProposal(t *testing.T, proposal *consensusapi.VersionedEPBSProposal) {
	t.Helper()

	bid := executionPayloadBid(t, proposal)
	bid.BuilderIndex = gloas.BuilderIndex(math.MaxUint64)
	bid.FeeRecipient = bellatrix.ExecutionAddress{0x06}
	proposal.GloasContents.ExecutionPayloadEnvelope.BuilderIndex = gloas.BuilderIndex(math.MaxUint64)
	proposal.GloasContents.ExecutionPayloadEnvelope.Payload.FeeRecipient = bellatrix.ExecutionAddress{0x06}
	bodyRoot, err := proposal.GloasContents.Block.Body.HashTreeRoot()
	require.NoError(t, err)
	convertedBodyRoot := phase0.Root(bodyRoot)
	proposal.BeaconBlockBodyRoot = &convertedBodyRoot
}

func newGloasProposerForProposalSource(
	ctx context.Context,
	t *testing.T,
	executionPayloadIncluded bool,
	monitor metrics.Service,
) (*standard.Service,
	*beaconblockproposer.Duty,
	*capturingBeaconBlockSigner,
	*capturingExecutionPayloadEnvelopeSigner,
	*capturingExecutionPayloadEnvelopeSubmitter,
	*capturingProposalSubmitter,
) {
	t.Helper()

	return newGloasProposerForSelection(ctx, t, executionPayloadIncluded, monitor, nil, nil)
}

// newGloasProposerForSelection lets mutate change the strategy's response before the proposer sees it.
func newGloasProposerForSelection(
	ctx context.Context,
	t *testing.T,
	executionPayloadIncluded bool,
	monitor metrics.Service,
	builders []*beaconblockproposer.EPBSBuilder,
	mutate func(*consensusapi.Response[*consensusapi.VersionedEPBSProposal]),
) (*standard.Service,
	*beaconblockproposer.Duty,
	*capturingBeaconBlockSigner,
	*capturingExecutionPayloadEnvelopeSigner,
	*capturingExecutionPayloadEnvelopeSubmitter,
	*capturingProposalSubmitter,
) {
	t.Helper()

	proposalClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)
	responseClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)
	proposalClient.EPBSProposalFunc = func(ctx context.Context, opts *consensusapi.EPBSProposalOpts) (*consensusapi.Response[*consensusapi.VersionedEPBSProposal], error) {
		responseOpts := *opts
		responseOpts.IncludePayload = &executionPayloadIncluded
		response, err := responseClient.EPBSProposal(ctx, &responseOpts)
		require.NoError(t, err)
		if response.Data.ExecutionPayloadIncluded {
			response.Data.GloasContents.KZGProofs = []deneb.KZGProof{{0x04}}
			response.Data.GloasContents.Blobs = []deneb.Blob{{0x05}}
			setSelfBuildProposal(t, response.Data)
			blockRoot, err := response.Data.GloasContents.Block.HashTreeRoot()
			require.NoError(t, err)
			response.Data.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot = blockRoot
		} else {
			setBuilderBackedProposal(t, response.Data, 7)
		}
		response.Metadata = map[string]any{
			beaconblockproposer.MetadataStrategy: "best",
			beaconblockproposer.MetadataProvider: "stable-provider",
			beaconblockproposer.MetadataSource:   map[bool]string{true: beaconblockproposer.SourceSelfBuild, false: beaconblockproposer.SourceP2PBuilder}[executionPayloadIncluded],
		}
		if mutate != nil {
			mutate(response)
		}

		return response, nil
	}

	proposalSubmitter := &capturingProposalSubmitter{}
	signer := mocksigner.New()
	blockSigner := &capturingBeaconBlockSigner{signature: phase0.BLSSignature{0x01}}
	envelopeSigner := &capturingExecutionPayloadEnvelopeSigner{signature: phase0.BLSSignature{0x03}}
	envelopeSubmitter := &capturingExecutionPayloadEnvelopeSubmitter{}
	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.TraceLevel),
		standard.WithMonitor(monitor),
		standard.WithProposalDataProvider(proposalClient),
		standard.WithExecutionConfigProvider(&recordingExecutionConfigProvider{config: &beaconblockproposer.ProposerConfig{
			EPBSBuilderConfig: &beaconblockproposer.EPBSBuilderConfig{
				MinBid:             11,
				BuilderBoostFactor: 100,
				Builders:           builders,
			},
		}}),
		standard.WithChainTime(&forkChainTime{gloasForkEpoch: 0}),
		standard.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
		standard.WithProposalSubmitter(proposalSubmitter),
		standard.WithRANDAORevealSigner(signer),
		standard.WithBeaconBlockSigner(blockSigner),
		standard.WithExecutionPayloadEnvelopeSigner(envelopeSigner),
		standard.WithExecutionPayloadEnvelopeSubmitter(envelopeSubmitter),
		standard.WithBlobSidecarSigner(signer),
		standard.WithBuilderRequestAuthSigner(&capturingBuilderRequestAuthSigner{}),
	)
	require.NoError(t, err)

	duty := beaconblockproposer.NewDuty(1, 0)
	duty.SetAccount(&testAccount{})
	duty.SetRandaoReveal(phase0.BLSSignature{0x02})

	return service, duty, blockSigner, envelopeSigner, envelopeSubmitter, proposalSubmitter
}

// builderURLEchoCounts returns the builder URL echo counter by result.
func builderURLEchoCounts(t *testing.T) map[string]float64 {
	t.Helper()

	counts := make(map[string]float64)
	metricFamilies, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, metricFamily := range metricFamilies {
		if metricFamily.GetName() != "vouch_beaconblockproposal_process_builder_url_echoes_total" {
			continue
		}
		for _, metric := range metricFamily.GetMetric() {
			counts[metric.GetLabel()[0].GetValue()] = metric.GetCounter().GetValue()
		}
	}

	return counts
}

func gloasSelectionCount(t *testing.T, strategy string, requestedPreference string, source string) float64 {
	t.Helper()

	metricFamilies, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, metricFamily := range metricFamilies {
		if metricFamily.GetName() != "vouch_beaconblockproposal_process_gloas_selections_total" {
			continue
		}
		for _, metric := range metricFamily.GetMetric() {
			labels := make(map[string]string)
			for _, label := range metric.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["strategy"] == strategy && labels["requested_preference"] == requestedPreference && labels["source"] == source {
				return metric.GetCounter().GetValue()
			}
		}
	}

	return 0
}

func beaconBlockProposalSourceCount(t *testing.T, source string) float64 {
	t.Helper()

	metricFamilies, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, metricFamily := range metricFamilies {
		if metricFamily.GetName() != "vouch_beaconblockproposal_process_blocks_total" {
			continue
		}
		for _, metric := range metricFamily.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "method" && label.GetValue() == source {
					return metric.GetCounter().GetValue()
				}
			}
		}
	}

	return 0
}

// TestProposeGloasSignsRetainedBodyRoot proves that Propose signs and submits the
// body root retained on the proposal (BeaconBlockBodyRoot), not the body root the
// generated Body.HashTreeRoot() would compute.  On a custom preset those two roots
// differ, because the generated hasher inlines mainnet sizes; the mainnet fixtures
// used elsewhere in this file have the two coincide, so they cannot tell a correct
// implementation from one that silently falls back to the wrong root.  This test
// makes them deliberately differ.
func TestProposeGloasSignsRetainedBodyRoot(t *testing.T) {
	ctx := context.Background()

	proposalClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)
	responseClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)

	var generatedBodyRoot, retainedBodyRoot phase0.Root
	proposalClient.EPBSProposalFunc = func(ctx context.Context, opts *consensusapi.EPBSProposalOpts) (*consensusapi.Response[*consensusapi.VersionedEPBSProposal], error) {
		includePayload := true
		responseOpts := *opts
		responseOpts.IncludePayload = &includePayload
		response, err := responseClient.EPBSProposal(ctx, &responseOpts)
		if err != nil {
			return nil, err
		}
		response.Data.GloasContents.KZGProofs = []deneb.KZGProof{{0x04}}
		response.Data.GloasContents.Blobs = []deneb.Blob{{0x05}}
		setSelfBuildProposal(t, response.Data)

		block := response.Data.GloasContents.Block
		generatedRoot, err := block.Body.HashTreeRoot()
		require.NoError(t, err)
		generatedBodyRoot = generatedRoot

		// Simulate a minimal-preset node: the transport's spec-aware retained
		// root deliberately differs from what the generated hasher computes.
		retainedBodyRoot = generatedBodyRoot
		retainedBodyRoot[0] ^= 0xff
		response.Data.BeaconBlockBodyRoot = &retainedBodyRoot

		blockRoot, err := (&phase0.BeaconBlockHeader{
			Slot:          block.Slot,
			ProposerIndex: block.ProposerIndex,
			ParentRoot:    block.ParentRoot,
			StateRoot:     block.StateRoot,
			BodyRoot:      retainedBodyRoot,
		}).HashTreeRoot()
		require.NoError(t, err)
		response.Data.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot = blockRoot

		return response, nil
	}

	proposalSubmitter := &capturingProposalSubmitter{}
	signer := mocksigner.New()
	blockSigner := &capturingBeaconBlockSigner{signature: phase0.BLSSignature{0x01}}
	envelopeSigner := &capturingExecutionPayloadEnvelopeSigner{signature: phase0.BLSSignature{0x03}}
	envelopeSubmitter := &capturingExecutionPayloadEnvelopeSubmitter{}

	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.Disabled),
		standard.WithMonitor(nullmetrics.New()),
		standard.WithProposalDataProvider(proposalClient),
		standard.WithChainTime(&forkChainTime{}),
		standard.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
		standard.WithProposalSubmitter(proposalSubmitter),
		standard.WithRANDAORevealSigner(signer),
		standard.WithBeaconBlockSigner(blockSigner),
		standard.WithExecutionPayloadEnvelopeSigner(envelopeSigner),
		standard.WithExecutionPayloadEnvelopeSubmitter(envelopeSubmitter),
		standard.WithBlobSidecarSigner(signer),
		standard.WithExecutionConfigProvider(&recordingExecutionConfigProvider{}),
		standard.WithBuilderRequestAuthSigner(&capturingBuilderRequestAuthSigner{}),
	)
	require.NoError(t, err)

	duty := beaconblockproposer.NewDuty(1, 0)
	duty.SetAccount(&testAccount{})
	duty.SetRandaoReveal(phase0.BLSSignature{0x02})

	require.NoError(t, service.Propose(ctx, duty))

	require.Equal(t, retainedBodyRoot, blockSigner.bodyRoot)
	require.NotEqual(t, generatedBodyRoot, blockSigner.bodyRoot)

	require.NotNil(t, proposalSubmitter.proposal)
	require.NotNil(t, proposalSubmitter.proposal.Gloas)
	require.NotNil(t, proposalSubmitter.proposal.Gloas.Message)
	require.Equal(t, duty.Slot(), proposalSubmitter.proposal.Gloas.Message.Slot)
	require.NotNil(t, envelopeSubmitter.opts)
	require.NotNil(t, envelopeSubmitter.opts.SignedExecutionPayloadEnvelope)
	require.NotNil(t, envelopeSubmitter.opts.SignedExecutionPayloadEnvelope.Gloas)
}

// TestProposeGloasMissingBodyRootFails proves that a proposal missing its
// retained body root -- as a provider that never set BeaconBlockBodyRoot would
// produce -- fails the duty outright rather than falling back to the generated,
// potentially-wrong Body.HashTreeRoot().  Nothing may be signed or submitted:
// signing over the wrong root would be worse than not proposing at all.
func TestProposeGloasMissingBodyRootFails(t *testing.T) {
	ctx := context.Background()

	proposalClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)
	responseClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)
	proposalClient.EPBSProposalFunc = func(ctx context.Context, opts *consensusapi.EPBSProposalOpts) (*consensusapi.Response[*consensusapi.VersionedEPBSProposal], error) {
		includePayload := true
		responseOpts := *opts
		responseOpts.IncludePayload = &includePayload
		response, err := responseClient.EPBSProposal(ctx, &responseOpts)
		if err != nil {
			return nil, err
		}
		response.Data.GloasContents.KZGProofs = []deneb.KZGProof{{0x04}}
		response.Data.GloasContents.Blobs = []deneb.Blob{{0x05}}
		setSelfBuildProposal(t, response.Data)
		blockRoot, err := response.Data.GloasContents.Block.HashTreeRoot()
		require.NoError(t, err)
		response.Data.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot = blockRoot
		// Simulate a provider that never populated the retained root.
		response.Data.BeaconBlockBodyRoot = nil

		return response, nil
	}

	proposalSubmitter := &capturingProposalSubmitter{}
	signer := mocksigner.New()
	blockSigner := &capturingBeaconBlockSigner{signature: phase0.BLSSignature{0x01}}
	envelopeSigner := &capturingExecutionPayloadEnvelopeSigner{signature: phase0.BLSSignature{0x03}}
	envelopeSubmitter := &capturingExecutionPayloadEnvelopeSubmitter{}

	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.Disabled),
		standard.WithMonitor(nullmetrics.New()),
		standard.WithProposalDataProvider(proposalClient),
		standard.WithChainTime(&forkChainTime{}),
		standard.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
		standard.WithProposalSubmitter(proposalSubmitter),
		standard.WithRANDAORevealSigner(signer),
		standard.WithBeaconBlockSigner(blockSigner),
		standard.WithExecutionPayloadEnvelopeSigner(envelopeSigner),
		standard.WithExecutionPayloadEnvelopeSubmitter(envelopeSubmitter),
		standard.WithBlobSidecarSigner(signer),
		standard.WithExecutionConfigProvider(&recordingExecutionConfigProvider{}),
		standard.WithBuilderRequestAuthSigner(&capturingBuilderRequestAuthSigner{}),
	)
	require.NoError(t, err)

	duty := beaconblockproposer.NewDuty(1, 0)
	duty.SetAccount(&testAccount{})
	duty.SetRandaoReveal(phase0.BLSSignature{0x02})

	err = service.Propose(ctx, duty)
	require.EqualError(t, err, "failed to propose block: failed to calculate hash tree root of ePBS block body: no beacon block body root")
	require.Zero(t, blockSigner.calls)
	require.Zero(t, envelopeSigner.calls)
	require.Nil(t, proposalSubmitter.proposal)
	require.Zero(t, proposalSubmitter.calls)
	require.Nil(t, envelopeSubmitter.opts)
}

func TestProposeGloasStartsBothSignaturesBeforePublication(t *testing.T) {
	ctx := context.Background()
	proposalClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)
	responseClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)
	proposalClient.EPBSProposalFunc = func(ctx context.Context, opts *consensusapi.EPBSProposalOpts) (*consensusapi.Response[*consensusapi.VersionedEPBSProposal], error) {
		includePayload := true
		responseOpts := *opts
		responseOpts.IncludePayload = &includePayload
		response, err := responseClient.EPBSProposal(ctx, &responseOpts)
		if err != nil {
			return nil, err
		}
		response.Data.GloasContents.KZGProofs = []deneb.KZGProof{{0x04}}
		response.Data.GloasContents.Blobs = []deneb.Blob{{0x05}}
		setSelfBuildProposal(t, response.Data)
		blockRoot, err := response.Data.GloasContents.Block.HashTreeRoot()
		require.NoError(t, err)
		response.Data.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot = blockRoot

		return response, nil
	}

	blockSigningStarted := make(chan struct{}, 1)
	envelopeSigningStarted := make(chan struct{}, 1)
	releaseSignatures := make(chan struct{})
	defer func() {
		select {
		case <-releaseSignatures:
		default:
			close(releaseSignatures)
		}
	}()
	proposalSubmitter := &capturingProposalSubmitter{}
	envelopeSubmitter := &capturingExecutionPayloadEnvelopeSubmitter{}
	blockSigner := &capturingBeaconBlockSigner{
		signature: phase0.BLSSignature{0x01},
		started:   blockSigningStarted,
		release:   releaseSignatures,
	}
	envelopeSigner := &capturingExecutionPayloadEnvelopeSigner{
		signature: phase0.BLSSignature{0x03},
		started:   envelopeSigningStarted,
		release:   releaseSignatures,
	}
	signer := mocksigner.New()
	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.Disabled),
		standard.WithMonitor(nullmetrics.New()),
		standard.WithProposalDataProvider(proposalClient),
		standard.WithChainTime(&forkChainTime{}),
		standard.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
		standard.WithProposalSubmitter(proposalSubmitter),
		standard.WithRANDAORevealSigner(signer),
		standard.WithBeaconBlockSigner(blockSigner),
		standard.WithExecutionPayloadEnvelopeSigner(envelopeSigner),
		standard.WithExecutionPayloadEnvelopeSubmitter(envelopeSubmitter),
		standard.WithBlobSidecarSigner(signer),
		standard.WithExecutionConfigProvider(&recordingExecutionConfigProvider{}),
		standard.WithBuilderRequestAuthSigner(&capturingBuilderRequestAuthSigner{}),
	)
	require.NoError(t, err)

	duty := beaconblockproposer.NewDuty(1, 0)
	duty.SetAccount(&testAccount{})
	duty.SetRandaoReveal(phase0.BLSSignature{0x02})
	result := make(chan error, 1)
	go func() {
		result <- service.Propose(ctx, duty)
	}()

	select {
	case <-blockSigningStarted:
	case <-time.After(time.Second):
		t.Fatal("block signing did not start")
	}
	select {
	case <-envelopeSigningStarted:
	case <-time.After(time.Second):
		t.Fatal("execution payload envelope signing did not start")
	}
	require.Nil(t, proposalSubmitter.proposal)
	require.Nil(t, envelopeSubmitter.opts)

	close(releaseSignatures)
	require.NoError(t, <-result)
	require.NotNil(t, proposalSubmitter.proposal)
	require.NotNil(t, envelopeSubmitter.opts)
}

func TestProposeGloasCancelsPeerSigningAfterFailure(t *testing.T) {
	ctx := context.Background()
	proposalClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)
	responseClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)
	proposalClient.EPBSProposalFunc = func(ctx context.Context, opts *consensusapi.EPBSProposalOpts) (*consensusapi.Response[*consensusapi.VersionedEPBSProposal], error) {
		includePayload := true
		responseOpts := *opts
		responseOpts.IncludePayload = &includePayload
		response, err := responseClient.EPBSProposal(ctx, &responseOpts)
		if err != nil {
			return nil, err
		}
		response.Data.GloasContents.KZGProofs = []deneb.KZGProof{{0x04}}
		response.Data.GloasContents.Blobs = []deneb.Blob{{0x05}}
		setSelfBuildProposal(t, response.Data)
		blockRoot, err := response.Data.GloasContents.Block.HashTreeRoot()
		require.NoError(t, err)
		response.Data.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot = blockRoot

		return response, nil
	}

	blockSigningStarted := make(chan struct{}, 1)
	envelopeSigningStarted := make(chan struct{}, 1)
	envelopeSigningCancelled := make(chan struct{}, 1)
	releaseBlockSigning := make(chan struct{})
	proposalSubmitter := &capturingProposalSubmitter{}
	envelopeSubmitter := &capturingExecutionPayloadEnvelopeSubmitter{}
	blockSigner := &capturingBeaconBlockSigner{
		err:     errors.New("block signing failed"),
		started: blockSigningStarted,
		release: releaseBlockSigning,
	}
	envelopeSigner := &contextBlockingExecutionPayloadEnvelopeSigner{
		started:   envelopeSigningStarted,
		cancelled: envelopeSigningCancelled,
	}
	signer := mocksigner.New()
	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.Disabled),
		standard.WithMonitor(nullmetrics.New()),
		standard.WithProposalDataProvider(proposalClient),
		standard.WithChainTime(&forkChainTime{}),
		standard.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
		standard.WithProposalSubmitter(proposalSubmitter),
		standard.WithRANDAORevealSigner(signer),
		standard.WithBeaconBlockSigner(blockSigner),
		standard.WithExecutionPayloadEnvelopeSigner(envelopeSigner),
		standard.WithExecutionPayloadEnvelopeSubmitter(envelopeSubmitter),
		standard.WithBlobSidecarSigner(signer),
		standard.WithExecutionConfigProvider(&recordingExecutionConfigProvider{}),
		standard.WithBuilderRequestAuthSigner(&capturingBuilderRequestAuthSigner{}),
	)
	require.NoError(t, err)

	duty := beaconblockproposer.NewDuty(1, 0)
	duty.SetAccount(&testAccount{})
	duty.SetRandaoReveal(phase0.BLSSignature{0x02})
	result := make(chan error, 1)
	go func() {
		result <- service.Propose(ctx, duty)
	}()

	select {
	case <-blockSigningStarted:
	case <-time.After(time.Second):
		t.Fatal("block signing did not start")
	}
	select {
	case <-envelopeSigningStarted:
	case <-time.After(time.Second):
		t.Fatal("execution payload envelope signing did not start")
	}
	close(releaseBlockSigning)

	select {
	case err := <-result:
		require.EqualError(t, err, "failed to propose block: failed to sign ePBS beacon block proposal: block signing failed")
	case <-time.After(time.Second):
		t.Fatal("proposal did not return after block signing failure")
	}
	select {
	case <-envelopeSigningCancelled:
	case <-time.After(time.Second):
		t.Fatal("execution payload envelope signing was not cancelled")
	}
	require.Nil(t, proposalSubmitter.proposal)
	require.Nil(t, envelopeSubmitter.opts)
}

func TestProposeGloasCancelsBlockedBlockSigningAfterEnvelopeFailure(t *testing.T) {
	ctx := context.Background()
	proposalClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)
	responseClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)
	proposalClient.EPBSProposalFunc = func(ctx context.Context, opts *consensusapi.EPBSProposalOpts) (*consensusapi.Response[*consensusapi.VersionedEPBSProposal], error) {
		includePayload := true
		responseOpts := *opts
		responseOpts.IncludePayload = &includePayload
		response, err := responseClient.EPBSProposal(ctx, &responseOpts)
		if err != nil {
			return nil, err
		}
		response.Data.GloasContents.KZGProofs = []deneb.KZGProof{{0x04}}
		response.Data.GloasContents.Blobs = []deneb.Blob{{0x05}}
		setSelfBuildProposal(t, response.Data)
		blockRoot, err := response.Data.GloasContents.Block.HashTreeRoot()
		require.NoError(t, err)
		response.Data.GloasContents.ExecutionPayloadEnvelope.BeaconBlockRoot = blockRoot

		return response, nil
	}

	blockSigningStarted := make(chan struct{}, 1)
	blockSigningCancelled := make(chan struct{}, 1)
	envelopeSigningStarted := make(chan struct{}, 1)
	proposalSubmitter := &capturingProposalSubmitter{}
	envelopeSubmitter := &capturingExecutionPayloadEnvelopeSubmitter{}
	signingErr := errors.New("signing failed")
	blockSigner := &contextBlockingBeaconBlockSigner{
		started:   blockSigningStarted,
		cancelled: blockSigningCancelled,
		err:       signingErr,
	}
	envelopeSigner := &capturingExecutionPayloadEnvelopeSigner{
		err:     signingErr,
		started: envelopeSigningStarted,
	}
	signer := mocksigner.New()
	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.Disabled),
		standard.WithMonitor(nullmetrics.New()),
		standard.WithProposalDataProvider(proposalClient),
		standard.WithChainTime(&forkChainTime{}),
		standard.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
		standard.WithProposalSubmitter(proposalSubmitter),
		standard.WithRANDAORevealSigner(signer),
		standard.WithBeaconBlockSigner(blockSigner),
		standard.WithExecutionPayloadEnvelopeSigner(envelopeSigner),
		standard.WithExecutionPayloadEnvelopeSubmitter(envelopeSubmitter),
		standard.WithBlobSidecarSigner(signer),
		standard.WithExecutionConfigProvider(&recordingExecutionConfigProvider{}),
		standard.WithBuilderRequestAuthSigner(&capturingBuilderRequestAuthSigner{}),
	)
	require.NoError(t, err)

	duty := beaconblockproposer.NewDuty(1, 0)
	duty.SetAccount(&testAccount{})
	duty.SetRandaoReveal(phase0.BLSSignature{0x02})
	result := make(chan error, 1)
	go func() {
		result <- service.Propose(ctx, duty)
	}()

	select {
	case <-blockSigningStarted:
	case <-time.After(time.Second):
		t.Fatal("block signing did not start")
	}
	select {
	case <-envelopeSigningStarted:
	case <-time.After(time.Second):
		t.Fatal("execution payload envelope signing did not start")
	}
	select {
	case err := <-result:
		require.EqualError(t, err, "failed to propose block: failed to sign execution payload envelope: signing failed")
	case <-time.After(time.Second):
		t.Fatal("proposal did not return after execution payload envelope signing failure")
	}
	select {
	case <-blockSigningCancelled:
	case <-time.After(time.Second):
		t.Fatal("block signing was not cancelled")
	}
	require.Nil(t, proposalSubmitter.proposal)
	require.Nil(t, envelopeSubmitter.opts)
}

func TestProposePreGloas(t *testing.T) {
	ctx := context.Background()

	proposalClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)
	responseClient, err := mockconsensusclient.New(ctx)
	require.NoError(t, err)
	proposalClient.ProposalFunc = responseClient.Proposal
	proposalClient.EPBSProposalFunc = func(context.Context, *consensusapi.EPBSProposalOpts) (*consensusapi.Response[*consensusapi.VersionedEPBSProposal], error) {
		return nil, errors.New("ePBS proposal endpoint called")
	}

	proposalSubmitter := &capturingProposalSubmitter{}
	signer := mocksigner.New()
	blockSigner := &capturingBeaconBlockSigner{signature: phase0.BLSSignature{0x01}}
	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.Disabled),
		standard.WithMonitor(nullmetrics.New()),
		standard.WithProposalDataProvider(proposalClient),
		standard.WithChainTime(&forkChainTime{gloasForkEpoch: 1}),
		standard.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
		standard.WithProposalSubmitter(proposalSubmitter),
		standard.WithExecutionPayloadEnvelopeSubmitter(responseClient),
		standard.WithRANDAORevealSigner(signer),
		standard.WithBeaconBlockSigner(blockSigner),
		standard.WithExecutionPayloadEnvelopeSigner(signer),
		standard.WithBlobSidecarSigner(signer),
		standard.WithExecutionConfigProvider(&recordingExecutionConfigProvider{}),
		standard.WithBuilderRequestAuthSigner(&capturingBuilderRequestAuthSigner{}),
	)
	require.NoError(t, err)

	duty := beaconblockproposer.NewDuty(1, 2)
	duty.SetAccount(&testAccount{})
	duty.SetRandaoReveal(phase0.BLSSignature{0x02})

	require.NoError(t, service.Propose(ctx, duty))
	require.NotNil(t, proposalSubmitter.proposal)
	require.Nil(t, proposalSubmitter.proposal.Gloas)
	require.Empty(t, proposalSubmitter.builderURL)
}

type capturingProposalSubmitter struct {
	proposal   *consensusapi.VersionedSignedProposal
	builderURL string
	calls      int
	err        error
}

func (s *capturingProposalSubmitter) SubmitProposal(_ context.Context, opts *consensusapi.SubmitProposalOpts) error {
	s.calls++
	s.proposal = opts.Proposal
	s.builderURL = opts.BuilderURL

	return s.err
}

var _ submitter.ProposalSubmitter = (*capturingProposalSubmitter)(nil)

type capturingBeaconBlockSigner struct {
	signature phase0.BLSSignature
	bodyRoot  phase0.Root
	calls     int
	err       error
	started   chan<- struct{}
	release   <-chan struct{}
}

type capturingExecutionPayloadEnvelopeSigner struct {
	signature phase0.BLSSignature
	envelope  *gloas.ExecutionPayloadEnvelope
	calls     int
	err       error
	started   chan<- struct{}
	release   <-chan struct{}
}

func (s *capturingExecutionPayloadEnvelopeSigner) SignExecutionPayloadEnvelope(
	_ context.Context,
	_ e2wtypes.Account,
	_ phase0.Slot,
	envelope *gloas.ExecutionPayloadEnvelope,
) (phase0.BLSSignature, error) {
	s.calls++
	s.envelope = envelope
	if s.started != nil {
		s.started <- struct{}{}
	}
	if s.release != nil {
		<-s.release
	}
	if s.err != nil {
		return phase0.BLSSignature{}, s.err
	}
	return s.signature, nil
}

var _ signer.ExecutionPayloadEnvelopeSigner = (*capturingExecutionPayloadEnvelopeSigner)(nil)

type contextBlockingExecutionPayloadEnvelopeSigner struct {
	started   chan<- struct{}
	cancelled chan<- struct{}
}

func (s *contextBlockingExecutionPayloadEnvelopeSigner) SignExecutionPayloadEnvelope(
	ctx context.Context,
	_ e2wtypes.Account,
	_ phase0.Slot,
	_ *gloas.ExecutionPayloadEnvelope,
) (phase0.BLSSignature, error) {
	s.started <- struct{}{}
	<-ctx.Done()
	s.cancelled <- struct{}{}

	return phase0.BLSSignature{}, ctx.Err()
}

var _ signer.ExecutionPayloadEnvelopeSigner = (*contextBlockingExecutionPayloadEnvelopeSigner)(nil)

type contextBlockingBeaconBlockSigner struct {
	started   chan<- struct{}
	cancelled chan<- struct{}
	err       error
}

func (s *contextBlockingBeaconBlockSigner) SignBeaconBlockProposal(
	ctx context.Context,
	_ e2wtypes.Account,
	_ phase0.Slot,
	_ phase0.ValidatorIndex,
	_ phase0.Root,
	_ phase0.Root,
	_ phase0.Root,
) (phase0.BLSSignature, error) {
	s.started <- struct{}{}
	<-ctx.Done()
	s.cancelled <- struct{}{}

	if s.err != nil {
		return phase0.BLSSignature{}, s.err
	}

	return phase0.BLSSignature{}, ctx.Err()
}

var _ signer.BeaconBlockSigner = (*contextBlockingBeaconBlockSigner)(nil)

type capturingExecutionPayloadEnvelopeSubmitter struct {
	opts  *consensusapi.SubmitExecutionPayloadEnvelopeOpts
	calls int
	err   error
}

func (s *capturingExecutionPayloadEnvelopeSubmitter) SubmitExecutionPayloadEnvelope(
	_ context.Context,
	opts *consensusapi.SubmitExecutionPayloadEnvelopeOpts,
) error {
	s.calls++
	s.opts = opts

	return s.err
}

var _ submitter.ExecutionPayloadEnvelopeSubmitter = (*capturingExecutionPayloadEnvelopeSubmitter)(nil)

func (s *capturingBeaconBlockSigner) SignBeaconBlockProposal(
	_ context.Context,
	_ e2wtypes.Account,
	_ phase0.Slot,
	_ phase0.ValidatorIndex,
	_ phase0.Root,
	_ phase0.Root,
	bodyRoot phase0.Root,
) (phase0.BLSSignature, error) {
	s.calls++
	s.bodyRoot = bodyRoot
	if s.started != nil {
		s.started <- struct{}{}
	}
	if s.release != nil {
		<-s.release
	}
	if s.err != nil {
		return phase0.BLSSignature{}, s.err
	}
	return s.signature, nil
}

type forkChainTime struct {
	gloasForkEpoch     phase0.Epoch
	hardForkEpochCalls int
	hardForkName       string
}

func (*forkChainTime) GenesisTime() time.Time {
	return time.Time{}
}

func (*forkChainTime) StartOfSlot(phase0.Slot) time.Time {
	return time.Time{}
}

func (*forkChainTime) StartOfEpoch(phase0.Epoch) time.Time {
	return time.Time{}
}

func (*forkChainTime) CurrentSlot() phase0.Slot {
	return 0
}

func (*forkChainTime) CurrentEpoch() phase0.Epoch {
	return 0
}

func (*forkChainTime) SlotToEpoch(phase0.Slot) phase0.Epoch {
	return 0
}

func (*forkChainTime) FirstSlotOfEpoch(phase0.Epoch) phase0.Slot {
	return 0
}

func (s *forkChainTime) HardForkEpoch(_ context.Context, hardForkName string) phase0.Epoch {
	s.hardForkEpochCalls++
	s.hardForkName = hardForkName

	return s.gloasForkEpoch
}

var _ chaintime.Service = (*forkChainTime)(nil)

type testAccount struct{}

func (*testAccount) ID() uuid.UUID {
	return uuid.Nil
}

func (*testAccount) Name() string {
	return "test"
}

func (*testAccount) PublicKey() e2types.PublicKey {
	return &testPublicKey{}
}

var _ e2wtypes.Account = (*testAccount)(nil)

type testPublicKey struct{}

func (*testPublicKey) Marshal() []byte {
	return make([]byte, phase0.PublicKeyLength)
}

func (*testPublicKey) Aggregate(e2types.PublicKey) {}

func (*testPublicKey) Copy() e2types.PublicKey {
	return &testPublicKey{}
}
