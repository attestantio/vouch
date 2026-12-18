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
	"strings"
	"testing"
	"testing/synctest"
	"time"

	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	apiv1 "github.com/attestantio/go-eth2-client/api/v1"
	mocketh2client "github.com/attestantio/go-eth2-client/mock"
	"github.com/attestantio/go-eth2-client/multi"
	"github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/payloadattester"
	"github.com/attestantio/vouch/services/payloadattester/standard"
	"github.com/attestantio/vouch/services/signer"
	"github.com/attestantio/vouch/services/submitter"
	"github.com/attestantio/vouch/strategies/payloadattestationdata/first"
	"github.com/attestantio/vouch/strategies/payloadattestationdata/majority"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/attestantio/vouch/testutil"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestAttestFetchesSignsAndSubmitsVersionedMessages(t *testing.T) {
	ctx := context.Background()
	capture := logger.NewLogCapture()
	client, err := mocketh2client.New(ctx)
	require.NoError(t, err)
	data := &gloas.PayloadAttestationData{
		BeaconBlockRoot: phase0.Root{0x01},
		Slot:            12,
		PayloadPresent:  true,
	}
	client.PayloadAttestationDataFunc = func(_ context.Context, opts *api.PayloadAttestationDataOpts) (*api.Response[*spec.VersionedPayloadAttestationData], error) {
		require.Equal(t, phase0.Slot(12), opts.Slot)
		return &api.Response[*spec.VersionedPayloadAttestationData]{Data: &spec.VersionedPayloadAttestationData{
			Version: spec.DataVersionGloas,
			Gloas:   data,
		}}, nil
	}

	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1, 2}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	signer := &recordingSigner{}
	submitter := &recordingSubmitter{}
	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.TraceLevel),
		standard.WithMonitor(prometheusMonitor{}),
		standard.WithPayloadAttestationDataProvider(client),
		standard.WithPayloadAttestationDataSigner(signer),
		standard.WithPayloadAttestationMessagesSubmitter(submitter),
	)
	require.NoError(t, err)

	duty := payloadattester.NewDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: 1})
	duty.AddDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: 2})
	duty.SetAccount(1, accounts[1])
	duty.SetAccount(2, accounts[2])

	countsBefore := payloadAttestationEventCounts(t)

	messages, err := service.Attest(ctx, duty, true)
	require.NoError(t, err)
	require.Len(t, messages, 2)
	require.Len(t, signer.accounts, 2)
	require.Same(t, data, signer.data)
	require.Len(t, submitter.messages, 2)
	require.Equal(t, spec.DataVersionGloas, submitter.messages[0].Version)
	require.Equal(t, phase0.ValidatorIndex(1), submitter.messages[0].Gloas.ValidatorIndex)
	require.Equal(t, phase0.ValidatorIndex(2), submitter.messages[1].Gloas.ValidatorIndex)

	counts := payloadAttestationEventCounts(t)
	for _, event := range []string{"produced", "signed", "submitted"} {
		require.Equal(t, countsBefore[event]+2, counts[event], event)
	}
	require.Equal(t, countsBefore["failed"], counts["failed"])
	require.True(t, capture.HasLog(map[string]any{"message": "Produced payload attestation data", "slot": uint64(12)}))
	require.True(t, capture.HasLog(map[string]any{"message": "Signed payload attestation messages", "slot": uint64(12), "count": 2}))
	require.True(t, capture.HasLog(map[string]any{"message": "Submitted payload attestation messages", "slot": uint64(12), "count": 2}))
}

func TestAttestRetriesUnavailablePayloadAttestationData(t *testing.T) {
	ctx := context.Background()
	client, err := mocketh2client.New(ctx)
	require.NoError(t, err)
	calls := 0
	client.PayloadAttestationDataFunc = func(_ context.Context, _ *api.PayloadAttestationDataOpts) (*api.Response[*spec.VersionedPayloadAttestationData], error) {
		calls++
		if calls == 1 {
			return nil, eth2client.ErrNoPayloadAttestationData
		}
		return &api.Response[*spec.VersionedPayloadAttestationData]{Data: &spec.VersionedPayloadAttestationData{
			Version: spec.DataVersionGloas,
			Gloas:   &gloas.PayloadAttestationData{Slot: 12},
		}}, nil
	}
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.Disabled),
		standard.WithMonitor(prometheusMonitor{}),
		standard.WithPayloadAttestationDataProvider(client),
		standard.WithPayloadAttestationDataSigner(&recordingSigner{}),
		standard.WithPayloadAttestationMessagesSubmitter(&recordingSubmitter{}),
	)
	require.NoError(t, err)
	duty := payloadattester.NewDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: 1})
	duty.SetAccount(1, accounts[1])

	_, err = service.Attest(ctx, duty, true)

	require.NoError(t, err)
	require.Equal(t, 2, calls)
}

func TestAttestStopsRetryingUnavailablePayloadAttestationData(t *testing.T) {
	tests := []struct {
		name     string
		cancel   bool
		minCalls int
		maxCalls int
	}{
		{
			name:     "RetryWindowElapsed",
			minCalls: 2,
			maxCalls: 11,
		},
		{
			name:     "ContextDone",
			cancel:   true,
			minCalls: 1,
			maxCalls: 1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client, err := mocketh2client.New(context.Background())
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			client.PayloadAttestationDataFunc = func(context.Context, *api.PayloadAttestationDataOpts) (*api.Response[*spec.VersionedPayloadAttestationData], error) {
				calls++
				if test.cancel {
					cancel()
				}
				return nil, eth2client.ErrNoPayloadAttestationData
			}
			accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
			require.NoError(t, err)
			signer := &recordingSigner{}
			service, err := standard.New(ctx,
				standard.WithLogLevel(zerolog.Disabled),
				standard.WithMonitor(prometheusMonitor{}),
				standard.WithPayloadAttestationDataProvider(client),
				standard.WithPayloadAttestationDataSigner(signer),
				standard.WithPayloadAttestationMessagesSubmitter(&recordingSubmitter{}),
			)
			require.NoError(t, err)
			duty := payloadattester.NewDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: 1})
			duty.SetAccount(1, accounts[1])

			_, err = service.Attest(ctx, duty, true)

			require.ErrorIs(t, err, eth2client.ErrNoPayloadAttestationData)
			require.GreaterOrEqual(t, calls, test.minCalls)
			require.LessOrEqual(t, calls, test.maxCalls)
			require.Empty(t, signer.accounts)
		})
	}
}

func TestAttestReportsDataFailuresAsUnavailable(t *testing.T) {
	tests := []struct {
		name     string
		response *api.Response[*spec.VersionedPayloadAttestationData]
		err      error
	}{
		{
			name: "ProviderError",
			err:  errors.New("split-response payload attestation data responses"),
		},
		{
			name: "StillUnavailableAfterRetries",
			err:  eth2client.ErrNoPayloadAttestationData,
		},
		{
			name: "NoData",
		},
		{
			name: "NotGloas",
			response: &api.Response[*spec.VersionedPayloadAttestationData]{Data: &spec.VersionedPayloadAttestationData{
				Version: spec.DataVersionFulu,
				Gloas:   &gloas.PayloadAttestationData{Slot: 12},
			}},
		},
		{
			name: "WrongSlot",
			response: &api.Response[*spec.VersionedPayloadAttestationData]{Data: &spec.VersionedPayloadAttestationData{
				Version: spec.DataVersionGloas,
				Gloas:   &gloas.PayloadAttestationData{Slot: 13},
			}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			client, err := mocketh2client.New(ctx)
			require.NoError(t, err)
			client.PayloadAttestationDataFunc = func(context.Context, *api.PayloadAttestationDataOpts) (*api.Response[*spec.VersionedPayloadAttestationData], error) {
				return test.response, test.err
			}
			accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
			require.NoError(t, err)
			signer := &recordingSigner{}
			service, err := standard.New(ctx,
				standard.WithLogLevel(zerolog.Disabled),
				standard.WithMonitor(prometheusMonitor{}),
				standard.WithPayloadAttestationDataProvider(client),
				standard.WithPayloadAttestationDataSigner(signer),
				standard.WithPayloadAttestationMessagesSubmitter(&recordingSubmitter{}),
			)
			require.NoError(t, err)
			duty := payloadattester.NewDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: 1})
			duty.SetAccount(1, accounts[1])

			_, err = service.Attest(ctx, duty, true)

			require.ErrorIs(t, err, payloadattester.ErrPayloadAttestationDataUnavailable)
			require.Empty(t, signer.accounts)
		})
	}
}

func TestAttestReportsUnavailableDataOnlyOnLastAttempt(t *testing.T) {
	tests := []struct {
		name            string
		lastAttempt     bool
		failed          float64
		warnOrErrorLogs int
	}{
		{
			name: "EarlyAttempt",
		},
		{
			name:            "LastAttempt",
			lastAttempt:     true,
			failed:          1,
			warnOrErrorLogs: 1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			capture := logger.NewLogCapture()
			client, err := mocketh2client.New(ctx)
			require.NoError(t, err)
			client.PayloadAttestationDataFunc = func(context.Context, *api.PayloadAttestationDataOpts) (*api.Response[*spec.VersionedPayloadAttestationData], error) {
				return nil, errors.New("split-response payload attestation data responses")
			}
			accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
			require.NoError(t, err)
			service, err := standard.New(ctx,
				standard.WithLogLevel(zerolog.TraceLevel),
				standard.WithMonitor(prometheusMonitor{}),
				standard.WithPayloadAttestationDataProvider(client),
				standard.WithPayloadAttestationDataSigner(&recordingSigner{}),
				standard.WithPayloadAttestationMessagesSubmitter(&recordingSubmitter{}),
			)
			require.NoError(t, err)
			duty := payloadattester.NewDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: 1})
			duty.SetAccount(1, accounts[1])
			failedBefore := payloadAttestationEventCounts(t)["failed"]

			_, err = service.Attest(ctx, duty, test.lastAttempt)

			require.ErrorIs(t, err, payloadattester.ErrPayloadAttestationDataUnavailable)
			require.Equal(t, failedBefore+test.failed, payloadAttestationEventCounts(t)["failed"])
			warnOrErrorLogs := 0
			for _, entry := range capture.Entries() {
				if entry["level"] == "warn" || entry["level"] == "error" {
					warnOrErrorLogs++
				}
			}
			require.Equal(t, test.warnOrErrorLogs, warnOrErrorLogs)
		})
	}
}

func TestAttestTracesEveryFailedRequest(t *testing.T) {
	ctx := context.Background()
	spanRecorder := tracetest.NewSpanRecorder()
	tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spanRecorder))
	previousTracerProvider := otel.GetTracerProvider()
	otel.SetTracerProvider(tracerProvider)
	t.Cleanup(func() {
		otel.SetTracerProvider(previousTracerProvider)
		require.NoError(t, tracerProvider.Shutdown(ctx))
	})
	client, err := mocketh2client.New(ctx)
	require.NoError(t, err)
	calls := 0
	client.PayloadAttestationDataFunc = func(context.Context, *api.PayloadAttestationDataOpts) (*api.Response[*spec.VersionedPayloadAttestationData], error) {
		calls++
		if calls == 1 {
			return nil, eth2client.ErrNoPayloadAttestationData
		}
		return nil, errors.New("split-response payload attestation data responses")
	}
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.Disabled),
		standard.WithMonitor(prometheusMonitor{}),
		standard.WithPayloadAttestationDataProvider(client),
		standard.WithPayloadAttestationDataSigner(&recordingSigner{}),
		standard.WithPayloadAttestationMessagesSubmitter(&recordingSubmitter{}),
	)
	require.NoError(t, err)
	duty := payloadattester.NewDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: 1})
	duty.SetAccount(1, accounts[1])

	_, err = service.Attest(ctx, duty, false)
	require.Error(t, err)

	failed := make(map[string]int)
	for _, span := range spanRecorder.Ended() {
		if span.Status().Code == codes.Error && len(span.Events()) > 0 {
			failed[span.Name()]++
		}
	}
	require.Equal(t, map[string]int{"PayloadAttestationData": 2, "Attest": 1}, failed)
}

func TestAttestDoesNotReportSigningOrSubmissionFailuresAsUnavailable(t *testing.T) {
	tests := []struct {
		name        string
		signer      signer.PayloadAttestationDataSigner
		submitter   submitter.PayloadAttestationMessagesSubmitter
		lastAttempt bool
	}{
		{
			name:      "EarlySigningFailure",
			signer:    failingSigner{},
			submitter: &recordingSubmitter{},
		},
		{
			name:        "LastSigningFailure",
			signer:      failingSigner{},
			submitter:   &recordingSubmitter{},
			lastAttempt: true,
		},
		{
			name:      "EarlySubmissionFailure",
			signer:    &recordingSigner{},
			submitter: failingSubmitter{},
		},
		{
			name:        "LastSubmissionFailure",
			signer:      &recordingSigner{},
			submitter:   failingSubmitter{},
			lastAttempt: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			capture := logger.NewLogCapture()
			client, err := mocketh2client.New(ctx)
			require.NoError(t, err)
			client.PayloadAttestationDataFunc = func(context.Context, *api.PayloadAttestationDataOpts) (*api.Response[*spec.VersionedPayloadAttestationData], error) {
				return &api.Response[*spec.VersionedPayloadAttestationData]{Data: &spec.VersionedPayloadAttestationData{
					Version: spec.DataVersionGloas,
					Gloas:   &gloas.PayloadAttestationData{Slot: 12},
				}}, nil
			}
			accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
			require.NoError(t, err)
			service, err := standard.New(ctx,
				standard.WithLogLevel(zerolog.TraceLevel),
				standard.WithMonitor(prometheusMonitor{}),
				standard.WithPayloadAttestationDataProvider(client),
				standard.WithPayloadAttestationDataSigner(test.signer),
				standard.WithPayloadAttestationMessagesSubmitter(test.submitter),
			)
			require.NoError(t, err)
			duty := payloadattester.NewDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: 1})
			duty.SetAccount(1, accounts[1])
			failedBefore := payloadAttestationEventCounts(t)["failed"]

			_, err = service.Attest(ctx, duty, test.lastAttempt)

			require.Error(t, err)
			require.NotErrorIs(t, err, payloadattester.ErrPayloadAttestationDataUnavailable)
			// The caller does not retry after signing, so even an early attempt reports the failure.
			require.Equal(t, failedBefore+1, payloadAttestationEventCounts(t)["failed"])
			errorLogs := 0
			for _, entry := range capture.Entries() {
				if entry["level"] == "error" {
					errorLogs++
				}
			}
			require.Equal(t, 1, errorLogs)
		})
	}
}

func TestAttestRejectsDataForDifferentSlotBeforeSigningOrSubmitting(t *testing.T) {
	ctx := context.Background()
	capture := logger.NewLogCapture()
	client, err := mocketh2client.New(ctx)
	require.NoError(t, err)
	client.PayloadAttestationDataFunc = func(_ context.Context, _ *api.PayloadAttestationDataOpts) (*api.Response[*spec.VersionedPayloadAttestationData], error) {
		return &api.Response[*spec.VersionedPayloadAttestationData]{Data: &spec.VersionedPayloadAttestationData{
			Version: spec.DataVersionGloas,
			Gloas: &gloas.PayloadAttestationData{
				Slot: 13,
			},
		}}, nil
	}

	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	signer := &recordingSigner{}
	submitter := &recordingSubmitter{}
	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.TraceLevel),
		standard.WithMonitor(prometheusMonitor{}),
		standard.WithPayloadAttestationDataProvider(client),
		standard.WithPayloadAttestationDataSigner(signer),
		standard.WithPayloadAttestationMessagesSubmitter(submitter),
	)
	require.NoError(t, err)

	duty := payloadattester.NewDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: 1})
	duty.SetAccount(1, accounts[1])
	failedBefore := payloadAttestationEventCounts(t)["failed"]

	_, err = service.Attest(ctx, duty, true)
	require.EqualError(t, err, "failed to obtain payload attestation data: payload attestation data slot 13 does not match duty slot 12")
	require.Empty(t, signer.accounts)
	require.Empty(t, submitter.messages)

	require.Equal(t, failedBefore+1, payloadAttestationEventCounts(t)["failed"])
	require.True(t, capture.HasLog(map[string]any{"message": "Failed to produce payload attestation data", "slot": uint64(12)}))
}

func TestAttestRecordsSubmissionFailure(t *testing.T) {
	ctx := context.Background()
	capture := logger.NewLogCapture()
	client, err := mocketh2client.New(ctx)
	require.NoError(t, err)
	data := &gloas.PayloadAttestationData{Slot: 12}
	client.PayloadAttestationDataFunc = func(context.Context, *api.PayloadAttestationDataOpts) (*api.Response[*spec.VersionedPayloadAttestationData], error) {
		return &api.Response[*spec.VersionedPayloadAttestationData]{Data: &spec.VersionedPayloadAttestationData{
			Version: spec.DataVersionGloas,
			Gloas:   data,
		}}, nil
	}

	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.TraceLevel),
		standard.WithMonitor(prometheusMonitor{}),
		standard.WithPayloadAttestationDataProvider(client),
		standard.WithPayloadAttestationDataSigner(&recordingSigner{}),
		standard.WithPayloadAttestationMessagesSubmitter(failingSubmitter{}),
	)
	require.NoError(t, err)
	duty := payloadattester.NewDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: 1})
	duty.SetAccount(1, accounts[1])
	failedBefore := payloadAttestationEventCounts(t)["failed"]

	_, err = service.Attest(ctx, duty, true)

	require.EqualError(t, err, "failed to submit payload attestation messages: submission failed")
	require.Equal(t, failedBefore+1, payloadAttestationEventCounts(t)["failed"])
	require.True(t, capture.HasLog(map[string]any{"message": "Failed to submit payload attestation messages", "slot": uint64(12)}))
}

func TestPrepareRecordsScheduledPayloadAttestation(t *testing.T) {
	ctx := context.Background()
	capture := logger.NewLogCapture()
	client, err := mocketh2client.New(ctx)
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.TraceLevel),
		standard.WithMonitor(prometheusMonitor{}),
		standard.WithPayloadAttestationDataProvider(client),
		standard.WithPayloadAttestationDataSigner(&recordingSigner{}),
		standard.WithPayloadAttestationMessagesSubmitter(&recordingSubmitter{}),
	)
	require.NoError(t, err)
	duty := payloadattester.NewDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: 1})
	duty.AddDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: 2})
	preparedBefore := payloadAttestationEventCounts(t)["scheduled"]

	require.NoError(t, service.Prepare(ctx, duty))

	require.Equal(t, preparedBefore+2, payloadAttestationEventCounts(t)["scheduled"])
	require.True(t, capture.HasLog(map[string]any{"message": "Scheduled payload attestations", "slot": uint64(12), "count": 2}))
}

func payloadAttestationEventCounts(t *testing.T) map[string]float64 {
	t.Helper()

	eventCounts := make(map[string]float64)
	metricFamilies, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, family := range metricFamilies {
		if family.GetName() != "vouch_payloadattestation_process_events_total" {
			continue
		}
		for _, metric := range family.Metric {
			for _, label := range metric.Label {
				if label.GetName() == "outcome" {
					eventCounts[label.GetValue()] = metric.GetCounter().GetValue()
				}
			}
		}
	}

	return eventCounts
}

type prometheusMonitor struct{}

func (prometheusMonitor) Presenter() string {
	return "prometheus"
}

type recordingSigner struct {
	accounts []e2wtypes.Account
	data     *gloas.PayloadAttestationData
}

func (s *recordingSigner) SignPayloadAttestationData(_ context.Context, accounts []e2wtypes.Account, data *gloas.PayloadAttestationData) ([]phase0.BLSSignature, error) {
	s.accounts = accounts
	s.data = data
	sigs := make([]phase0.BLSSignature, len(accounts))
	for i := range sigs {
		sigs[i][0] = byte(i + 1)
	}
	return sigs, nil
}

type failingSigner struct{}

func (failingSigner) SignPayloadAttestationData(context.Context, []e2wtypes.Account, *gloas.PayloadAttestationData) ([]phase0.BLSSignature, error) {
	return nil, errors.New("signing failed")
}

type recordingSubmitter struct {
	messages []*spec.VersionedPayloadAttestationMessage
}

type failingSubmitter struct{}

func (failingSubmitter) SubmitPayloadAttestationMessages(context.Context, *api.SubmitPayloadAttestationMessagesOpts) error {
	return errors.New("submission failed")
}

func (s *recordingSubmitter) SubmitPayloadAttestationMessages(_ context.Context, opts *api.SubmitPayloadAttestationMessagesOpts) error {
	s.messages = opts.Messages
	return nil
}

const (
	unavailablePrefix = "failed to obtain payload attestation data: "
	noDataDebug       = "No usable payload attestation data obtained; not attesting"
	failedError       = "Failed to produce payload attestation data"
	retryDebug        = "Payload attestation data not usable yet; will retry"
)

// dataResult is the answer to one payload attestation data request.
type dataResult struct {
	response *api.Response[*spec.VersionedPayloadAttestationData]
	err      error
}

func noData() dataResult {
	return dataResult{err: eth2client.ErrNoPayloadAttestationData}
}

func failure(err error) dataResult {
	return dataResult{err: err}
}

func response(data *spec.VersionedPayloadAttestationData) dataResult {
	return dataResult{response: &api.Response[*spec.VersionedPayloadAttestationData]{Data: data}}
}

// gloasData is valid data for the slot, with every field the majority strategy groups answers by.
func gloasData(slot phase0.Slot) dataResult {
	return response(&spec.VersionedPayloadAttestationData{
		Version: spec.DataVersionGloas,
		Gloas: &gloas.PayloadAttestationData{
			BeaconBlockRoot:   phase0.Root{0x01},
			Slot:              slot,
			PayloadPresent:    true,
			BlobDataAvailable: true,
		},
	})
}

// attestScenario describes calls of Attest for slot 12 and how the beacon nodes answer them.
type attestScenario struct {
	validators int
	// withoutAccount is how many of the last validators are assigned to the duty but have no account.
	withoutAccount int
	// results answer the payload attestation data requests in turn; the last answers every later one.
	results []dataResult
	// cancelOnRequest cancels the attempt's context during every payload attestation data request.
	cancelOnRequest bool
	// signer and submitter replace the recording ones when set.
	signer    signer.PayloadAttestationDataSigner
	submitter submitter.PayloadAttestationMessagesSubmitter
}

// attestObservation is what calls of Attest left behind.
type attestObservation struct {
	// err and elapsed are those of the last attempt.
	err            error
	elapsed        time.Duration
	requests       int
	failedRequests int
	outcomes       map[string]float64
	logs           *logger.LogCapture
	spans          []sdktrace.ReadOnlySpan
	// signer and submitter are untouched when the scenario replaces them.
	signer    *recordingSigner
	submitter *recordingSubmitter
}

// newDuty returns a duty for slot 12 with an account for each of validators 1 to validators.
func newDuty(t *testing.T, validators int) *payloadattester.Duty {
	t.Helper()

	indices := make([]phase0.ValidatorIndex, validators)
	for i := range indices {
		indices[i] = phase0.ValidatorIndex(i + 1)
	}
	accounts, err := testutil.CreateTestWalletAndAccounts(indices, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	duty := payloadattester.NewDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: indices[0]})
	for _, index := range indices {
		duty.AddDuty(&apiv1.PTCDuty{Slot: 12, ValidatorIndex: index})
		duty.SetAccount(index, accounts[index])
	}

	return duty
}

// newAttester returns the attester under test, with trace logging, over the given provider, signer and submitter.
func newAttester(t *testing.T,
	provider eth2client.PayloadAttestationDataProvider,
	dataSigner signer.PayloadAttestationDataSigner,
	messagesSubmitter submitter.PayloadAttestationMessagesSubmitter,
) *standard.Service {
	t.Helper()

	service, err := standard.New(context.Background(),
		standard.WithLogLevel(zerolog.TraceLevel),
		standard.WithMonitor(prometheusMonitor{}),
		standard.WithPayloadAttestationDataProvider(provider),
		standard.WithPayloadAttestationDataSigner(dataSigner),
		standard.WithPayloadAttestationMessagesSubmitter(messagesSubmitter),
	)
	require.NoError(t, err)

	return service
}

// observeAttest calls Attest once per attempt on a fake clock, with lastAttempt set from attempts,
// so the retry window passes without waiting.
func observeAttest(t *testing.T, scenario attestScenario, attempts ...bool) attestObservation {
	t.Helper()

	spanRecorder := recordSpans(t)
	observation := attestObservation{signer: &recordingSigner{}, submitter: &recordingSubmitter{}}
	var cancel context.CancelFunc
	// A struct literal, not mocketh2client.New: New starts a goroutine that never ends here.
	client := &mocketh2client.Service{}
	client.PayloadAttestationDataFunc = func(context.Context, *api.PayloadAttestationDataOpts) (*api.Response[*spec.VersionedPayloadAttestationData], error) {
		result := scenario.results[min(observation.requests, len(scenario.results)-1)]
		observation.requests++
		if result.err != nil {
			observation.failedRequests++
		}
		if scenario.cancelOnRequest {
			cancel()
		}

		return result.response, result.err
	}

	duty := newDuty(t, scenario.validators)
	for i := scenario.validators - scenario.withoutAccount; i < scenario.validators; i++ {
		duty.SetAccount(phase0.ValidatorIndex(i+1), nil)
	}

	var dataSigner signer.PayloadAttestationDataSigner = observation.signer
	if scenario.signer != nil {
		dataSigner = scenario.signer
	}
	var messagesSubmitter submitter.PayloadAttestationMessagesSubmitter = observation.submitter
	if scenario.submitter != nil {
		messagesSubmitter = scenario.submitter
	}
	observation.logs = logger.NewLogCapture()
	service := newAttester(t, client, dataSigner, messagesSubmitter)

	before := payloadAttestationEventCounts(t)
	for _, lastAttempt := range attempts {
		synctest.Test(t, func(*testing.T) {
			var ctx context.Context
			ctx, cancel = context.WithCancel(context.Background())
			defer cancel()
			started := time.Now()
			_, observation.err = service.Attest(ctx, duty, lastAttempt)
			observation.elapsed = time.Since(started)
			synctest.Wait()
		})
	}
	observation.outcomes = eventDeltas(before, payloadAttestationEventCounts(t))
	observation.spans = spanRecorder.Ended()

	return observation
}

func recordSpans(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()

	spanRecorder := tracetest.NewSpanRecorder()
	tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spanRecorder))
	previousTracerProvider := otel.GetTracerProvider()
	otel.SetTracerProvider(tracerProvider)
	t.Cleanup(func() {
		otel.SetTracerProvider(previousTracerProvider)
		require.NoError(t, tracerProvider.Shutdown(context.Background()))
	})

	return spanRecorder
}

// eventDeltas returns the outcomes whose count changed between two snapshots, and by how much.
func eventDeltas(before map[string]float64, after map[string]float64) map[string]float64 {
	deltas := make(map[string]float64)
	for outcome, count := range after {
		if delta := count - before[outcome]; delta != 0 {
			deltas[outcome] = delta
		}
	}

	return deltas
}

// logMessages returns the messages logged at each level above trace.
func logMessages(capture *logger.LogCapture) map[string][]string {
	messages := make(map[string][]string)
	for _, entry := range capture.Entries() {
		level, _ := entry["level"].(string)
		if level == "trace" {
			continue
		}
		message, _ := entry["message"].(string)
		messages[level] = append(messages[level], message)
	}

	return messages
}

// requireTraces checks the status of each Attest span, in call order, and that every payload
// attestation data request has a span that is an error only when the request failed.
func requireTraces(t *testing.T, observation attestObservation, attestStatuses ...codes.Code) {
	t.Helper()

	var attestSpans, requestSpans []sdktrace.ReadOnlySpan
	for _, span := range observation.spans {
		switch span.Name() {
		case "Attest":
			attestSpans = append(attestSpans, span)
		case "PayloadAttestationData":
			requestSpans = append(requestSpans, span)
		}
	}

	statuses := make([]codes.Code, len(attestSpans))
	for i, span := range attestSpans {
		statuses[i] = span.Status().Code
		// The error is recorded on the span exactly when the span is flagged.
		require.Equal(t, span.Status().Code == codes.Error, len(span.Events()) > 0)
	}
	require.Equal(t, attestStatuses, statuses)

	require.Len(t, requestSpans, observation.requests)
	failed := 0
	for _, span := range requestSpans {
		if span.Status().Code == codes.Error {
			failed++
		}
	}
	require.Equal(t, observation.failedRequests, failed)
}

// noOutcome stands for an Attest span that has no "outcome" attribute, which differs from one that has it empty.
const noOutcome = "(none)"

// requireOutcomeAttributes checks the "outcome" attribute of each Attest span, in call order.
func requireOutcomeAttributes(t *testing.T, observation attestObservation, outcomes ...string) {
	t.Helper()

	var attributes []string
	for _, span := range observation.spans {
		if span.Name() != "Attest" {
			continue
		}
		outcome := noOutcome
		for _, attr := range span.Attributes() {
			if attr.Key == "outcome" {
				outcome = attr.Value.AsString()
			}
		}
		attributes = append(attributes, outcome)
	}
	require.Equal(t, outcomes, attributes)
}

func TestAttestReportsNoDataOnLastAttempt(t *testing.T) {
	tests := []struct {
		name     string
		scenario attestScenario
		requests int
		elapsed  time.Duration
		cause    string
	}{
		{
			name:     "NoDataAfterRetries",
			scenario: attestScenario{validators: 2, results: []dataResult{noData()}},
			requests: 11,
			elapsed:  500 * time.Millisecond,
			cause:    "no payload attestation data available",
		},
		{
			// The majority strategy surfaces the sentinel when valid data falls short of the threshold.
			name: "NoDataWithBelowQuorumData",
			scenario: attestScenario{validators: 1, results: []dataResult{
				failure(fmt.Errorf("payload attestation data count of 1 lower than threshold 2: %w", eth2client.ErrNoPayloadAttestationData)),
			}},
			requests: 11,
			elapsed:  500 * time.Millisecond,
			cause:    "payload attestation data count of 1 lower than threshold 2: no payload attestation data available",
		},
		{
			// The attester reports what the provider surfaced, and the log line keeps all of its text.
			name: "NoDataWithProviderTimeout",
			scenario: attestScenario{validators: 1, results: []dataResult{
				failure(fmt.Errorf("%w; %w", eth2client.ErrNoPayloadAttestationData, context.DeadlineExceeded)),
			}},
			requests: 11,
			elapsed:  500 * time.Millisecond,
			cause:    "no payload attestation data available; context deadline exceeded",
		},
		{
			name:     "ContextEnds",
			scenario: attestScenario{validators: 1, results: []dataResult{noData()}, cancelOnRequest: true},
			requests: 1,
			cause:    "no payload attestation data available",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			observation := observeAttest(t, test.scenario, true)

			require.EqualError(t, observation.err, unavailablePrefix+test.cause)
			require.ErrorIs(t, observation.err, payloadattester.ErrPayloadAttestationDataUnavailable)
			require.ErrorIs(t, observation.err, eth2client.ErrNoPayloadAttestationData)
			require.Equal(t, test.requests, observation.requests)
			require.Equal(t, test.elapsed, observation.elapsed)
			require.Equal(t, map[string]float64{"no_data": float64(test.scenario.validators)}, observation.outcomes)
			require.Equal(t, map[string][]string{"debug": {noDataDebug}}, logMessages(observation.logs))
			require.True(t, observation.logs.HasLog(map[string]any{"level": "debug", "message": noDataDebug, "slot": uint64(12), "error": test.cause}))
			requireTraces(t, observation, codes.Unset)
			requireOutcomeAttributes(t, observation, "no_data")
			require.Empty(t, observation.signer.accounts)
			require.Empty(t, observation.submitter.messages)
		})
	}
}

func TestAttestDoesNotReportNoDataBeforeLastAttempt(t *testing.T) {
	observation := observeAttest(t, attestScenario{validators: 1, results: []dataResult{noData()}}, false)

	require.EqualError(t, observation.err, unavailablePrefix+"no payload attestation data available")
	require.ErrorIs(t, observation.err, payloadattester.ErrPayloadAttestationDataUnavailable)
	require.ErrorIs(t, observation.err, eth2client.ErrNoPayloadAttestationData)
	require.Equal(t, 11, observation.requests)
	require.Equal(t, 500*time.Millisecond, observation.elapsed)
	require.Empty(t, observation.outcomes)
	require.Equal(t, map[string][]string{"debug": {retryDebug}}, logMessages(observation.logs))
	require.True(t, observation.logs.HasLog(map[string]any{"level": "debug", "message": retryDebug, "slot": uint64(12), "error": "no payload attestation data available"}))
	requireTraces(t, observation, codes.Error)
	requireOutcomeAttributes(t, observation, noOutcome)
}

func TestAttestCountsNoDataOnceAcrossAttempts(t *testing.T) {
	observation := observeAttest(t, attestScenario{validators: 2, results: []dataResult{noData()}}, false, true)

	require.Equal(t, map[string]float64{"no_data": 2}, observation.outcomes)
	require.Equal(t, map[string][]string{"debug": {retryDebug, noDataDebug}}, logMessages(observation.logs))
	require.True(t, observation.logs.HasLog(map[string]any{"level": "debug", "message": retryDebug, "slot": uint64(12), "error": "no payload attestation data available"}))
	require.True(t, observation.logs.HasLog(map[string]any{"level": "debug", "message": noDataDebug, "slot": uint64(12), "error": "no payload attestation data available"}))
	requireTraces(t, observation, codes.Error, codes.Unset)
	requireOutcomeAttributes(t, observation, noOutcome, "no_data")
}

func TestAttestCountsNoDataForValidatorsWithAccountsOnly(t *testing.T) {
	observation := observeAttest(t, attestScenario{validators: 2, withoutAccount: 1, results: []dataResult{noData()}}, true)

	require.ErrorIs(t, observation.err, eth2client.ErrNoPayloadAttestationData)
	require.Equal(t, map[string]float64{"no_data": 1}, observation.outcomes)
	require.Equal(t, map[string][]string{"debug": {noDataDebug}}, logMessages(observation.logs))
	require.True(t, observation.logs.HasLog(map[string]any{"level": "debug", "message": noDataDebug, "slot": uint64(12), "error": "no payload attestation data available"}))
}

func TestAttestSucceedsWhenDataArrivesDuringRetries(t *testing.T) {
	observation := observeAttest(t, attestScenario{validators: 2, results: []dataResult{noData(), gloasData(12)}}, true)

	require.NoError(t, observation.err)
	require.Equal(t, 2, observation.requests)
	require.Equal(t, 50*time.Millisecond, observation.elapsed)
	require.Equal(t, map[string]float64{"produced": 2, "signed": 2, "submitted": 2}, observation.outcomes)
	require.Empty(t, logMessages(observation.logs))
	requireTraces(t, observation, codes.Unset)
	requireOutcomeAttributes(t, observation, noOutcome)
	require.Len(t, observation.signer.accounts, 2)
	require.Len(t, observation.submitter.messages, 2)
}

func TestAttestKeepsOtherPayloadAttestationDataFailuresAsFailed(t *testing.T) {
	tests := []struct {
		name     string
		results  []dataResult
		requests int
		cause    string
	}{
		{
			name:     "ProviderError",
			results:  []dataResult{failure(errors.New("split-response payload attestation data responses"))},
			requests: 1,
			cause:    "split-response payload attestation data responses",
		},
		{
			name:     "ProviderTimeout",
			results:  []dataResult{failure(context.DeadlineExceeded)},
			requests: 1,
			cause:    "context deadline exceeded",
		},
		{
			// Only the sentinel's identity counts, not its text.
			name:     "ErrorWithTheSentinelsText",
			results:  []dataResult{failure(errors.New("no payload attestation data available"))},
			requests: 1,
			cause:    "no payload attestation data available",
		},
		{
			name:     "BelowQuorumWithoutNoData",
			results:  []dataResult{failure(errors.New("payload attestation data count of 1 lower than threshold 2"))},
			requests: 1,
			cause:    "payload attestation data count of 1 lower than threshold 2",
		},
		{
			// The sentinel on an earlier request does not outweigh the failure that ended the attempt.
			name:     "NoDataThenProviderError",
			results:  []dataResult{noData(), failure(errors.New("split-response payload attestation data responses"))},
			requests: 2,
			cause:    "split-response payload attestation data responses",
		},
		{
			name:     "NoResponse",
			results:  []dataResult{{}},
			requests: 1,
			cause:    "no payload attestation data returned",
		},
		{
			name:     "NoDataInResponse",
			results:  []dataResult{response(nil)},
			requests: 1,
			cause:    "no payload attestation data returned",
		},
		{
			// The data is for the right slot, so the version is the only thing wrong with it.
			name: "NotGloas",
			results: []dataResult{response(&spec.VersionedPayloadAttestationData{
				Version: spec.DataVersionFulu,
				Gloas:   &gloas.PayloadAttestationData{Slot: 12},
			})},
			requests: 1,
			cause:    "payload attestation data is not Gloas",
		},
		{
			name:     "GloasDataMissing",
			results:  []dataResult{response(&spec.VersionedPayloadAttestationData{Version: spec.DataVersionGloas})},
			requests: 1,
			cause:    "payload attestation data is not Gloas",
		},
		{
			name:     "WrongSlot",
			results:  []dataResult{gloasData(13)},
			requests: 1,
			cause:    "payload attestation data slot 13 does not match duty slot 12",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			observation := observeAttest(t, attestScenario{validators: 2, results: test.results}, true)

			require.EqualError(t, observation.err, unavailablePrefix+test.cause)
			require.ErrorIs(t, observation.err, payloadattester.ErrPayloadAttestationDataUnavailable)
			require.NotErrorIs(t, observation.err, eth2client.ErrNoPayloadAttestationData)
			require.Equal(t, test.requests, observation.requests)
			require.Equal(t, map[string]float64{"failed": 2}, observation.outcomes)
			require.Equal(t, map[string][]string{"error": {failedError}}, logMessages(observation.logs))
			require.True(t, observation.logs.HasLog(map[string]any{"level": "error", "message": failedError, "slot": uint64(12), "error": test.cause}))
			requireTraces(t, observation, codes.Error)
			requireOutcomeAttributes(t, observation, noOutcome)
			require.Empty(t, observation.signer.accounts)
			require.Empty(t, observation.submitter.messages)
		})
	}
}

func TestAttestKeepsSigningAndSubmissionFailuresAsFailedWhateverTheirCause(t *testing.T) {
	// A component can return the no-data error alone, or the whole data failure that only an injected one wraps.
	noDataCause := fmt.Errorf("beacon node: %w", eth2client.ErrNoPayloadAttestationData)
	dataFailureCause := fmt.Errorf("%w: %w", payloadattester.ErrPayloadAttestationDataUnavailable, eth2client.ErrNoPayloadAttestationData)
	tests := []struct {
		name        string
		scenario    attestScenario
		cause       error
		err         string
		message     string
		outcomes    map[string]float64
		unavailable bool
	}{
		{
			name:     "SigningFailure",
			scenario: attestScenario{validators: 1, results: []dataResult{gloasData(12)}, signer: errSigner{err: noDataCause}},
			cause:    noDataCause,
			err:      "failed to sign payload attestation data: beacon node: no payload attestation data available",
			message:  "Failed to sign payload attestation data",
			outcomes: map[string]float64{"produced": 1, "failed": 1},
		},
		{
			name:     "SubmissionFailure",
			scenario: attestScenario{validators: 1, results: []dataResult{gloasData(12)}, submitter: errSubmitter{err: noDataCause}},
			cause:    noDataCause,
			err:      "failed to submit payload attestation messages: beacon node: no payload attestation data available",
			message:  "Failed to submit payload attestation messages",
			outcomes: map[string]float64{"produced": 1, "signed": 1, "failed": 1},
		},
		{
			name:        "SigningFailureWrappingDataFailure",
			scenario:    attestScenario{validators: 1, results: []dataResult{gloasData(12)}, signer: errSigner{err: dataFailureCause}},
			cause:       dataFailureCause,
			err:         "failed to sign payload attestation data: failed to obtain payload attestation data: no payload attestation data available",
			message:     "Failed to sign payload attestation data",
			outcomes:    map[string]float64{"produced": 1, "failed": 1},
			unavailable: true,
		},
		{
			name:        "SubmissionFailureWrappingDataFailure",
			scenario:    attestScenario{validators: 1, results: []dataResult{gloasData(12)}, submitter: errSubmitter{err: dataFailureCause}},
			cause:       dataFailureCause,
			err:         "failed to submit payload attestation messages: failed to obtain payload attestation data: no payload attestation data available",
			message:     "Failed to submit payload attestation messages",
			outcomes:    map[string]float64{"produced": 1, "signed": 1, "failed": 1},
			unavailable: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			observation := observeAttest(t, test.scenario, true)

			require.EqualError(t, observation.err, test.err)
			require.Equal(t, test.unavailable, errors.Is(observation.err, payloadattester.ErrPayloadAttestationDataUnavailable))
			require.ErrorIs(t, observation.err, eth2client.ErrNoPayloadAttestationData)
			require.Equal(t, test.outcomes, observation.outcomes)
			require.Equal(t, map[string][]string{"error": {test.message}}, logMessages(observation.logs))
			require.True(t, observation.logs.HasLog(map[string]any{"level": "error", "message": test.message, "slot": uint64(12), "error": test.cause.Error()}))
			requireTraces(t, observation, codes.Error)
			requireOutcomeAttributes(t, observation, noOutcome)
		})
	}
}

// providerBuilder builds the payload attestation data provider under test over fake beacon nodes.
type providerBuilder func(ctx context.Context, t *testing.T, nodes []*mocketh2client.Service) eth2client.PayloadAttestationDataProvider

// fakeNode returns a beacon node that gives the same answer to every payload attestation data request.
// It is a struct literal, not mocketh2client.New: New starts a goroutine that logs through a package-level
// logger when its context ends, which races with the next New.
func fakeNode(answer dataResult) *mocketh2client.Service {
	return &mocketh2client.Service{
		PayloadAttestationDataFunc: func(context.Context, *api.PayloadAttestationDataOpts) (*api.Response[*spec.VersionedPayloadAttestationData], error) {
			return answer.response, answer.err
		},
	}
}

func nodeProviders(nodes []*mocketh2client.Service) map[string]eth2client.PayloadAttestationDataProvider {
	providers := make(map[string]eth2client.PayloadAttestationDataProvider, len(nodes))
	for i, node := range nodes {
		providers[fmt.Sprintf("node-%d", i+1)] = node
	}

	return providers
}

// observeProvider makes one last attempt to attest for the duty, with the provider built over one fake
// beacon node per answer.
func observeProvider(t *testing.T, build providerBuilder, duty *payloadattester.Duty, answers []dataResult) attestObservation {
	t.Helper()

	observation := attestObservation{signer: &recordingSigner{}, submitter: &recordingSubmitter{}}
	observation.logs = logger.NewLogCapture()

	before := payloadAttestationEventCounts(t)
	synctest.Test(t, func(t *testing.T) {
		// The multi client's monitor goroutine stops with t.Context, so the provider is built inside the
		// bubble, on the fake clock.
		nodes := make([]*mocketh2client.Service, len(answers))
		for i, answer := range answers {
			nodes[i] = fakeNode(answer)
		}
		service := newAttester(t, build(t.Context(), t, nodes), observation.signer, observation.submitter)

		_, observation.err = service.Attest(t.Context(), duty, true)
		synctest.Wait()
	})
	observation.outcomes = eventDeltas(before, payloadAttestationEventCounts(t))

	return observation
}

const (
	reportedNoData    = "no_data"
	reportedFailed    = "failed"
	reportedSubmitted = "submitted"
)

// requireDataLog checks the log entry for a data failure: its level, message and slot, and an error that
// is the cause the attester returned.
func requireDataLog(t *testing.T, observation attestObservation, level string, message string) {
	t.Helper()

	cause := strings.TrimPrefix(observation.err.Error(), unavailablePrefix)
	require.True(t, observation.logs.HasLog(map[string]any{"level": level, "message": message, "slot": uint64(12), "error": cause}))
}

// requireReported checks how the last attempt was reported: its error, outcome count and logs.
func requireReported(t *testing.T, observation attestObservation, reported string) {
	t.Helper()

	switch reported {
	case reportedNoData:
		require.ErrorIs(t, observation.err, payloadattester.ErrPayloadAttestationDataUnavailable)
		require.ErrorIs(t, observation.err, eth2client.ErrNoPayloadAttestationData)
		require.Equal(t, map[string]float64{"no_data": 1}, observation.outcomes)
		require.Equal(t, map[string][]string{"debug": {noDataDebug}}, logMessages(observation.logs))
		requireDataLog(t, observation, "debug", noDataDebug)
	case reportedFailed:
		require.ErrorIs(t, observation.err, payloadattester.ErrPayloadAttestationDataUnavailable)
		require.NotErrorIs(t, observation.err, eth2client.ErrNoPayloadAttestationData)
		require.Equal(t, map[string]float64{"failed": 1}, observation.outcomes)
		require.Equal(t, map[string][]string{"error": {failedError}}, logMessages(observation.logs))
		requireDataLog(t, observation, "error", failedError)
	case reportedSubmitted:
		require.NoError(t, observation.err)
		require.Equal(t, map[string]float64{"produced": 1, "signed": 1, "submitted": 1}, observation.outcomes)
		require.Empty(t, logMessages(observation.logs))
		require.Len(t, observation.submitter.messages, 1)
	default:
		t.Fatalf("unknown report %q", reported)
	}
}

// TestAttestReportsWhatTheRealStrategiesSurface runs the attester over the real payload attestation data
// strategies, each over the same three fake beacon nodes. A strategy decides which of the nodes' answers
// reaches the attester, so this pins what an operator sees for a mix of answers.
func TestAttestReportsWhatTheRealStrategiesSurface(t *testing.T) {
	forNodes := func(nodes []*mocketh2client.Service) []eth2client.Service {
		clients := make([]eth2client.Service, len(nodes))
		for i, node := range nodes {
			clients[i] = node
		}

		return clients
	}
	const (
		strategyFirst    = "First"
		strategyMajority = "Majority"
		strategySimple   = "Simple"
	)
	strategies := []struct {
		name  string
		build providerBuilder
	}{
		{
			name: strategyFirst,
			build: func(ctx context.Context, t *testing.T, nodes []*mocketh2client.Service) eth2client.PayloadAttestationDataProvider {
				provider, err := first.New(ctx, first.WithLogLevel(zerolog.Disabled), first.WithPayloadAttestationDataProviders(nodeProviders(nodes)))
				require.NoError(t, err)

				return provider
			},
		},
		{
			name: strategyMajority,
			build: func(ctx context.Context, t *testing.T, nodes []*mocketh2client.Service) eth2client.PayloadAttestationDataProvider {
				provider, err := majority.New(ctx,
					majority.WithLogLevel(zerolog.Disabled),
					majority.WithPayloadAttestationDataProviders(nodeProviders(nodes)),
					majority.WithThreshold(2),
				)
				require.NoError(t, err)

				return provider
			},
		},
		{
			// The default style: the multi client tries the nodes in order, returns the first answer that is not
			// an error, and otherwise returns the error of the last node it tried. It also deactivates a node that
			// surfaces the no-data error until a recheck reactivates it; one runs when the pool is empty and every
			// 30 s, and this test never reaches the 30 s monitor.
			name: strategySimple,
			build: func(ctx context.Context, t *testing.T, nodes []*mocketh2client.Service) eth2client.PayloadAttestationDataProvider {
				client, err := multi.New(ctx, multi.WithLogLevel(zerolog.Disabled), multi.WithClients(forNodes(nodes)))
				require.NoError(t, err)
				provider, ok := client.(eth2client.PayloadAttestationDataProvider)
				require.True(t, ok)

				return provider
			},
		},
	}

	duty := newDuty(t, 1)
	data := gloasData(12)
	none := noData()
	down := failure(errors.New("beacon node unreachable"))
	tests := []struct {
		name     string
		nodes    []dataResult
		reported map[string]string // how the last attempt is reported, by strategy
	}{
		{
			name:     "EveryNodeReportsNoData",
			nodes:    []dataResult{none, none, none},
			reported: map[string]string{strategyFirst: reportedNoData, strategyMajority: reportedNoData, strategySimple: reportedNoData},
		},
		{
			// With no usable data from any node, First and majority surface the no-data error whatever errors
			// the other nodes return. Simple surfaces the error of the last node it tried.
			name:     "NoDataFromTheFirstNodeOnly",
			nodes:    []dataResult{none, down, down},
			reported: map[string]string{strategyFirst: reportedNoData, strategyMajority: reportedNoData, strategySimple: reportedFailed},
		},
		{
			name:     "NoDataFromTheLastNodeOnly",
			nodes:    []dataResult{down, down, none},
			reported: map[string]string{strategyFirst: reportedNoData, strategyMajority: reportedNoData, strategySimple: reportedNoData},
		},
		{
			name:     "EveryNodeDown",
			nodes:    []dataResult{down, down, down},
			reported: map[string]string{strategyFirst: reportedFailed, strategyMajority: reportedFailed, strategySimple: reportedFailed},
		},
		{
			// With a threshold of 2, majority reports the lack of agreement as no data.
			name:     "OneNodeHasDataOthersHaveNone",
			nodes:    []dataResult{gloasData(12), none, none},
			reported: map[string]string{strategyFirst: reportedSubmitted, strategyMajority: reportedNoData, strategySimple: reportedSubmitted},
		},
		{
			name:     "OneNodeHasDataOthersDown",
			nodes:    []dataResult{data, down, down},
			reported: map[string]string{strategyFirst: reportedSubmitted, strategyMajority: reportedFailed, strategySimple: reportedSubmitted},
		},
		{
			name:     "TwoNodesAgree",
			nodes:    []dataResult{data, data, none},
			reported: map[string]string{strategyFirst: reportedSubmitted, strategyMajority: reportedSubmitted, strategySimple: reportedSubmitted},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, strategy := range strategies {
				t.Run(strategy.name, func(t *testing.T) {
					requireReported(t, observeProvider(t, strategy.build, duty, test.nodes), test.reported[strategy.name])
				})
			}
		})
	}
}

type errSigner struct {
	err error
}

func (s errSigner) SignPayloadAttestationData(context.Context, []e2wtypes.Account, *gloas.PayloadAttestationData) ([]phase0.BLSSignature, error) {
	return nil, s.err
}

type errSubmitter struct {
	err error
}

func (s errSubmitter) SubmitPayloadAttestationMessages(context.Context, *api.SubmitPayloadAttestationMessagesOpts) error {
	return s.err
}
