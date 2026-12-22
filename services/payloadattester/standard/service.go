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

package standard

import (
	"context"
	"fmt"
	"time"

	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/metrics"
	"github.com/attestantio/vouch/services/payloadattester"
	"github.com/attestantio/vouch/services/signer"
	"github.com/attestantio/vouch/services/submitter"
	"github.com/attestantio/vouch/util"
	"github.com/pkg/errors"
	"github.com/rs/zerolog"
	zerologger "github.com/rs/zerolog/log"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const tracerName = "attestantio.vouch.services.payloadattester.standard"

const (
	payloadAttestationDataRetryInterval = 50 * time.Millisecond
	payloadAttestationDataRetryWindow   = 500 * time.Millisecond
)

// Service is the standard payload attester.
type Service struct {
	log                                 zerolog.Logger
	monitor                             metrics.Service
	payloadAttestationDataProvider      eth2client.PayloadAttestationDataProvider
	payloadAttestationDataSigner        signer.PayloadAttestationDataSigner
	payloadAttestationMessagesSubmitter submitter.PayloadAttestationMessagesSubmitter
}

// New creates a new payload attester.
func New(ctx context.Context, params ...Parameter) (*Service, error) {
	parameters, err := parseAndCheckParameters(params...)
	if err != nil {
		return nil, errors.Wrap(err, "problem with parameters")
	}
	log := zerologger.With().Str("service", "payloadattester").Str("impl", "standard").Logger()
	if parameters.logLevel != log.GetLevel() {
		log = log.Level(parameters.logLevel)
	}
	if err := registerMetrics(ctx, parameters.monitor); err != nil {
		return nil, errors.New("failed to register metrics")
	}
	return &Service{
		log:                                 log,
		monitor:                             parameters.monitor,
		payloadAttestationDataProvider:      parameters.payloadAttestationDataProvider,
		payloadAttestationDataSigner:        parameters.payloadAttestationDataSigner,
		payloadAttestationMessagesSubmitter: parameters.payloadAttestationMessagesSubmitter,
	}, nil
}

// Prepare records a scheduled payload attestation duty.
func (s *Service) Prepare(_ context.Context, duty *payloadattester.Duty) error {
	if duty == nil {
		return nil
	}
	count := len(duty.ValidatorIndices())
	monitorPayloadAttestationProcess("scheduled", count)
	s.log.Trace().Uint64("slot", uint64(duty.Slot())).Int("count", count).Msg("Scheduled payload attestations")

	return nil
}

// Attest creates and submits payload attestation messages.  If the last attempt cannot obtain data and
// the error it ends with is the no-data error, it reports no_data rather than failed, and its span has the
// attribute outcome set to no_data instead of an Error status.
func (s *Service) Attest(ctx context.Context, duty *payloadattester.Duty, lastAttempt bool) ([]*spec.VersionedPayloadAttestationMessage, error) {
	ctx, span := otel.Tracer(tracerName).Start(ctx, "Attest", trace.WithAttributes(attribute.Bool("last_attempt", lastAttempt)))
	defer span.End()

	messages, err := s.attest(ctx, duty, lastAttempt)
	var noData noDataError
	switch {
	case errors.As(err, &noData):
		span.SetAttributes(attribute.String("outcome", "no_data"))
	case err != nil:
		span.RecordError(err)
		span.SetStatus(codes.Error, "failed to attest to payload timeliness")
	}

	return messages, err
}

func (s *Service) attest(ctx context.Context, duty *payloadattester.Duty, lastAttempt bool) ([]*spec.VersionedPayloadAttestationMessage, error) {
	if duty == nil {
		return nil, errors.New("no duty supplied")
	}
	trace.SpanFromContext(ctx).SetAttributes(attribute.Int64("slot", util.SlotToInt64(duty.Slot())))
	started := time.Now()

	accounts := make([]e2wtypes.Account, 0, len(duty.ValidatorIndices()))
	indices := make([]phase0.ValidatorIndex, 0, len(duty.ValidatorIndices()))
	for _, index := range duty.ValidatorIndices() {
		account := duty.Account(index)
		if account == nil {
			continue
		}
		accounts = append(accounts, account)
		indices = append(indices, index)
	}
	if len(accounts) == 0 {
		return []*spec.VersionedPayloadAttestationMessage{}, nil
	}

	response, err := s.payloadAttestationData(ctx, duty.Slot())
	if err != nil {
		return nil, s.dataUnavailable(duty, len(accounts), lastAttempt, err)
	}
	if response == nil || response.Data == nil {
		return nil, s.dataUnavailable(duty, len(accounts), lastAttempt, errors.New("no payload attestation data returned"))
	}
	if response.Data.Version != spec.DataVersionGloas || response.Data.Gloas == nil {
		return nil, s.dataUnavailable(duty, len(accounts), lastAttempt, errors.New("payload attestation data is not Gloas"))
	}
	data := response.Data.Gloas
	if data.Slot != duty.Slot() {
		return nil, s.dataUnavailable(duty, len(accounts), lastAttempt,
			errors.Errorf("payload attestation data slot %d does not match duty slot %d", data.Slot, duty.Slot()))
	}
	monitorPayloadAttestationProcess("produced", len(accounts))
	s.log.Trace().Uint64("slot", uint64(duty.Slot())).Dur("elapsed", time.Since(started)).Msg("Produced payload attestation data")

	signatures, err := s.payloadAttestationDataSigner.SignPayloadAttestationData(ctx, accounts, data)
	if err != nil {
		monitorPayloadAttestationProcess("failed", len(accounts))
		s.log.Error().Err(err).Uint64("slot", uint64(duty.Slot())).Msg("Failed to sign payload attestation data")
		return nil, errors.Wrap(err, "failed to sign payload attestation data")
	}
	if len(signatures) != len(accounts) {
		err := errors.New("number of payload attestation signatures does not match number of accounts")
		monitorPayloadAttestationProcess("failed", len(accounts))
		s.log.Error().Err(err).Uint64("slot", uint64(duty.Slot())).Msg("Failed to sign payload attestation data")
		return nil, err
	}
	monitorPayloadAttestationProcess("signed", len(accounts))
	s.log.Trace().Uint64("slot", uint64(duty.Slot())).Int("count", len(accounts)).Dur("elapsed", time.Since(started)).Msg("Signed payload attestation messages")

	messages := make([]*spec.VersionedPayloadAttestationMessage, len(accounts))
	for i := range accounts {
		messages[i] = &spec.VersionedPayloadAttestationMessage{
			Version: spec.DataVersionGloas,
			Gloas: &gloas.PayloadAttestationMessage{
				ValidatorIndex: indices[i],
				Data:           data,
				Signature:      signatures[i],
			},
		}
	}
	if err := s.payloadAttestationMessagesSubmitter.SubmitPayloadAttestationMessages(ctx, &api.SubmitPayloadAttestationMessagesOpts{Messages: messages}); err != nil {
		monitorPayloadAttestationProcess("failed", len(messages))
		s.log.Error().Err(err).Uint64("slot", uint64(duty.Slot())).Msg("Failed to submit payload attestation messages")
		return nil, errors.Wrap(err, "failed to submit payload attestation messages")
	}
	monitorPayloadAttestationProcess("submitted", len(messages))
	s.log.Trace().Uint64("slot", uint64(duty.Slot())).Int("count", len(messages)).Dur("elapsed", time.Since(started)).Msg("Submitted payload attestation messages")

	return messages, nil
}

// dataUnavailable reports a failure before signing.  An earlier attempt only logs it at debug level,
// because the caller retries it.  The last attempt counts it as no_data when the provider surfaced the
// no-data error, and as failed with an error log otherwise.  The no-data error is usually a missed slot,
// which is routine, and the metric carries the signal, so its log line is at debug level.  It returns a
// noDataError in the no_data case, so Attest need not decide again.
func (s *Service) dataUnavailable(duty *payloadattester.Duty, count int, lastAttempt bool, cause error) error {
	err := fmt.Errorf("%w: %w", payloadattester.ErrPayloadAttestationDataUnavailable, cause)
	switch {
	case !lastAttempt:
		s.log.Debug().Err(cause).Uint64("slot", uint64(duty.Slot())).Msg("Payload attestation data not usable yet; will retry")
	case errors.Is(cause, eth2client.ErrNoPayloadAttestationData):
		monitorPayloadAttestationProcess("no_data", count)
		s.log.Debug().Err(cause).Uint64("slot", uint64(duty.Slot())).Msg("No usable payload attestation data obtained; not attesting")

		return noDataError{err}
	default:
		monitorPayloadAttestationProcess("failed", count)
		s.log.Error().Err(cause).Uint64("slot", uint64(duty.Slot())).Msg("Failed to produce payload attestation data")
	}

	return err
}

// noDataError is the error of a last attempt that counted no_data.  That means no usable data was obtained,
// not that every node had none.  Attest reads it so the span follows the metric and the log.
type noDataError struct{ error }

func (e noDataError) Unwrap() error { return e.error }

func (s *Service) payloadAttestationData(ctx context.Context, slot phase0.Slot) (*api.Response[*spec.VersionedPayloadAttestationData], error) {
	retryDeadline := time.Now().Add(payloadAttestationDataRetryWindow)
	for {
		requestCtx, span := otel.Tracer(tracerName).Start(ctx, "PayloadAttestationData")
		response, err := s.payloadAttestationDataProvider.PayloadAttestationData(requestCtx, &api.PayloadAttestationDataOpts{Slot: slot})
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, "failed to obtain payload attestation data")
		}
		span.End()
		if !errors.Is(err, eth2client.ErrNoPayloadAttestationData) {
			return response, err
		}
		if time.Now().Add(payloadAttestationDataRetryInterval).After(retryDeadline) {
			return nil, err
		}

		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(payloadAttestationDataRetryInterval):
		}
	}
}
