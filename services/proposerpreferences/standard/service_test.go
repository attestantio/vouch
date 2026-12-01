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
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	"github.com/attestantio/vouch/services/proposerpreferences"
	"github.com/attestantio/vouch/services/proposerpreferences/standard"
	"github.com/attestantio/vouch/services/signer"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/attestantio/vouch/testutil"
	"github.com/pkg/errors"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
)

func TestPublishSignsAndSubmitsEachDistinctPreferenceOnce(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	signer := &recordingSigner{signature: phase0.BLSSignature{0x01}}
	submitter := &recordingSubmitter{outcomes: map[string]error{"one": nil, "two": nil}}
	service, err := standard.New(ctx,
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(signer),
		standard.WithSubmitter(submitter),
	)
	require.NoError(t, err)

	duty := &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}

	require.NoError(t, service.Publish(ctx, duty))
	require.NoError(t, service.Publish(ctx, duty))

	require.Len(t, signer.preferences, 1)
	require.Equal(t, &gloas.ProposerPreferences{
		DependentRoot:  phase0.Root{0x01},
		ProposalSlot:   64,
		ValidatorIndex: 3,
		FeeRecipient:   bellatrix.ExecutionAddress{0x02},
		TargetGasLimit: 30_000_000,
	}, signer.preferences[0])
	require.Len(t, submitter.preferences, 1)
	require.Equal(t, signer.signature, submitter.preferences[0][0].Signature)
	require.Same(t, signer.preferences[0], submitter.preferences[0][0].Message)
}

func TestProviderReadyDoesNotWaitForPreferenceSubmission(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	submitter := &blockingSubmitter{started: make(chan struct{}), release: make(chan struct{})}
	service, err := standard.New(ctx,
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(&recordingSigner{signature: phase0.BLSSignature{0x01}}),
		standard.WithSubmitter(submitter),
	)
	require.NoError(t, err)
	errCh := make(chan error, 1)
	go func() {
		errCh <- service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000})
	}()
	<-submitter.started

	readyCh := make(chan bool, 1)
	go func() {
		readyCh <- providerReady(service, "accepted", 64, 3)
	}()
	select {
	case ready := <-readyCh:
		require.False(t, ready)
	case <-time.After(time.Second):
		t.Fatal("provider readiness waited for preference submission")
	}
	close(submitter.release)
	require.NoError(t, <-errCh)
}

func TestConcurrentPublishReusesInFlightPreference(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	signer := &recordingSigner{signature: phase0.BLSSignature{0x01}}
	submitter := &blockingSubmitter{started: make(chan struct{}), release: make(chan struct{})}
	service, err := standard.New(ctx,
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(signer),
		standard.WithSubmitter(submitter),
	)
	require.NoError(t, err)
	duty := &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}

	errs := make(chan error, 2)
	go func() { errs <- service.Publish(ctx, duty) }()
	<-submitter.started
	go func() { errs <- service.Publish(ctx, duty) }()

	close(submitter.release)
	require.NoError(t, <-errs)
	require.NoError(t, <-errs)

	require.Len(t, signer.preferences, 1)
	require.Equal(t, int64(1), submitter.calls.Load())
}

func TestPruneRetainsInFlightPreference(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	signer := &recordingSigner{signature: phase0.BLSSignature{0x01}}
	submitter := &blockingSubmitter{started: make(chan struct{}), release: make(chan struct{})}
	service, err := standard.New(ctx,
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(signer),
		standard.WithSubmitter(submitter),
	)
	require.NoError(t, err)
	errCh := make(chan error, 1)
	go func() {
		errCh <- service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000})
	}()
	<-submitter.started

	service.Prune(65)
	close(submitter.release)
	require.NoError(t, <-errCh)

	require.True(t, providerReady(service, "accepted", 64, 3))
	require.Len(t, signer.preferences, 1)
}

func TestProviderReadyAfterAcceptedSubmission(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	submitter := &recordingSubmitter{outcomes: map[string]error{"accepted": nil, "rejected": context.DeadlineExceeded}}
	service, err := standard.New(ctx,
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(&recordingSigner{signature: phase0.BLSSignature{0x01}}),
		standard.WithSubmitter(submitter),
	)
	require.NoError(t, err)

	err = service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000})
	require.NoError(t, err)
	require.True(t, providerReady(service, "accepted", 64, 3))
	require.False(t, providerReady(service, "rejected", 64, 3))
}

func TestReadyFeeRecipientIsThePublishedOne(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.Disabled),
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(&recordingSigner{signature: phase0.BLSSignature{0x01}}),
		standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"accepted": nil}}),
	)
	require.NoError(t, err)
	duty := &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}
	require.NoError(t, service.Publish(ctx, duty))

	// A later config change is not re-signed for this duty, so bids must still pay the first address.
	changed := *duty
	changed.FeeRecipient = bellatrix.ExecutionAddress{0x03}
	require.NoError(t, service.Publish(ctx, &changed))

	feeRecipient, ready := service.ReadyFeeRecipient("accepted", 64, 3)
	require.True(t, ready)
	require.Equal(t, bellatrix.ExecutionAddress{0x02}, feeRecipient)
	feeRecipient, ready = service.ReadyFeeRecipient(proposerpreferences.SimpleProvider, 64, 3)
	require.True(t, ready)
	require.Equal(t, bellatrix.ExecutionAddress{0x02}, feeRecipient)
	_, ready = service.ReadyFeeRecipient("other", 64, 3)
	require.False(t, ready)
	_, ready = service.ReadyFeeRecipient("accepted", 65, 3)
	require.False(t, ready)
}

func TestDependentRootChangeRejectsStalePreferenceReplay(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(&recordingSigner{signature: phase0.BLSSignature{0x01}}),
		standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"accepted": nil}}),
	)
	require.NoError(t, err)
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}))
	require.True(t, providerReady(service, "accepted", 64, 3))

	service.UpdateDependentRoot(64, 95, phase0.Root{0x02})

	require.False(t, providerReady(service, "accepted", 64, 3))
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}))
	require.False(t, providerReady(service, "accepted", 64, 3))
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x02}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}))
	require.True(t, providerReady(service, "accepted", 64, 3))
}

func TestDependentRootChangeKeepsInFlightStalePreferenceUnready(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	submitter := &blockingSubmitter{started: make(chan struct{}), release: make(chan struct{})}
	service, err := standard.New(ctx,
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(&recordingSigner{signature: phase0.BLSSignature{0x01}}),
		standard.WithSubmitter(submitter),
	)
	require.NoError(t, err)

	errCh := make(chan error, 1)
	go func() {
		errCh <- service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000})
	}()
	<-submitter.started

	service.UpdateDependentRoot(64, 95, phase0.Root{0x02})
	close(submitter.release)
	require.NoError(t, <-errCh)

	require.False(t, providerReady(service, "accepted", 64, 3))
}

func TestDependentRootRestoreKeepsAcceptedProviderReadyWhileRetryIsPending(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	submitter := &recordingSubmitter{outcomes: map[string]error{"accepted": nil, "missing": &api.Error{StatusCode: 404}}}
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(&recordingSigner{}), standard.WithSubmitter(submitter))
	require.NoError(t, err)
	duty := &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 96, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 30_000_000}
	duty.CurrentSlot, duty.CurrentEpoch = 32, 1
	require.NoError(t, service.Publish(ctx, duty))

	service.UpdateDependentRoot(96, 127, phase0.Root{2})
	service.UpdateDependentRoot(96, 127, phase0.Root{1})
	duty.CurrentSlot = 33
	require.NoError(t, service.Publish(ctx, duty))

	require.Len(t, submitter.preferences, 1)
	require.True(t, providerReady(service, "accepted", 96, 3))
}

func TestSimpleProviderReadyAfterAllPreferencesAccepted(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(&recordingSigner{signature: phase0.BLSSignature{0x01}}),
		standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"one": nil, "two": nil}}),
	)
	require.NoError(t, err)

	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}))

	require.True(t, providerReady(service, proposerpreferences.SimpleProvider, 64, 3))
}

func TestSimpleProviderNotReadyAfterPartialAcceptance(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(&recordingSigner{signature: phase0.BLSSignature{0x01}}),
		standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"one": nil, "two": context.DeadlineExceeded}}),
	)
	require.NoError(t, err)

	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}))

	require.True(t, providerReady(service, "one", 64, 3))
	require.False(t, providerReady(service, proposerpreferences.SimpleProvider, 64, 3))
}

func TestPruneDropsExpiredPreferences(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(&recordingSigner{signature: phase0.BLSSignature{0x01}}),
		standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"accepted": nil}}),
	)
	require.NoError(t, err)
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}))
	pruner, ok := any(service).(interface{ Prune(phase0.Slot) })
	require.True(t, ok)

	pruner.Prune(65)

	require.False(t, providerReady(service, "accepted", 64, 3))
}

func TestPublishRetriesRejectedProviderOncePerSlotUntilDutyStarts(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	submitter := &recordingSubmitter{outcomes: map[string]error{"node": context.DeadlineExceeded}}
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(&recordingSigner{}), standard.WithSubmitter(submitter))
	require.NoError(t, err)
	duty := &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 66, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 30_000_000}
	duty.CurrentSlot, duty.CurrentEpoch = 32, 1
	require.Error(t, service.Publish(ctx, duty))
	require.NoError(t, service.Publish(ctx, duty))
	require.Len(t, submitter.preferences, 1)
	duty.CurrentSlot = 33
	require.Error(t, service.Publish(ctx, duty))
	duty.CurrentSlot, duty.CurrentEpoch = 65, 2
	require.Error(t, service.Publish(ctx, duty))
	require.Len(t, submitter.preferences, 3)
	duty.CurrentSlot = 66
	require.NoError(t, service.Publish(ctx, duty))
	require.Len(t, submitter.preferences, 3)
	require.False(t, providerReady(service, "node", 66, 3))
}

func TestRouteMissingProviderIsProbedOncePerEpochAndRecovers(t *testing.T) {
	for _, status := range []int{404, 405, 501} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			ctx := context.Background()
			accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
			require.NoError(t, err)
			capture := logger.NewLogCapture()
			submitter := &recordingSubmitter{outcomeSets: []map[string]error{
				{"node": errors.Wrap(&api.Error{StatusCode: status}, "wrapped")}, {"node": nil},
			}}
			service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(&recordingSigner{}), standard.WithSubmitter(submitter))
			require.NoError(t, err)
			duty := &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 96, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 30_000_000}
			duty.CurrentSlot, duty.CurrentEpoch = 32, 1
			require.Error(t, service.Publish(ctx, duty))
			for slot := phase0.Slot(33); slot < 64; slot++ {
				duty.CurrentSlot = slot
				require.NoError(t, service.Publish(ctx, duty))
			}
			require.Len(t, submitter.preferences, 1)
			require.False(t, providerReady(service, "node", 96, 3))
			duty.CurrentSlot, duty.CurrentEpoch = 64, 2
			require.NoError(t, service.Publish(ctx, duty))
			require.Len(t, submitter.preferences, 2)
			require.True(t, providerReady(service, "node", 96, 3))
			require.Equal(t, 1, countPreferenceLogs(capture, "Proposer preferences provider does not support submission route"))
			require.Equal(t, 1, countPreferenceLogs(capture, "Proposer preferences provider recovered"))
		})
	}
}

func TestUnsupportedProviderSubmitsEachPendingPreferenceOncePerEpoch(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	capture := logger.NewLogCapture()
	signer := &recordingSigner{}
	submitter := &recordingSubmitter{outcomeSets: []map[string]error{
		{"node": &api.Error{StatusCode: 404}}, {"node": &api.Error{StatusCode: 404}}, {"node": nil}, {"node": nil},
	}}
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(signer), standard.WithSubmitter(submitter))
	require.NoError(t, err)
	first := &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 96, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 30_000_000}
	first.CurrentSlot, first.CurrentEpoch = 32, 1
	require.Error(t, service.Publish(ctx, first))
	second := &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 97, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 30_000_000}
	second.CurrentSlot, second.CurrentEpoch = 33, 1
	require.Error(t, service.Publish(ctx, second))
	require.Len(t, signer.preferences, 2)
	require.Len(t, submitter.preferences, 2)
	second.CurrentSlot = 34
	require.NoError(t, service.Publish(ctx, second))
	require.Len(t, submitter.preferences, 2)
	first.CurrentSlot, first.CurrentEpoch = 64, 2
	require.NoError(t, service.Publish(ctx, first))
	second.CurrentSlot, second.CurrentEpoch = 64, 2
	require.NoError(t, service.Publish(ctx, second))
	require.Len(t, submitter.preferences, 4)
	require.True(t, providerReady(service, "node", 97, 3))
	require.Equal(t, 1, countPreferenceLogs(capture, "Proposer preferences provider does not support submission route"))
	require.Equal(t, 1, countPreferenceLogs(capture, "Proposer preferences provider recovered"))
}

func TestRecoveredProviderRetriesRouteMissingPreferenceNextSlot(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	submitter := &recordingSubmitter{outcomeSets: []map[string]error{
		{"node": &api.Error{StatusCode: 404}},
		{"node": &api.Error{StatusCode: 404}},
		{"node": &api.Error{StatusCode: 404}},
		{"node": nil},
		{"node": nil},
	}}
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(&recordingSigner{}), standard.WithSubmitter(submitter))
	require.NoError(t, err)
	first := &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 96, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 30_000_000}
	second := &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 97, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 30_000_000}
	first.CurrentSlot, first.CurrentEpoch = 32, 1
	second.CurrentSlot, second.CurrentEpoch = 33, 1
	require.Error(t, service.Publish(ctx, first))
	require.Error(t, service.Publish(ctx, second))
	first.CurrentSlot, first.CurrentEpoch = 64, 2
	require.Error(t, service.Publish(ctx, first))
	second.CurrentSlot, second.CurrentEpoch = 65, 2
	require.NoError(t, service.Publish(ctx, second))
	require.False(t, providerReady(service, "node", 96, 3))
	first.CurrentSlot = 66
	require.NoError(t, service.Publish(ctx, first))
	require.Len(t, submitter.preferences, 5)
	require.True(t, providerReady(service, "node", 96, 3))
}

func TestPublishRetriesOnlyRejectedProvider(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	submitter := &recordingSubmitter{outcomeSets: []map[string]error{
		{"accepted": nil, "rejected": context.DeadlineExceeded},
		{"rejected": nil},
	}}
	service, err := standard.New(ctx,
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(&recordingSigner{signature: phase0.BLSSignature{0x01}}),
		standard.WithSubmitter(submitter),
	)
	require.NoError(t, err)
	duty := &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}

	require.NoError(t, service.Publish(ctx, duty))
	duty.CurrentSlot = 1
	require.NoError(t, service.Publish(ctx, duty))
	require.Equal(t, [][]string{nil, {"rejected"}}, submitter.providers)
}

func TestPublishSubmissionOutcomes(t *testing.T) {
	tests := []struct {
		name        string
		outcomeSets []map[string]error
		err         string
	}{
		{
			name:        "SomeProvidersAccept",
			outcomeSets: []map[string]error{{"accepted": nil, "rejected": context.DeadlineExceeded}},
		},
		{
			name:        "NoProviderAccepts",
			outcomeSets: []map[string]error{{"one": context.DeadlineExceeded, "two": context.DeadlineExceeded}},
			err:         "failed to submit proposer preferences: context deadline exceeded",
		},
		{
			name: "RetryFailsAfterEarlierAcceptance",
			outcomeSets: []map[string]error{
				{"accepted": nil, "rejected": context.DeadlineExceeded},
				{"rejected": context.DeadlineExceeded},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
			require.NoError(t, err)
			service, err := standard.New(ctx,
				standard.WithMonitor(nullmetrics.New()),
				standard.WithSigner(&recordingSigner{signature: phase0.BLSSignature{0x01}}),
				standard.WithSubmitter(&recordingSubmitter{outcomeSets: test.outcomeSets}),
			)
			require.NoError(t, err)
			duty := &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}

			// Earlier attempts in each case end with at least one acceptance.
			for range test.outcomeSets[1:] {
				require.NoError(t, service.Publish(ctx, duty))
			}
			err = service.Publish(ctx, duty)
			if test.err != "" {
				require.EqualError(t, err, test.err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestPublishRecordsProviderOutcomes(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithMonitor(prometheusMonitor{}),
		standard.WithSigner(&recordingSigner{signature: phase0.BLSSignature{0x01}}),
		standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"accepted": nil, "rejected": context.DeadlineExceeded}}),
	)
	require.NoError(t, err)
	before := proposerPreferencesEventCounts(t)

	err = service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000})

	require.NoError(t, err)
	require.Equal(t, before["signed"]+1, proposerPreferencesEventCounts(t)["signed"])
	require.Equal(t, before["accepted"]+1, proposerPreferencesEventCounts(t)["accepted"])
	require.Equal(t, before["rejected"]+1, proposerPreferencesEventCounts(t)["rejected"])
}

func TestPublishRecordsPreferenceReplay(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithMonitor(prometheusMonitor{}),
		standard.WithSigner(&recordingSigner{signature: phase0.BLSSignature{0x01}}),
		standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"accepted": nil}}),
	)
	require.NoError(t, err)
	duty := &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}

	replayedBefore := proposerPreferencesEventCounts(t)["replayed"]

	require.NoError(t, service.Publish(ctx, duty))
	require.NoError(t, service.Publish(ctx, duty))

	require.Equal(t, replayedBefore+1, proposerPreferencesEventCounts(t)["replayed"])
}

func TestConfigChangeWarnsWhenFirstUnsignedDutyUsesIt(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3, 4}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	capture := logger.NewLogCapture()
	signer := &recordingSigner{}
	submitter := &recordingSubmitter{outcomes: map[string]error{"node": nil}}
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(signer), standard.WithSubmitter(submitter))
	require.NoError(t, err)
	makeDuty := func(slot phase0.Slot, index phase0.ValidatorIndex, gas uint64) *proposerpreferences.Duty {
		return &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: slot, ValidatorIndex: index, Account: accounts[index], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: gas}
	}
	require.NoError(t, service.Publish(ctx, makeDuty(64, 3, 30_000_000)))
	require.NoError(t, service.Publish(ctx, makeDuty(67, 4, 30_000_000)))
	require.NoError(t, service.Publish(ctx, makeDuty(64, 3, 31_000_000)))
	require.NoError(t, service.Publish(ctx, makeDuty(65, 3, 31_000_000)))
	require.NoError(t, service.Publish(ctx, makeDuty(67, 4, 31_000_000)))
	require.NoError(t, service.Publish(ctx, makeDuty(68, 4, 31_000_000)))
	require.Zero(t, countPreferenceLogs(capture, "Proposer preferences config change delayed"))
	service.FlushConfigChangeWarnings()
	require.Equal(t, 1, countPreferenceLogs(capture, "Proposer preferences config change delayed"))
	require.True(t, capture.HasLog(map[string]any{"level": "warn", "message": "Proposer preferences config change delayed", "affected_validators": 2, "first_slot": uint64(65)}))
	require.Len(t, signer.preferences, 4)
	require.Len(t, submitter.preferences, 4)
}

func TestOtherValidatorUsingNewConfigDoesNotReportDelayedChange(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3, 4}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	capture := logger.NewLogCapture()
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(&recordingSigner{}), standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"node": nil}}))
	require.NoError(t, err)
	makeDuty := func(slot phase0.Slot, index phase0.ValidatorIndex, gas uint64) *proposerpreferences.Duty {
		return &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: slot, ValidatorIndex: index, Account: accounts[index], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: gas}
	}
	require.NoError(t, service.Publish(ctx, makeDuty(64, 3, 30_000_000)))
	require.NoError(t, service.Publish(ctx, makeDuty(64, 3, 31_000_000)))
	require.NoError(t, service.Publish(ctx, makeDuty(66, 4, 31_000_000)))
	service.FlushConfigChangeWarnings()
	require.Zero(t, countPreferenceLogs(capture, "Proposer preferences config change delayed"))

	require.NoError(t, service.Publish(ctx, makeDuty(65, 3, 31_000_000)))
	service.FlushConfigChangeWarnings()

	require.Equal(t, 1, countPreferenceLogs(capture, "Proposer preferences config change delayed"))
	require.True(t, capture.HasLog(map[string]any{"affected_validators": 1, "first_slot": uint64(65)}))
}

func TestLogLevelSuppressesServiceLogs(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	capture := logger.NewLogCapture()
	submitter := &recordingSubmitter{outcomes: map[string]error{"node": nil}}
	service, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.Disabled),
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(&recordingSigner{}),
		standard.WithSubmitter(submitter),
	)
	require.NoError(t, err)
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 30_000_000}))
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 31_000_000}))
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 65, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 31_000_000}))
	service.FlushConfigChangeWarnings()
	require.Zero(t, countPreferenceLogs(capture, "Proposer preferences config change delayed"))
}

func countPreferenceLogs(capture *logger.LogCapture, message string) int {
	count := 0
	for _, entry := range capture.Entries() {
		if entry["message"] == message {
			count++
		}
	}
	return count
}

func TestReorgedSignedDutyDoesNotCountAsDelayedConfig(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	capture := logger.NewLogCapture()
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(&recordingSigner{}), standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"node": nil}}))
	require.NoError(t, err)
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 30_000_000}))
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 31_000_000}))
	service.UpdateDependentRoot(64, 64, phase0.Root{3})
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{3}, ProposalSlot: 65, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 31_000_000}))
	service.FlushConfigChangeWarnings()
	require.Zero(t, countPreferenceLogs(capture, "Proposer preferences config change delayed"))
}

func TestFeeRecipientChangeUsesNewValueOnlyForUnsignedDuty(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	capture := logger.NewLogCapture()
	signer := &recordingSigner{}
	submitter := &recordingSubmitter{outcomes: map[string]error{"node": nil}}
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(signer), standard.WithSubmitter(submitter))
	require.NoError(t, err)
	for _, fee := range []bellatrix.ExecutionAddress{{2}, {3}} {
		require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: fee, TargetGasLimit: 30_000_000}))
	}
	require.Len(t, signer.preferences, 1)
	require.Len(t, submitter.preferences, 1)
	require.True(t, providerReady(service, "node", 64, 3))
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 65, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{3}, TargetGasLimit: 30_000_000}))
	require.Equal(t, bellatrix.ExecutionAddress{3}, signer.preferences[1].FeeRecipient)
	service.FlushConfigChangeWarnings()
	require.Equal(t, 1, countPreferenceLogs(capture, "Proposer preferences config change delayed"))
	require.True(t, capture.HasLog(map[string]any{"affected_validators": 1, "first_slot": uint64(65)}))
}

func TestPastSignedDutyDoesNotCountAsDelayedConfig(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	capture := logger.NewLogCapture()
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(&recordingSigner{}), standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"node": nil}}))
	require.NoError(t, err)
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 30_000_000}))
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 31_000_000}))
	service.Prune(65)
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 66, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 31_000_000}))
	service.FlushConfigChangeWarnings()
	require.Zero(t, countPreferenceLogs(capture, "Proposer preferences config change delayed"))
}

func TestRepeatedConfigValueWarnsForEachAppliedChange(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	capture := logger.NewLogCapture()
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(&recordingSigner{}), standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"node": nil}}))
	require.NoError(t, err)
	makeDuty := func(slot phase0.Slot, gas uint64) *proposerpreferences.Duty {
		return &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: slot, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: gas}
	}
	require.NoError(t, service.Publish(ctx, makeDuty(64, 30_000_000)))
	for i, gas := range []uint64{31_000_000, 32_000_000, 31_000_000} {
		require.NoError(t, service.Publish(ctx, makeDuty(64, gas)))
		require.NoError(t, service.Publish(ctx, makeDuty(phase0.Slot(65+i), gas)))
		service.FlushConfigChangeWarnings()
	}
	require.Equal(t, 3, countPreferenceLogs(capture, "Proposer preferences config change delayed"))
	for _, slot := range []uint64{65, 66, 67} {
		require.True(t, capture.HasLog(map[string]any{"first_slot": slot}))
	}
}

func TestReportedConfigWarnsAgainAfterChangeIsApplied(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	capture := logger.NewLogCapture()
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(&recordingSigner{}), standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"node": nil}}))
	require.NoError(t, err)
	makeDuty := func(slot phase0.Slot, gas uint64) *proposerpreferences.Duty {
		return &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: slot, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: gas}
	}
	for _, slot := range []phase0.Slot{64, 96} {
		require.NoError(t, service.Publish(ctx, makeDuty(slot, 30_000_000)))
		require.NoError(t, service.Publish(ctx, makeDuty(slot, 31_000_000)))
		require.NoError(t, service.Publish(ctx, makeDuty(slot+1, 31_000_000)))
		service.FlushConfigChangeWarnings()
		service.Prune(slot + 2)
	}

	require.Equal(t, 2, countPreferenceLogs(capture, "Proposer preferences config change delayed"))
	require.True(t, capture.HasLog(map[string]any{"first_slot": uint64(97)}))
}

func TestSupersededConfigDoesNotWarnBeforeUse(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	capture := logger.NewLogCapture()
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(&recordingSigner{}), standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"node": nil}}))
	require.NoError(t, err)
	for _, gas := range []uint64{30_000_000, 31_000_000, 32_000_000} {
		require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: gas}))
	}
	require.Zero(t, countPreferenceLogs(capture, "Proposer preferences config change delayed"))
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 65, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 32_000_000}))
	service.FlushConfigChangeWarnings()
	require.Equal(t, 1, countPreferenceLogs(capture, "Proposer preferences config change delayed"))
	require.True(t, capture.HasLog(map[string]any{"first_slot": uint64(65), "affected_validators": 1}))
}

func TestPublishKeepsFirstSignedPreferenceWhenConfigChanges(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	signer := &recordingSigner{signature: phase0.BLSSignature{0x01}}
	submitter := &recordingSubmitter{outcomes: map[string]error{"accepted": nil}}
	service, err := standard.New(ctx,
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(signer),
		standard.WithSubmitter(submitter),
	)
	require.NoError(t, err)

	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}))
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 31_000_000}))
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x03}, TargetGasLimit: 30_000_000}))

	require.Len(t, signer.preferences, 1)
	require.Len(t, submitter.preferences, 1)
	require.True(t, providerReady(service, "accepted", 64, 3))
}

func TestPruneDuringSigningDoesNotRace(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	signer := &blockingSigner{}
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(signer), standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"node": nil}}))
	require.NoError(t, err)
	makeDuty := func(slot phase0.Slot, gas uint64) *proposerpreferences.Duty {
		return &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: slot, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: gas}
	}
	require.NoError(t, service.Publish(ctx, makeDuty(64, 30_000_000)))
	require.NoError(t, service.Publish(ctx, makeDuty(64, 31_000_000)))
	signer.started, signer.release = make(chan struct{}), make(chan struct{})
	errCh := make(chan error, 1)
	go func() { errCh <- service.Publish(ctx, makeDuty(65, 31_000_000)) }()
	<-signer.started

	// Prune reads the in-flight preference's signature from a goroutine that does not synchronise with the signer.
	pruned := make(chan struct{})
	go func() {
		service.Prune(65)
		close(pruned)
	}()
	time.Sleep(50 * time.Millisecond)
	close(signer.release)

	require.NoError(t, <-errCh)
	<-pruned
	require.True(t, providerReady(service, "node", 65, 3))
}

func TestSignFailureDoesNotPinConfigForLaterSignature(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	signer := &recordingSigner{err: errors.New("signer unavailable")}
	service, err := standard.New(ctx, standard.WithMonitor(nullmetrics.New()), standard.WithSigner(signer), standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"node": nil}}))
	require.NoError(t, err)
	require.Error(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 30_000_000}))
	// The duty still names the abandoned preference, which was never published.
	require.False(t, providerReady(service, "node", 64, 3))
	require.False(t, providerReady(service, proposerpreferences.SimpleProvider, 64, 3))
	signer.err = nil

	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{1}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{2}, TargetGasLimit: 31_000_000}))

	require.Len(t, signer.preferences, 2)
	require.Equal(t, uint64(31_000_000), signer.preferences[1].TargetGasLimit)
	require.True(t, providerReady(service, "node", 64, 3))
}

func TestPublishRejectsMissingProviderOutcomes(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithMonitor(nullmetrics.New()),
		standard.WithSigner(&recordingSigner{}),
		standard.WithSubmitter(&recordingSubmitter{}),
	)
	require.NoError(t, err)

	err = service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000})

	require.EqualError(t, err, "no proposer preferences submission outcomes")
}

func TestPublishRecordsFailedPublicationOutcomes(t *testing.T) {
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	duty := &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}

	t.Run("SignFailed", func(t *testing.T) {
		service, err := standard.New(context.Background(),
			standard.WithMonitor(prometheusMonitor{}),
			standard.WithSigner(&recordingSigner{err: errors.New("signer unavailable")}),
			standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"accepted": nil}}),
		)
		require.NoError(t, err)
		before := proposerPreferencesEventCounts(t)

		require.EqualError(t, service.Publish(context.Background(), duty), "failed to sign proposer preferences: signer unavailable")
		require.Equal(t, before["sign_failed"]+1, proposerPreferencesEventCounts(t)["sign_failed"])
	})

	t.Run("NoOutcomes", func(t *testing.T) {
		service, err := standard.New(context.Background(),
			standard.WithMonitor(prometheusMonitor{}),
			standard.WithSigner(&recordingSigner{}),
			standard.WithSubmitter(&recordingSubmitter{}),
		)
		require.NoError(t, err)
		before := proposerPreferencesEventCounts(t)

		require.EqualError(t, service.Publish(context.Background(), duty), "no proposer preferences submission outcomes")
		require.Equal(t, before["no_outcomes"]+1, proposerPreferencesEventCounts(t)["no_outcomes"])
	})

	t.Run("Cancelled", func(t *testing.T) {
		submitter := &blockingSubmitter{started: make(chan struct{}), release: make(chan struct{})}
		service, err := standard.New(context.Background(),
			standard.WithMonitor(prometheusMonitor{}),
			standard.WithSigner(&recordingSigner{}),
			standard.WithSubmitter(submitter),
		)
		require.NoError(t, err)
		errCh := make(chan error, 1)
		go func() {
			errCh <- service.Publish(context.Background(), duty)
		}()
		<-submitter.started
		before := proposerPreferencesEventCounts(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		require.ErrorIs(t, service.Publish(ctx, duty), context.Canceled)
		require.Equal(t, before["cancelled"]+1, proposerPreferencesEventCounts(t)["cancelled"])
		close(submitter.release)
		require.NoError(t, <-errCh)
	})
}

func TestPublishRecordsUnavailableDomain(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithMonitor(prometheusMonitor{}),
		standard.WithSigner(&recordingSigner{err: signer.ErrProposerPreferencesDomainUnavailable}),
		standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"accepted": nil}}),
	)
	require.NoError(t, err)
	before := proposerPreferencesEventCounts(t)

	err = service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000})

	require.ErrorIs(t, err, signer.ErrProposerPreferencesDomainUnavailable)
	require.Equal(t, before["domain_unavailable"]+1, proposerPreferencesEventCounts(t)["domain_unavailable"])
	require.Equal(t, before["sign_failed"], proposerPreferencesEventCounts(t)["sign_failed"])
}

func TestPublishRecordsOutcomesPerProvider(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithMonitor(prometheusMonitor{}),
		standard.WithSigner(&recordingSigner{}),
		standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{
			"one":                               nil,
			"two":                               context.DeadlineExceeded,
			"http://user:secret@node.test:5052": nil,
		}}),
	)
	require.NoError(t, err)
	before := proposerPreferencesProviderEventCounts(t)

	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}))

	after := proposerPreferencesProviderEventCounts(t)
	require.Equal(t, before[[2]string{"one", "accepted"}]+1, after[[2]string{"one", "accepted"}])
	require.Equal(t, before[[2]string{"two", "rejected"}]+1, after[[2]string{"two", "rejected"}])
	require.Equal(t, before[[2]string{"one", "rejected"}], after[[2]string{"one", "rejected"}])
	require.Equal(t, before[[2]string{"beacon-unknown", "accepted"}]+1, after[[2]string{"beacon-unknown", "accepted"}])
	for key := range after {
		require.NotContains(t, key[0], "secret")
	}
}

func TestProviderReadyRecordsBuilderBidRejection(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service, err := standard.New(ctx,
		standard.WithMonitor(prometheusMonitor{}),
		standard.WithSigner(&recordingSigner{}),
		standard.WithSubmitter(&recordingSubmitter{outcomes: map[string]error{"ready": nil, "unready": context.DeadlineExceeded}}),
	)
	require.NoError(t, err)
	require.NoError(t, service.Publish(ctx, &proposerpreferences.Duty{DependentRoot: phase0.Root{0x01}, ProposalSlot: 64, ValidatorIndex: 3, Account: accounts[3], FeeRecipient: bellatrix.ExecutionAddress{0x02}, TargetGasLimit: 30_000_000}))
	before := proposerPreferencesProviderEventCounts(t)

	require.True(t, providerReady(service, "ready", 64, 3))
	require.False(t, providerReady(service, "unready", 64, 3))

	after := proposerPreferencesProviderEventCounts(t)
	require.Equal(t, before[[2]string{"unready", "builder_bid_rejected"}]+1, after[[2]string{"unready", "builder_bid_rejected"}])
	require.Equal(t, before[[2]string{"ready", "builder_bid_rejected"}], after[[2]string{"ready", "builder_bid_rejected"}])
}

func proposerPreferencesProviderEventCounts(t *testing.T) map[[2]string]float64 {
	t.Helper()

	eventCounts := make(map[[2]string]float64)
	metricFamilies, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, family := range metricFamilies {
		if family.GetName() != "vouch_proposerpreferences_provider_events_total" {
			continue
		}
		for _, metric := range family.Metric {
			var provider, outcome string
			for _, label := range metric.Label {
				switch label.GetName() {
				case "provider":
					provider = label.GetValue()
				case "outcome":
					outcome = label.GetValue()
				}
			}
			eventCounts[[2]string{provider, outcome}] = metric.GetCounter().GetValue()
		}
	}

	return eventCounts
}

func proposerPreferencesEventCounts(t *testing.T) map[string]float64 {
	t.Helper()

	eventCounts := make(map[string]float64)
	metricFamilies, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, family := range metricFamilies {
		if family.GetName() != "vouch_proposerpreferences_process_events_total" {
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

type blockingSubmitter struct {
	calls   atomic.Int64
	started chan struct{}
	release chan struct{}
}

func (s *blockingSubmitter) SubmitProposerPreferences(_ context.Context, _ []*gloas.SignedProposerPreferences, _ []string) map[string]error {
	s.calls.Add(1)
	close(s.started)
	<-s.release
	return map[string]error{"accepted": nil}
}

// blockingSigner blocks once started is set, until release is closed.
type blockingSigner struct {
	started chan struct{}
	release chan struct{}
}

func (s *blockingSigner) SignProposerPreferences(_ context.Context, _ e2wtypes.Account, _ *gloas.ProposerPreferences) (phase0.BLSSignature, error) {
	if s.started != nil {
		close(s.started)
		<-s.release
	}
	return phase0.BLSSignature{}, nil
}

type recordingSigner struct {
	preferences []*gloas.ProposerPreferences
	signature   phase0.BLSSignature
	err         error
}

func (s *recordingSigner) SignProposerPreferences(_ context.Context,
	_ e2wtypes.Account,
	preferences *gloas.ProposerPreferences,
) (
	phase0.BLSSignature,
	error,
) {
	s.preferences = append(s.preferences, preferences)
	return s.signature, s.err
}

type recordingSubmitter struct {
	preferences [][]*gloas.SignedProposerPreferences
	providers   [][]string
	outcomes    map[string]error
	outcomeSets []map[string]error
}

func (s *recordingSubmitter) SubmitProposerPreferences(_ context.Context,
	preferences []*gloas.SignedProposerPreferences,
	providers []string,
) map[string]error {
	s.preferences = append(s.preferences, preferences)
	s.providers = append(s.providers, providers)
	if len(s.outcomeSets) > 0 {
		outcomes := s.outcomeSets[0]
		s.outcomeSets = s.outcomeSets[1:]
		return outcomes
	}
	return s.outcomes
}

func providerReady(service *standard.Service, provider string, slot phase0.Slot, index phase0.ValidatorIndex) bool {
	_, ready := service.ReadyFeeRecipient(provider, slot, index)

	return ready
}
