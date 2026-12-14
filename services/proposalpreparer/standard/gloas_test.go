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
	"net/http"
	"testing"
	"testing/synctest"

	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/chaintime"
	"github.com/attestantio/vouch/services/proposalpreparer/standard"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// TestExecutionConfigSelection shows which execution configuration a preparation is built from.  A preparation
// is for the slots that follow it, so it switches to the Gloas configuration in the last slot before the fork.
func TestExecutionConfigSelection(t *testing.T) {
	ctx := context.Background()
	account := newTestAccount(t, "Interop 0")
	beforeGloas := bellatrix.ExecutionAddress{0x01}
	gloas := bellatrix.ExecutionAddress{0x02}

	const forkEpoch = phase0.Epoch(10)
	tests := []struct {
		name string
		// Without a Gloas configuration none of the Gloas options are given.
		withGloas bool
		forkEpoch phase0.Epoch
		slot      phase0.Slot
		expected  bellatrix.ExecutionAddress
	}{
		{name: "NoGloasConfiguration", slot: 400, expected: beforeGloas},
		{name: "RegularRunBeforeFork", withGloas: true, forkEpoch: forkEpoch, slot: 9*32 + 24, expected: beforeGloas},
		{name: "SecondLastSlotBeforeFork", withGloas: true, forkEpoch: forkEpoch, slot: 10*32 - 2, expected: beforeGloas},
		{name: "LastSlotBeforeFork", withGloas: true, forkEpoch: forkEpoch, slot: 10*32 - 1, expected: gloas},
		{name: "FirstSlotOfFork", withGloas: true, forkEpoch: forkEpoch, slot: 10 * 32, expected: gloas},
		{name: "RegularRunAfterFork", withGloas: true, forkEpoch: forkEpoch, slot: 11*32 + 24, expected: gloas},
		{name: "ForkAtGenesis", withGloas: true, forkEpoch: 0, slot: 0, expected: gloas},
		{name: "ForkAtGenesisRegularRun", withGloas: true, forkEpoch: 0, slot: 24, expected: gloas},
		{name: "ForkInEpochOneSecondLastSlotOfEpochZero", withGloas: true, forkEpoch: 1, slot: 30, expected: beforeGloas},
		{name: "ForkInEpochOneLastSlotOfEpochZero", withGloas: true, forkEpoch: 1, slot: 31, expected: gloas},
		{name: "ForkNotScheduled", withGloas: true, forkEpoch: chaintime.FarFutureEpoch, slot: 10*32 - 1, expected: beforeGloas},
		{name: "ForkNotScheduledLateSlot", withGloas: true, forkEpoch: chaintime.FarFutureEpoch, slot: 1000000, expected: beforeGloas},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				accounts := mockaccountmanager.NewValidatingAccountsProvider()
				accounts.AddAccount(7, account)
				beforeProvider := &feeRecipientProvider{feeRecipient: beforeGloas}
				gloasProvider := &feeRecipientProvider{feeRecipient: gloas}
				submitter := &scriptedSubmitter{address: "http://node.example"}

				params := []standard.Parameter{
					standard.WithLogLevel(zerolog.Disabled),
					standard.WithChainTimeService(&slotChainTime{slot: test.slot}),
					standard.WithValidatingAccountsProvider(accounts),
					standard.WithProposalPreparationsSubmitters([]eth2client.ProposalPreparationsSubmitter{submitter}),
					standard.WithExecutionConfigProvider(beforeProvider),
				}
				if test.withGloas {
					params = append(params,
						standard.WithGloasExecutionConfigProvider(gloasProvider),
						standard.WithGloasForkEpoch(test.forkEpoch),
					)
				}
				s, err := standard.New(ctx, params...)
				require.NoError(t, err)

				require.NoError(t, s.UpdatePreparations(ctx))
				synctest.Wait()

				submissions := submitter.submissions()
				require.Len(t, submissions, 1)
				require.Len(t, submissions[0], 1)
				require.Equal(t, phase0.ValidatorIndex(7), submissions[0][0].ValidatorIndex)
				require.Equal(t, test.expected, submissions[0][0].FeeRecipient)

				// Only the selected configuration is asked, once for the one validator.
				if test.expected == gloas {
					require.Equal(t, 0, beforeProvider.requestCount())
					require.Equal(t, 1, gloasProvider.requestCount())
				} else {
					require.Equal(t, 1, beforeProvider.requestCount())
					require.Equal(t, 0, gloasProvider.requestCount())
				}
			})
		})
	}
}

// TestSubmitFailures shows how a beacon node's refusal to take preparations is counted.  A node that has
// dropped the route after the Gloas fork answers 410 Gone, which is not a failure.  Every node is tried
// whatever the others answer.
func TestSubmitFailures(t *testing.T) {
	ctx := context.Background()
	account := newTestAccount(t, "Interop 0")

	// The HTTP client wraps the error of the response, as it does for every request.
	respond := func(status int) error {
		return errors.Join(
			errors.New("failed to send proposal preparations"),
			&api.Error{Method: http.MethodPost, Endpoint: "/eth/v1/validator/prepare_beacon_proposer", StatusCode: status},
		)
	}

	const (
		failureMessage = "Failed to update proposal preparations"
		goneMessage    = "Client no longer accepts proposal preparations"
		notActive      = "Client is no active; cannot update proposal preparations"
		successMessage = "Submitted proposal preparations"
	)

	tests := []struct {
		name string
		errs []error
		// Counts of the log entries that tell how the process ended.
		failures int
		gone     int
		inactive int
		success  bool
	}{
		{name: "AllAccepted", errs: []error{nil, nil}, success: true},
		{name: "Gone", errs: []error{respond(http.StatusGone)}, gone: 1, success: true},
		{name: "GoneThenAccepted", errs: []error{respond(http.StatusGone), nil}, gone: 1, success: true},
		{name: "AcceptedThenGone", errs: []error{nil, respond(http.StatusGone)}, gone: 1, success: true},
		{name: "AllGone", errs: []error{respond(http.StatusGone), respond(http.StatusGone)}, gone: 2, success: true},
		{name: "ServerError", errs: []error{respond(http.StatusInternalServerError)}, failures: 1},
		{name: "ServerErrorThenAccepted", errs: []error{respond(http.StatusInternalServerError), nil}, failures: 1},
		{name: "ServerErrorThenGone", errs: []error{respond(http.StatusInternalServerError), respond(http.StatusGone)}, failures: 1, gone: 1},
		{name: "GoneThenServerError", errs: []error{respond(http.StatusGone), respond(http.StatusInternalServerError)}, failures: 1, gone: 1},
		{name: "NotFound", errs: []error{respond(http.StatusNotFound)}, failures: 1},
		{name: "BadRequest", errs: []error{respond(http.StatusBadRequest)}, failures: 1},
		{name: "UnwrappedGone", errs: []error{&api.Error{StatusCode: http.StatusGone}}, gone: 1, success: true},
		{name: "PlainError", errs: []error{errors.New("connection refused")}, failures: 1},
		{name: "NotActive", errs: []error{eth2client.ErrNotActive}, inactive: 1, success: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				capture := logger.NewLogCapture()

				accounts := mockaccountmanager.NewValidatingAccountsProvider()
				accounts.AddAccount(7, account)
				submitters := make([]eth2client.ProposalPreparationsSubmitter, len(test.errs))
				scripted := make([]*scriptedSubmitter, len(test.errs))
				for i, err := range test.errs {
					scripted[i] = &scriptedSubmitter{address: fmt.Sprintf("http://node%d.example", i), err: err}
					submitters[i] = scripted[i]
				}
				s, err := standard.New(ctx,
					standard.WithLogLevel(zerolog.TraceLevel),
					standard.WithChainTimeService(&slotChainTime{}),
					standard.WithValidatingAccountsProvider(accounts),
					standard.WithProposalPreparationsSubmitters(submitters),
					standard.WithExecutionConfigProvider(&feeRecipientProvider{feeRecipient: bellatrix.ExecutionAddress{0x01}}),
				)
				require.NoError(t, err)

				require.NoError(t, s.UpdatePreparations(ctx))
				synctest.Wait()

				for _, submitter := range scripted {
					require.Len(t, submitter.submissions(), 1, "a node was not tried")
				}
				counts := map[string]int{}
				for _, entry := range capture.Entries() {
					if message, ok := entry["message"].(string); ok {
						counts[message]++
					}
				}
				require.Equal(t, test.failures, counts[failureMessage])
				require.Equal(t, test.gone, counts[goneMessage])
				require.Equal(t, test.inactive, counts[notActive])
				if test.success {
					require.Equal(t, 1, counts[successMessage])
				} else {
					require.Equal(t, 0, counts[successMessage])
				}
			})
		})
	}
}

// TestGoneIsLoggedPerClient shows that the log of a node that answered 410 names the node.
func TestGoneIsLoggedPerClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		capture := logger.NewLogCapture()

		accounts := mockaccountmanager.NewValidatingAccountsProvider()
		accounts.AddAccount(7, newTestAccount(t, "Interop 0"))
		submitter := &scriptedSubmitter{
			address: "http://node.example",
			err:     &api.Error{StatusCode: http.StatusGone},
		}
		s, err := standard.New(ctx,
			standard.WithLogLevel(zerolog.TraceLevel),
			standard.WithChainTimeService(&slotChainTime{}),
			standard.WithValidatingAccountsProvider(accounts),
			standard.WithProposalPreparationsSubmitters([]eth2client.ProposalPreparationsSubmitter{submitter}),
			standard.WithExecutionConfigProvider(&feeRecipientProvider{feeRecipient: bellatrix.ExecutionAddress{0x01}}),
		)
		require.NoError(t, err)

		require.NoError(t, s.UpdatePreparations(ctx))
		synctest.Wait()

		require.True(t, capture.HasLog(map[string]any{
			"message": "Client no longer accepts proposal preparations",
			"level":   "debug",
			"client":  "http://node.example",
		}), "%v", capture.Entries())
	})
}

// TestGloasForkEpochNeedsConfiguration shows that a fork epoch without a Gloas execution configuration is
// refused, as it would never switch.
func TestGloasForkEpochNeedsConfiguration(t *testing.T) {
	ctx := context.Background()
	provider := &feeRecipientProvider{feeRecipient: bellatrix.ExecutionAddress{0x01}}
	base := []standard.Parameter{
		standard.WithLogLevel(zerolog.Disabled),
		standard.WithChainTimeService(&slotChainTime{}),
		standard.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
		standard.WithProposalPreparationsSubmitters([]eth2client.ProposalPreparationsSubmitter{&scriptedSubmitter{}}),
		standard.WithExecutionConfigProvider(provider),
	}

	tests := []struct {
		name   string
		params []standard.Parameter
		err    string
	}{
		{
			name:   "ForkEpochWithoutConfiguration",
			params: []standard.Parameter{standard.WithGloasForkEpoch(10)},
			err:    "problem with parameters: no Gloas execution configuration provider specified",
		},
		{
			name:   "ForkEpochZeroWithoutConfiguration",
			params: []standard.Parameter{standard.WithGloasForkEpoch(0)},
			err:    "problem with parameters: no Gloas execution configuration provider specified",
		},
		{
			name:   "ForkNotScheduledWithoutConfiguration",
			params: []standard.Parameter{standard.WithGloasForkEpoch(chaintime.FarFutureEpoch)},
		},
		{
			name:   "ConfigurationWithoutForkEpoch",
			params: []standard.Parameter{standard.WithGloasExecutionConfigProvider(provider)},
		},
		{
			name: "ConfigurationWithForkEpoch",
			params: []standard.Parameter{
				standard.WithGloasExecutionConfigProvider(provider),
				standard.WithGloasForkEpoch(10),
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := standard.New(ctx, append(append([]standard.Parameter{}, base...), test.params...)...)
			if test.err != "" {
				require.EqualError(t, err, test.err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
