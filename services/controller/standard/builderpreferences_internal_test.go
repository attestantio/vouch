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
	"errors"
	"testing"
	"testing/synctest"
	"time"

	apiv1 "github.com/attestantio/go-eth2-client/api/v1"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/proposerpreferences"
	"github.com/attestantio/vouch/testutil"
	"github.com/stretchr/testify/require"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
)

func TestPublishProposerPreferencesPublishesBuilderPreferencesForNextEpoch(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)

	provider := &recordingProposerDutiesProvider{
		duties:   []*apiv1.ProposerDuty{{Slot: 160, ValidatorIndex: 3}, {Slot: 161, ValidatorIndex: 4}},
		metadata: map[string]any{"dependent_root": phase0.Root{0x01}},
	}
	builders := []*beaconblockproposer.EPBSBuilder{{URL: "https://builder.example", AuthData: []byte{0x01}}}
	builderPreferences := &recordingBuilderPreferences{calls: make(chan builderPreferencesCall, 2)}
	service := &Service{
		chainTimeService:           &recordingChainTime{currentEpoch: 4, slotDuration: time.Second, slotsPerEpoch: 32},
		proposerDutiesProvider:     provider,
		proposerDutiesV2Provider:   provider,
		validatingAccountsProvider: &proposerPreferencesAccountsProvider{accounts: accounts},
		executionConfigProvider: &recordingExecutionConfigProvider{config: &beaconblockproposer.ProposerConfig{
			GasLimit:          30_000_000,
			EPBSBuilderConfig: &beaconblockproposer.EPBSBuilderConfig{Builders: builders},
		}},
		proposerPreferences:          &failingProposerPreferences{},
		builderPreferences:           builderPreferences,
		gloasForkEpoch:               5,
		proposerPreferencesLookahead: 1,
	}

	service.publishProposerPreferences(ctx, 5, phase0.Root{0x01})

	// Builder preferences do not depend on proposer preferences being accepted.
	select {
	case call := <-builderPreferences.calls:
		require.Equal(t, builderPreferencesCall{account: accounts[3], slot: 160, builders: builders}, call)
	case <-time.After(time.Second):
		require.Fail(t, "builder preferences not published")
	}
}

func TestPublishProposerPreferencesSkipsBuilderPreferencesWithoutBuilderConfig(t *testing.T) {
	ctx := context.Background()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	provider := &recordingProposerDutiesProvider{
		duties:   []*apiv1.ProposerDuty{{Slot: 160, ValidatorIndex: 3}},
		metadata: map[string]any{"dependent_root": phase0.Root{0x01}},
	}
	builderPreferences := &recordingBuilderPreferences{calls: make(chan builderPreferencesCall, 1)}
	service := &Service{
		chainTimeService:             &recordingChainTime{currentEpoch: 4, slotDuration: time.Second, slotsPerEpoch: 32},
		proposerDutiesProvider:       provider,
		proposerDutiesV2Provider:     provider,
		validatingAccountsProvider:   &proposerPreferencesAccountsProvider{accounts: accounts},
		executionConfigProvider:      &recordingExecutionConfigProvider{config: &beaconblockproposer.ProposerConfig{GasLimit: 30_000_000}},
		proposerPreferences:          &recordingProposerPreferences{},
		builderPreferences:           builderPreferences,
		gloasForkEpoch:               5,
		proposerPreferencesLookahead: 1,
	}

	service.publishProposerPreferences(ctx, 5, phase0.Root{0x01})

	select {
	case call := <-builderPreferences.calls:
		require.Fail(t, "unexpected builder preferences", "%v", call)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestPublishProposerPreferencesWithoutBuilderPreferencesPublisher(t *testing.T) {
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{3}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	synctest.Test(t, func(t *testing.T) {
		provider := &recordingProposerDutiesProvider{
			duties:   []*apiv1.ProposerDuty{{Slot: 160, ValidatorIndex: 3}},
			metadata: map[string]any{"dependent_root": phase0.Root{0x01}},
		}
		preferences := &recordingProposerPreferences{}
		service := &Service{
			chainTimeService:           &recordingChainTime{currentEpoch: 4, slotDuration: time.Second, slotsPerEpoch: 32},
			proposerDutiesProvider:     provider,
			proposerDutiesV2Provider:   provider,
			validatingAccountsProvider: &proposerPreferencesAccountsProvider{accounts: accounts},
			executionConfigProvider: &recordingExecutionConfigProvider{config: &beaconblockproposer.ProposerConfig{
				EPBSBuilderConfig: &beaconblockproposer.EPBSBuilderConfig{Builders: []*beaconblockproposer.EPBSBuilder{{URL: "https://builder.example"}}},
			}},
			proposerPreferences:          preferences,
			gloasForkEpoch:               5,
			proposerPreferencesLookahead: 1,
		}

		service.publishProposerPreferences(context.Background(), 5, phase0.Root{0x01})
		// A builder preferences call on a nil publisher would panic in its goroutine, which runs before Wait returns.
		synctest.Wait()

		require.Len(t, preferences.duties, 1)
	})
}

type builderPreferencesCall struct {
	account  e2wtypes.Account
	slot     phase0.Slot
	builders []*beaconblockproposer.EPBSBuilder
}

type recordingBuilderPreferences struct {
	calls chan builderPreferencesCall
}

func (p *recordingBuilderPreferences) PublishBuilderPreferences(_ context.Context, account e2wtypes.Account, slot phase0.Slot, builders []*beaconblockproposer.EPBSBuilder) {
	p.calls <- builderPreferencesCall{account: account, slot: slot, builders: builders}
}

type failingProposerPreferences struct {
	recordingProposerPreferences
}

func (*failingProposerPreferences) Publish(context.Context, *proposerpreferences.Duty) error {
	return errors.New("no provider accepted")
}
