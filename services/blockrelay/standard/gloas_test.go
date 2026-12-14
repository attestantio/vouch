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
	"os"
	"path/filepath"
	"testing"
	"time"

	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/mock"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/blockrelay/standard"
	standardchaintime "github.com/attestantio/vouch/services/chaintime/standard"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	mocksigner "github.com/attestantio/vouch/services/signer/mock"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	fileconfidant "github.com/wealdtech/go-majordomo/confidants/file"
	standardmajordomo "github.com/wealdtech/go-majordomo/standard"
)

// gloasSpecProvider schedules the Gloas fork at a given epoch.
type gloasSpecProvider struct {
	eth2client.SpecProvider
	epoch uint64
}

func (p *gloasSpecProvider) Spec(ctx context.Context, opts *api.SpecOpts) (*api.Response[map[string]any], error) {
	response, err := p.SpecProvider.Spec(ctx, opts)
	if err != nil {
		return nil, err
	}
	response.Data["GLOAS_FORK_EPOCH"] = p.epoch

	return response, nil
}

// TestStopsFetchingAtGloasFork shows that the block relay takes its execution configuration only before the
// Gloas fork.  The chain is at epoch 0.
func TestStopsFetchingAtGloasFork(t *testing.T) {
	ctx := context.Background()

	majordomoSvc, err := standardmajordomo.New(ctx)
	require.NoError(t, err)
	fileConfidant, err := fileconfidant.New(ctx)
	require.NoError(t, err)
	require.NoError(t, majordomoSvc.RegisterConfidant(ctx, fileConfidant))
	configFile := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, os.WriteFile(configFile, []byte(`{"version":2,"fee_recipient":"0x2200000000000000000000000000000000000000"}`), 0o600))

	tests := []struct {
		name         string
		forkEpoch    uint64
		feeRecipient byte
	}{
		{name: "ForkNextEpoch", forkEpoch: 1, feeRecipient: 0x22},
		{name: "ForkThisEpoch", forkEpoch: 0, feeRecipient: 0x01},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			chainTime, err := standardchaintime.New(ctx,
				standardchaintime.WithLogLevel(zerolog.Disabled),
				standardchaintime.WithGenesisProvider(mock.NewGenesisProvider(time.Now())),
				standardchaintime.WithSpecProvider(&gloasSpecProvider{SpecProvider: mock.NewSpecProvider(), epoch: test.forkEpoch}),
			)
			require.NoError(t, err)
			s, err := standard.New(ctx,
				standard.WithLogLevel(zerolog.Disabled),
				standard.WithMonitor(nullmetrics.New()),
				standard.WithMajordomo(majordomoSvc),
				standard.WithScheduler(newRecordingScheduler()),
				standard.WithListenAddress("localhost:13543"),
				standard.WithChainTime(chainTime),
				standard.WithConfigURL(fmt.Sprintf("file://%s", configFile)),
				standard.WithFallbackFeeRecipient(bellatrix.ExecutionAddress{0x01}),
				standard.WithFallbackGasLimit(10000000),
				standard.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
				standard.WithAccountsProvider(mockaccountmanager.NewAccountsProvider()),
				standard.WithValidatorsProvider(mock.NewValidatorsProvider()),
				standard.WithValidatorRegistrationSigner(mocksigner.New()),
				standard.WithReleaseVersion("test"),
				standard.WithBuilderBidProvider(mock.BuilderBidProvider{}),
			)
			require.NoError(t, err)

			proposerConfig, err := s.ProposerConfig(ctx, nil, phase0.BLSPubKey{})
			require.NoError(t, err)
			require.Equal(t, test.feeRecipient, proposerConfig.FeeRecipient[0])
		})
	}
}
