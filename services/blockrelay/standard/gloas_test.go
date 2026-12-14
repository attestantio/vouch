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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/mock"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/blockrelay/standard"
	"github.com/attestantio/vouch/services/chaintime"
	standardchaintime "github.com/attestantio/vouch/services/chaintime/standard"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	mocksigner "github.com/attestantio/vouch/services/signer/mock"
	"github.com/attestantio/vouch/util"
	"github.com/rs/zerolog"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	e2types "github.com/wealdtech/go-eth2-types/v2"
	keystorev4 "github.com/wealdtech/go-eth2-wallet-encryptor-keystorev4"
	nd "github.com/wealdtech/go-eth2-wallet-nd/v2"
	scratch "github.com/wealdtech/go-eth2-wallet-store-scratch"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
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

// steppedChainTime is a chain time whose current epoch the test moves, with fork epochs from the spec.
type steppedChainTime struct {
	chaintime.Service
	epoch atomic.Uint64
}

func (c *steppedChainTime) CurrentEpoch() phase0.Epoch { return phase0.Epoch(c.epoch.Load()) }

// TestRegistrationsFollowTheGloasForkOfTheChain shows that the block relay takes the fork epoch from the chain,
// by registering validators while the fork lies ahead and not once the chain reaches it.  The execution
// configuration is loaded before the fork, so it is the fork epoch alone that stops the registrations.
func TestRegistrationsFollowTheGloasForkOfTheChain(t *testing.T) {
	ctx := context.Background()

	majordomoSvc, err := standardmajordomo.New(ctx)
	require.NoError(t, err)
	fileConfidant, err := fileconfidant.New(ctx)
	require.NoError(t, err)
	require.NoError(t, majordomoSvc.RegisterConfidant(ctx, fileConfidant))

	require.NoError(t, e2types.InitBLS())
	wallet, err := nd.CreateWallet(ctx, "Test wallet", scratch.New(), keystorev4.New())
	require.NoError(t, err)
	require.NoError(t, wallet.(e2wtypes.WalletLocker).Unlock(ctx, nil))
	key, err := e2types.GenerateBLSPrivateKey()
	require.NoError(t, err)
	account, err := wallet.(e2wtypes.WalletAccountImporter).ImportAccount(ctx, "Interop 0", key.Marshal(), []byte("pass"))
	require.NoError(t, err)

	// The relay client takes its timeout from the configuration, which Vouch fills with defaults when it starts.
	viper.Reset()
	util.SetBuilderClientTimeoutDefaults()
	t.Cleanup(viper.Reset)

	tests := []struct {
		name      string
		forkEpoch uint64
		address   string
		// registered is true for each epoch, from epoch 0, in which a registration goes out.
		registered []bool
	}{
		{name: "ForkAhead", forkEpoch: 2, address: "localhost:13544", registered: []bool{true, true, false}},
		{name: "ForkNextEpoch", forkEpoch: 1, address: "localhost:13545", registered: []bool{true, false, false}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var relayRequests atomic.Int32
			relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				relayRequests.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(relay.Close)
			configFile := filepath.Join(t.TempDir(), "config.json")
			require.NoError(t, os.WriteFile(configFile, []byte(fmt.Sprintf(`{"version":2,"relays":{%q:{}}}`, relay.URL)), 0o600))

			standardChainTime, err := standardchaintime.New(ctx,
				standardchaintime.WithLogLevel(zerolog.Disabled),
				standardchaintime.WithGenesisProvider(mock.NewGenesisProvider(time.Now())),
				standardchaintime.WithSpecProvider(&gloasSpecProvider{SpecProvider: mock.NewSpecProvider(), epoch: test.forkEpoch}),
			)
			require.NoError(t, err)
			chainTime := &steppedChainTime{Service: standardChainTime}
			s, err := standard.New(ctx,
				standard.WithLogLevel(zerolog.Disabled),
				standard.WithMonitor(nullmetrics.New()),
				standard.WithMajordomo(majordomoSvc),
				standard.WithScheduler(newRecordingScheduler()),
				standard.WithListenAddress(test.address),
				standard.WithChainTime(chainTime),
				standard.WithConfigURL(fmt.Sprintf("file://%s", configFile)),
				standard.WithFallbackFeeRecipient(bellatrix.ExecutionAddress{0x01}),
				standard.WithFallbackGasLimit(10000000),
				// With no validating accounts the registrations that Vouch sends when it starts have nothing to
				// register, which leaves the registrations below as the only source of requests.
				standard.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
				standard.WithAccountsProvider(mockaccountmanager.NewAccountsProvider()),
				standard.WithValidatorsProvider(mock.NewValidatorsProvider()),
				standard.WithValidatorRegistrationSigner(mocksigner.New()),
				standard.WithReleaseVersion("test"),
				standard.WithBuilderBidProvider(mock.BuilderBidProvider{}),
			)
			require.NoError(t, err)

			for epoch, registered := range test.registered {
				chainTime.epoch.Store(uint64(epoch))
				requestedBefore := relayRequests.Load()

				require.NoError(t, s.SubmitValidatorRegistrations(ctx, map[phase0.ValidatorIndex]e2wtypes.Account{1: account}))

				expected := requestedBefore
				if registered {
					expected++
				}
				require.Equal(t, expected, relayRequests.Load(), "requests to the relay in epoch %d", epoch)
			}
		})
	}
}
