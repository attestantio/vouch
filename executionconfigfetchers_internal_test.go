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

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/mock"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/blockrelay"
	standardchaintime "github.com/attestantio/vouch/services/chaintime/standard"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	"github.com/attestantio/vouch/services/scheduler"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/attestantio/vouch/util"
	"github.com/rs/zerolog"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	fileconfidant "github.com/wealdtech/go-majordomo/confidants/file"
	standardmajordomo "github.com/wealdtech/go-majordomo/standard"
)

func TestExecutionConfigProviders(t *testing.T) {
	blockRelay := &stubProvider{}
	builderConfig := &stubProvider{}

	tests := []struct {
		name        string
		providers   *executionConfigProviders
		gloas       blockrelay.ExecutionConfigProvider
		beforeGloas blockrelay.ExecutionConfigProvider
	}{
		{
			name:        "BothStarted",
			providers:   &executionConfigProviders{blockRelay: blockRelay, builderConfig: builderConfig},
			gloas:       builderConfig,
			beforeGloas: blockRelay,
		},
		{
			name:        "GloasNotScheduled",
			providers:   &executionConfigProviders{blockRelay: blockRelay},
			gloas:       blockRelay,
			beforeGloas: blockRelay,
		},
		{
			name:        "StartedAtTheFork",
			providers:   &executionConfigProviders{builderConfig: builderConfig},
			gloas:       builderConfig,
			beforeGloas: builderConfig,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Same(t, test.gloas, test.providers.gloas())
			require.Same(t, test.beforeGloas, test.providers.beforeGloas())
		})
	}
}

// fetchRecorder is a majordomo that answers every request for the execution configuration with the same one, and
// keeps the keys that were asked for.
type fetchRecorder struct {
	mutex  sync.Mutex
	keys   []string
	config string
}

func (m *fetchRecorder) Fetch(_ context.Context, key string) ([]byte, error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.keys = append(m.keys, key)

	return []byte(m.config), nil
}

// jobRecorder is a scheduler that keeps the names of the periodic jobs that it is given, or returns err if it is set.
type jobRecorder struct {
	scheduler.Service
	err   error
	names []string
}

func (s *jobRecorder) SchedulePeriodicJob(_ context.Context, _ string, name string, _ scheduler.RuntimeFunc, _ scheduler.JobFunc) error {
	if s.err != nil {
		return s.err
	}
	s.names = append(s.names, name)

	return nil
}

func newTestChainTime(t *testing.T) *standardchaintime.Service {
	t.Helper()

	chainTime, err := standardchaintime.New(context.Background(),
		standardchaintime.WithLogLevel(zerolog.Disabled),
		standardchaintime.WithGenesisProvider(mock.NewGenesisProvider(time.Now())),
		standardchaintime.WithSpecProvider(mock.NewSpecProvider()),
	)
	require.NoError(t, err)

	return chainTime
}

// TestStartExecutionConfigFetcher shows that a fetcher starts with everything that its source holds.
func TestStartExecutionConfigFetcher(t *testing.T) {
	ctx := context.Background()
	source := &executionConfigSource{
		configURL:     "https://config.example/proposers",
		clientCertURL: "file:///certs/client.crt",
		clientKeyURL:  "file:///certs/client.key",
		caCertURL:     "file:///certs/ca.crt",
		fallbacks: beaconblockproposer.Fallbacks{
			FeeRecipient:       bellatrix.ExecutionAddress{0x04},
			GasLimit:           123456789,
			MinBid:             7,
			BuilderBoostFactor: 95,
		},
	}
	// A configuration that sets min_value, which Gloas ignores, and nothing else.
	const config = `{"version":2,"min_value":"0.1"}`
	const warning = "Execution configuration min_value is ignored for Gloas proposals; set epbs_builder_config.min_bid instead"

	tests := []struct {
		name  string
		start func(context.Context, *fetchRecorder, *jobRecorder) (blockrelay.ExecutionConfigProvider, error)
		job   string
		warns bool
	}{
		{
			name: "BuilderConfig",
			start: func(ctx context.Context, majordomo *fetchRecorder, scheduler *jobRecorder) (blockrelay.ExecutionConfigProvider, error) {
				return startBuilderConfig(ctx, majordomo, nullmetrics.New(), scheduler, newTestChainTime(t), mockaccountmanager.NewValidatingAccountsProvider(), source)
			},
			job:   "Fetch builderconfig execution configuration",
			warns: true,
		},
		{
			name: "RelayWithoutWarning",
			start: func(ctx context.Context, majordomo *fetchRecorder, scheduler *jobRecorder) (blockrelay.ExecutionConfigProvider, error) {
				return startExecutionConfigFetcher(ctx, "relay", majordomo, nullmetrics.New(), scheduler, newTestChainTime(t), mockaccountmanager.NewValidatingAccountsProvider(), source, false)
			},
			job: "Fetch relay execution configuration",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			// A fetcher takes the log level of the module that has its name.
			viper.Set("builderconfig.log-level", "trace")
			viper.Set("relay.log-level", "trace")
			capture := logger.NewLogCapture()
			majordomo := &fetchRecorder{config: config}
			jobs := &jobRecorder{}

			provider, err := test.start(ctx, majordomo, jobs)
			require.NoError(t, err)

			// The locations, in the order in which they are needed to fetch from a server that asks for a client
			// certificate.
			require.Equal(t, []string{
				"file:///certs/client.crt",
				"file:///certs/client.key",
				"file:///certs/ca.crt",
				"https://config.example/proposers",
			}, majordomo.keys)
			require.Equal(t, []string{test.job}, jobs.names)
			require.Equal(t, test.warns, capture.HasLog(map[string]any{"message": warning}))

			// What the configuration does not say comes from the fallbacks.
			proposerConfig, err := provider.ProposerConfig(ctx, newTestAccount(t), phase0.BLSPubKey{})
			require.NoError(t, err)
			require.Equal(t, source.fallbacks.FeeRecipient, proposerConfig.FeeRecipient)
			require.Equal(t, source.fallbacks.GasLimit, proposerConfig.GasLimit)
			require.Equal(t, phase0.Gwei(7), proposerConfig.EPBSBuilderConfig.MinBid)
			require.Equal(t, uint64(95), proposerConfig.EPBSBuilderConfig.BuilderBoostFactor)
		})
	}
}

// TestStartExecutionConfigFetcherFailure shows that a fetcher that cannot start says which one, and why.
func TestStartExecutionConfigFetcherFailure(t *testing.T) {
	errScheduler := errors.New("scheduler failed")

	tests := []struct {
		name      string
		source    *executionConfigSource
		scheduler *jobRecorder
		err       string
		cause     error
	}{
		{
			// Without a fee recipient the fetcher has no fallback.
			name:      "NoFallbackFeeRecipient",
			source:    &executionConfigSource{fallbacks: beaconblockproposer.Fallbacks{GasLimit: 1}},
			scheduler: &jobRecorder{},
			err:       "failed to start builderconfig execution configuration: problem with parameters: no fallback fee recipient specified",
		},
		{
			name: "SchedulerFails",
			source: &executionConfigSource{fallbacks: beaconblockproposer.Fallbacks{
				FeeRecipient: bellatrix.ExecutionAddress{0x01},
				GasLimit:     1,
			}},
			scheduler: &jobRecorder{err: errScheduler},
			err:       "failed to start builderconfig execution configuration: failed to start execution config fetcher: scheduler failed",
			cause:     errScheduler,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := startBuilderConfig(context.Background(),
				&fetchRecorder{},
				nullmetrics.New(),
				test.scheduler,
				newTestChainTime(t),
				mockaccountmanager.NewValidatingAccountsProvider(),
				test.source)
			require.EqualError(t, err, test.err)
			if test.cause != nil {
				require.ErrorIs(t, err, test.cause)
			}
		})
	}
}

// TestExecutionConfigSettingsToProposerConfigs shows what the settings of a Vouch that runs on both sides of the
// Gloas fork give for a validator: the block relay and the builder configuration, each from a source of its own.
func TestExecutionConfigSettingsToProposerConfigs(t *testing.T) {
	ctx := context.Background()

	majordomo, err := standardmajordomo.New(ctx)
	require.NoError(t, err)
	confidant, err := fileconfidant.New(ctx)
	require.NoError(t, err)
	require.NoError(t, majordomo.RegisterConfidant(ctx, confidant))

	directory := t.TempDir()
	write := func(name string, content string) string {
		path := filepath.Join(directory, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

		return "file://" + path
	}
	// The block relay is given a gas limit by its configuration, the builder configuration is not.
	blockRelayURL := write("relay.json", `{"version":2,"gas_limit":"45000000"}`)
	builderConfigURL := write("builder.json", `{"version":2,"epbs_builder_config":{"min_bid":"3"}}`)

	tests := []struct {
		name     string
		schedule gloasSchedule
		yaml     string
		expected string
	}{
		{
			name:     "BothSources",
			schedule: beforeFork,
			yaml: fmt.Sprintf(`
blockrelay:
  fallback-fee-recipient: '%s'
  config:
    url: '%s'
builderconfig:
  fallback-fee-recipient: '%s'
  config:
    url: '%s'
`, feeRecipientA, blockRelayURL, feeRecipientB, builderConfigURL),
			expected: `{"blockrelay":{"fee_recipient":"0x0101010101010101010101010101010101010101","gas_limit":"45000000","epbs_builder_config":{"min_bid":"0","builder_boost_factor":100,"builders":[]},"relays":[]},` +
				`"builderconfig":{"fee_recipient":"0x0202020202020202020202020202020202020202","gas_limit":"200000000","epbs_builder_config":{"min_bid":"3","builder_boost_factor":100,"builders":[]},"relays":[]}}`,
		},
		{
			name:     "InheritedBuilderConfig",
			schedule: beforeFork,
			yaml: fmt.Sprintf(`
blockrelay:
  fallback-fee-recipient: '%s'
  config:
    url: '%s'
`, feeRecipientA, blockRelayURL),
			expected: `{"blockrelay":{"fee_recipient":"0x0101010101010101010101010101010101010101","gas_limit":"45000000","epbs_builder_config":{"min_bid":"0","builder_boost_factor":100,"builders":[]},"relays":[]},` +
				`"builderconfig":{"fee_recipient":"0x0101010101010101010101010101010101010101","gas_limit":"45000000","epbs_builder_config":{"min_bid":"0","builder_boost_factor":100,"builders":[]},"relays":[]}}`,
		},
		{
			name:     "GloasNotScheduled",
			schedule: notScheduled,
			yaml: fmt.Sprintf(`
blockrelay:
  fallback-fee-recipient: '%s'
`, feeRecipientA),
			expected: `{"blockrelay":{"fee_recipient":"0x0101010101010101010101010101010101010101","gas_limit":"60000000","epbs_builder_config":{"min_bid":"0","builder_boost_factor":100,"builders":[]},"relays":[]}}`,
		},
		{
			name:     "StartedAfterFork",
			schedule: afterFork,
			yaml: fmt.Sprintf(`
builderconfig:
  fallback-fee-recipient: '%s'
  fallback-min-bid: 9
`, feeRecipientB),
			expected: `{"builderconfig":{"fee_recipient":"0x0202020202020202020202020202020202020202","gas_limit":"200000000","epbs_builder_config":{"min_bid":"9","builder_boost_factor":100,"builders":[]},"relays":[]}}`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			setExecutionConfigDefaults()
			viper.SetConfigType("yaml")
			require.NoError(t, viper.ReadConfig(strings.NewReader(test.yaml)))

			sources, err := readExecutionConfigSources(test.schedule)
			require.NoError(t, err)

			accounts := mockaccountmanager.NewValidatingAccountsProvider()
			account := newTestAccount(t)
			accounts.AddAccount(1, account)
			chainTime := newTestChainTime(t)
			var blockRelay, builderConfig blockrelay.ExecutionConfigProvider
			if sources.blockRelay != nil {
				blockRelay, err = startExecutionConfigFetcher(ctx, "relay", majordomo, nullmetrics.New(), &jobRecorder{}, chainTime, accounts, sources.blockRelay, false)
				require.NoError(t, err)
			}
			if sources.builderConfig != nil {
				builderConfig, err = startBuilderConfig(ctx, majordomo, nullmetrics.New(), &jobRecorder{}, chainTime, accounts, sources.builderConfig)
				require.NoError(t, err)
			}

			data, err := proposerConfigsJSON(ctx, account, util.ValidatorPubkey(account), blockRelay, builderConfig)
			require.NoError(t, err)
			require.Equal(t, test.expected, string(data))
		})
	}
}
