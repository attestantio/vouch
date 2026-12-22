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
	"testing/synctest"
	"time"

	"github.com/attestantio/go-block-relay/services/blockauctioneer"
	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/mock"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/blockrelay"
	"github.com/attestantio/vouch/services/chaintime"
	standardchaintime "github.com/attestantio/vouch/services/chaintime/standard"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	standardproposalpreparer "github.com/attestantio/vouch/services/proposalpreparer/standard"
	"github.com/attestantio/vouch/services/scheduler"
	mockscheduler "github.com/attestantio/vouch/services/scheduler/mock"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/attestantio/vouch/testutil"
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

// TestProposalPreparerParameters shows which provider of the execution configuration a proposal preparer is given
// for what it prepares now: the block relay until the Gloas fork, and the builder configuration from it.  The tests run
// in a bubble, where the time stands still, so that the chain is at the same epoch for as long as a test takes.
func TestProposalPreparerParameters(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name          string
		blockRelay    bool
		builderConfig bool
		forkEpoch     phase0.Epoch
		// expected is the provider that is asked for the fee recipients.
		expectBuilderConfig bool
	}{
		{name: "GloasNotScheduled", blockRelay: true, forkEpoch: chaintime.FarFutureEpoch},
		{name: "ForkAhead", blockRelay: true, builderConfig: true, forkEpoch: 1000},
		{name: "ForkAtThisEpoch", blockRelay: true, builderConfig: true, forkEpoch: 500, expectBuilderConfig: true},
		{name: "ForkBehind", blockRelay: true, builderConfig: true, forkEpoch: 50, expectBuilderConfig: true},
		{name: "StartedAfterFork", builderConfig: true, forkEpoch: 50, expectBuilderConfig: true},
		{name: "ForkAtGenesis", builderConfig: true, forkEpoch: 0, expectBuilderConfig: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// A chain that is 500 epochs old.
				chainTime := newTestChainTimeAt(t, time.Now().Add(-500*32*12*time.Second))
				require.EqualValues(t, 500, chainTime.CurrentEpoch())

				config := &beaconblockproposer.ProposerConfig{FeeRecipient: addressOf(0x01)}
				blockRelay := &stubProvider{config: config}
				builderConfig := &stubProvider{config: config}
				providers := &executionConfigProviders{gloasForkEpoch: test.forkEpoch}
				if test.blockRelay {
					providers.blockRelay = blockRelay
				}
				if test.builderConfig {
					providers.builderConfig = builderConfig
				}

				accounts := mockaccountmanager.NewValidatingAccountsProvider()
				accounts.AddAccount(1, newTestAccount(t))
				preparer, err := standardproposalpreparer.New(ctx, append([]standardproposalpreparer.Parameter{
					standardproposalpreparer.WithLogLevel(zerolog.Disabled),
					standardproposalpreparer.WithMonitor(nullmetrics.New()),
					standardproposalpreparer.WithChainTimeService(chainTime),
					standardproposalpreparer.WithValidatingAccountsProvider(accounts),
					standardproposalpreparer.WithProposalPreparationsSubmitters([]eth2client.ProposalPreparationsSubmitter{mock.NewProposalPreparationsSubmitter()}),
				}, providers.proposalPreparerParameters()...)...)
				require.NoError(t, err)

				require.NoError(t, preparer.UpdatePreparations(ctx))

				require.Equal(t, test.expectBuilderConfig, builderConfig.account != nil, "builder configuration asked")
				require.Equal(t, !test.expectBuilderConfig, blockRelay.account != nil, "block relay asked")
			})
		})
	}
}

// stubAuctioneer is a block auctioneer that does nothing.
type stubAuctioneer struct {
	blockauctioneer.BlockAuctioneer
}

// TestStartExecutionConfig shows what starts, and what Vouch is given, for each position of the Gloas fork.
func TestStartExecutionConfig(t *testing.T) {
	blockRelay := &stubProvider{}
	builderConfig := &stubProvider{}
	auctioneer := &stubAuctioneer{}
	errBlockRelay := errors.New("block relay failed")
	errBuilderConfig := errors.New("builder configuration failed")
	sources := &executionConfigSources{blockRelay: blockRelaySource, builderConfig: inheritedBuilderConfigSource}

	tests := []struct {
		name     string
		schedule gloasSchedule
		sources  *executionConfigSources
		// blockRelayErr and builderConfigErr are the errors with which the starters fail.
		blockRelayErr    error
		builderConfigErr error
		// started are the sources that the starters are given, in the order in which they are called.
		started []*executionConfigSource
		err     error
		// The providers that Vouch is given.
		hasBlockRelay    bool
		hasBuilderConfig bool
		hasAuctioneer    bool
	}{
		{
			name:     "BeforeFork",
			schedule: beforeFork,
			sources:  sources,
			started:  []*executionConfigSource{blockRelaySource, inheritedBuilderConfigSource},
			// Both start, and the block relay is the auctioneer.
			hasBlockRelay:    true,
			hasBuilderConfig: true,
			hasAuctioneer:    true,
		},
		{
			name:          "GloasNotScheduled",
			schedule:      notScheduled,
			sources:       &executionConfigSources{blockRelay: blockRelaySource},
			started:       []*executionConfigSource{blockRelaySource},
			hasBlockRelay: true,
			hasAuctioneer: true,
		},
		{
			name:             "StartedAfterFork",
			schedule:         afterFork,
			sources:          &executionConfigSources{builderConfig: inheritedBuilderConfigSource},
			started:          []*executionConfigSource{inheritedBuilderConfigSource},
			hasBuilderConfig: true,
		},
		{
			name:          "BlockRelayFails",
			schedule:      beforeFork,
			sources:       sources,
			blockRelayErr: errBlockRelay,
			started:       []*executionConfigSource{blockRelaySource},
			err:           errBlockRelay,
		},
		{
			name:             "BuilderConfigFails",
			schedule:         beforeFork,
			sources:          sources,
			builderConfigErr: errBuilderConfig,
			started:          []*executionConfigSource{blockRelaySource, inheritedBuilderConfigSource},
			err:              errBuilderConfig,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var started []*executionConfigSource
			providers, gotAuctioneer, err := startExecutionConfig(test.sources, test.schedule.forkEpoch,
				func(source *executionConfigSource) (blockrelay.ExecutionConfigProvider, blockauctioneer.BlockAuctioneer, error) {
					started = append(started, source)
					if test.blockRelayErr != nil {
						return nil, nil, test.blockRelayErr
					}
					return blockRelay, auctioneer, nil
				},
				func(source *executionConfigSource) (blockrelay.ExecutionConfigProvider, error) {
					started = append(started, source)
					if test.builderConfigErr != nil {
						return nil, test.builderConfigErr
					}

					return builderConfig, nil
				},
			)

			require.Equal(t, test.started, started)
			if test.err != nil {
				require.ErrorIs(t, err, test.err)
				require.Nil(t, providers)
				require.True(t, gotAuctioneer == nil, "auctioneer given with an error")

				return
			}
			require.NoError(t, err)
			require.Equal(t, test.schedule.forkEpoch, providers.gloasForkEpoch)
			// The providers are compared as interfaces, so that a nil pointer in one is not mistaken for none.
			require.Equal(t, test.hasBlockRelay, providers.blockRelay != nil, "block relay")
			require.Equal(t, test.hasBuilderConfig, providers.builderConfig != nil, "builder configuration")
			require.Equal(t, test.hasAuctioneer, gotAuctioneer != nil, "auctioneer")
			if test.hasBlockRelay {
				require.Same(t, blockRelay, providers.blockRelay)
			}
			if test.hasBuilderConfig {
				require.Same(t, builderConfig, providers.builderConfig)
			}
		})
	}
}

// fetchRecorder is a majordomo that answers every request for the execution configuration with the same one, and
// keeps the keys that were asked for.
type fetchRecorder struct {
	mutex  sync.Mutex
	keys   []string
	config string
	// delay is how long a request takes.  It moves the time on, so a test that sets it runs in a synctest bubble.
	delay time.Duration
	// times are when the requests were made, and deadlines are their deadlines, in the order of keys.  A request
	// without a deadline has the zero time.
	times     []time.Time
	deadlines []time.Time
}

func (m *fetchRecorder) Fetch(ctx context.Context, key string) ([]byte, error) {
	deadline, _ := ctx.Deadline()
	m.mutex.Lock()
	m.keys = append(m.keys, key)
	m.times = append(m.times, time.Now())
	m.deadlines = append(m.deadlines, deadline)
	m.mutex.Unlock()

	time.Sleep(m.delay)

	return []byte(m.config), nil
}

// jobRecorder is a scheduler that keeps the classes and names of the periodic jobs that it is given, or returns err if
// it is set.
type jobRecorder struct {
	scheduler.Service
	err     error
	classes []string
	names   []string
}

func (s *jobRecorder) SchedulePeriodicJob(_ context.Context, class string, name string, _ scheduler.RuntimeFunc, _ scheduler.JobFunc) error {
	if s.err != nil {
		return s.err
	}
	s.classes = append(s.classes, class)
	s.names = append(s.names, name)

	return nil
}

func newTestChainTime(t *testing.T) *standardchaintime.Service {
	t.Helper()

	return newTestChainTimeAt(t, time.Now())
}

// newTestChainTimeAt returns a chain time for a chain that has the given genesis time.
func newTestChainTimeAt(t *testing.T, genesis time.Time) *standardchaintime.Service {
	t.Helper()

	chainTime, err := standardchaintime.New(context.Background(),
		standardchaintime.WithLogLevel(zerolog.Disabled),
		standardchaintime.WithGenesisProvider(mock.NewGenesisProvider(genesis)),
		standardchaintime.WithSpecProvider(mock.NewSpecProvider()),
	)
	require.NoError(t, err)

	return chainTime
}

// TestStartExecutionConfigFetcher shows that a fetcher starts with everything that its source holds, and that the
// requests of its first fetch share the one deadline that the timeout of the source gives the fetch.
func TestStartExecutionConfigFetcher(t *testing.T) {
	const requestDuration = time.Second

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

	tests := []struct {
		name  string
		start func(*testing.T, context.Context, *fetchRecorder, *jobRecorder, *executionConfigSource) (blockrelay.ExecutionConfigProvider, error)
		// fetcher is the name of the fetcher, which its log lines carry.
		fetcher string
		// service is the service that the log lines of the fetcher name.
		service string
		// job is the name of the scheduler job, which is also its class.
		job   string
		warns bool
		// timeout is the timeout of the source, which limits each request that the fetcher makes.
		timeout time.Duration
	}{
		{
			name: "BuilderConfig",
			start: func(t *testing.T, ctx context.Context, majordomo *fetchRecorder, scheduler *jobRecorder, source *executionConfigSource) (blockrelay.ExecutionConfigProvider, error) {
				return startBuilderConfig(ctx, majordomo, nullmetrics.New(), scheduler, newTestChainTime(t), mockaccountmanager.NewValidatingAccountsProvider(), source)
			},
			fetcher: "builderconfig",
			service: "executionconfig",
			job:     "Fetch builderconfig execution configuration",
			warns:   true,
			timeout: 7 * time.Second,
		},
		{
			// The fetcher of the block relay is labelled as the block relay labels its own.
			name: "RelayWithoutWarning",
			start: func(t *testing.T, ctx context.Context, majordomo *fetchRecorder, scheduler *jobRecorder, source *executionConfigSource) (blockrelay.ExecutionConfigProvider, error) {
				return startRelayConfig(ctx, majordomo, nullmetrics.New(), scheduler, newTestChainTime(t), mockaccountmanager.NewValidatingAccountsProvider(), source)
			},
			fetcher: "blockrelay",
			service: "blockrelay",
			job:     "Fetch execution configuration",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			testutil.IsolateViper(t)
			// The fetcher of builderconfig takes the log level of the module that has its name, and that of the block relay
			// the log level of blockrelay.
			viper.Set("builderconfig.log-level", "trace")
			viper.Set("blockrelay.log-level", "trace")

			// The time stands still in a bubble until every goroutine waits, so each request that takes a second moves it
			// on by that, and the deadlines can be told exactly.
			synctest.Test(t, func(t *testing.T) {
				capture := logger.NewLogCapture()
				majordomo := &fetchRecorder{config: config, delay: requestDuration}
				jobs := &jobRecorder{}

				started := time.Now()
				provider, err := test.start(t, ctx, majordomo, jobs, withTimeout(source, test.timeout))
				require.NoError(t, err)

				// The locations, in the order in which they are needed to fetch from a server that asks for a client
				// certificate.
				require.Equal(t, []string{
					"file:///certs/client.crt",
					"file:///certs/client.key",
					"file:///certs/ca.crt",
					"https://config.example/proposers",
				}, majordomo.keys)
				// The requests are made a second apart.  Each is limited by the timeout of the source, from the start of the
				// fetch and not from its own, or by nothing if the source has none.
				for i, deadline := range majordomo.deadlines {
					require.Equal(t, started.Add(time.Duration(i)*requestDuration), majordomo.times[i], "time of the request for %s", majordomo.keys[i])
					if test.timeout == 0 {
						require.True(t, deadline.IsZero(), "request for %s has a deadline", majordomo.keys[i])
					} else {
						require.Equal(t, started.Add(test.timeout), deadline, "deadline of the request for %s", majordomo.keys[i])
					}
				}
				require.Equal(t, []string{test.job}, jobs.names)
				require.Equal(t, []string{test.job}, jobs.classes)
				require.True(t, capture.HasLog(map[string]any{"service": test.service, "impl": "standard", "name": test.fetcher, "message": "Obtained configuration"}), "log lines of the fetcher")
				require.Equal(t, test.warns, capture.HasLog(map[string]any{"message": minValueWarning}))

				// What the configuration does not say comes from the fallbacks.
				proposerConfig, err := provider.ProposerConfig(ctx, newTestAccount(t), phase0.BLSPubKey{})
				require.NoError(t, err)
				require.Equal(t, source.fallbacks.FeeRecipient, proposerConfig.FeeRecipient)
				require.Equal(t, source.fallbacks.GasLimit, proposerConfig.GasLimit)
				require.Equal(t, phase0.Gwei(7), proposerConfig.EPBSBuilderConfig.MinBid)
				require.Equal(t, uint64(95), proposerConfig.EPBSBuilderConfig.BuilderBoostFactor)
			})
		})
	}
}

// TestBuilderConfigTimeoutSetting shows what the setting of the timeout makes of the requests of the first fetch of the
// builder configuration.  Without it they have no deadline, whatever the timeout that applies to everything is, and
// with it they have the deadline of the fetch.
func TestBuilderConfigTimeoutSetting(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		// deadline is how long after the start of the fetch its requests have to be done, if they have to be.
		deadline time.Duration
	}{
		{name: "NotSet", yaml: "timeout: '2s'\n"},
		{name: "Set", yaml: "builderconfig:\n  timeout: '8s'\n", deadline: 8 * time.Second},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			testutil.IsolateViper(t)
			setExecutionConfigDefaults()
			viper.SetConfigType("yaml")
			require.NoError(t, viper.ReadConfig(strings.NewReader(blockRelayYAML+test.yaml)))
			sources, err := readExecutionConfigSources(beforeFork)
			require.NoError(t, err)
			viper.Set("builderconfig.log-level", "none")

			synctest.Test(t, func(t *testing.T) {
				majordomo := &fetchRecorder{config: `{"version":2}`}

				started := time.Now()
				_, err := startBuilderConfig(context.Background(),
					majordomo,
					nullmetrics.New(),
					mockscheduler.New(),
					newTestChainTime(t),
					mockaccountmanager.NewValidatingAccountsProvider(),
					sources.builderConfig)
				require.NoError(t, err)

				// The certificate, key and CA certificate, and the configuration.
				require.Len(t, majordomo.deadlines, 4, "requests of the fetch")
				for i, deadline := range majordomo.deadlines {
					if test.deadline == 0 {
						require.True(t, deadline.IsZero(), "request for %s has a deadline", majordomo.keys[i])
					} else {
						require.Equal(t, started.Add(test.deadline), deadline, "deadline of the request for %s", majordomo.keys[i])
					}
				}
			})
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

// TestStartRelayConfigLogLevel shows that the fetcher that the check of a proposer configuration starts for the block
// relay takes its log level from blockrelay.log-level, as the fetch of the running block relay does, and not from
// relay.log-level, which only names the fetcher.
func TestStartRelayConfigLogLevel(t *testing.T) {
	tests := []struct {
		name            string
		blockRelayLevel string
		relayLevel      string
		// logged is true if the fetcher logs at trace level.
		logged bool
	}{
		{name: "BlockRelayAtTrace", blockRelayLevel: "trace", relayLevel: "error", logged: true},
		{name: "RelayAtTrace", blockRelayLevel: "error", relayLevel: "trace"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			testutil.IsolateViper(t)
			viper.Set("blockrelay.log-level", test.blockRelayLevel)
			viper.Set("relay.log-level", test.relayLevel)
			capture := logger.NewLogCapture()

			_, err := startRelayConfig(context.Background(),
				&fetchRecorder{config: `{"version":2}`},
				nullmetrics.New(),
				mockscheduler.New(),
				newTestChainTime(t),
				mockaccountmanager.NewValidatingAccountsProvider(),
				&executionConfigSource{
					configURL: "https://config.example/proposers",
					fallbacks: beaconblockproposer.Fallbacks{FeeRecipient: bellatrix.ExecutionAddress{0x04}, GasLimit: 1},
				})
			require.NoError(t, err)

			require.Equal(t, test.logged, capture.HasLog(map[string]any{"service": "blockrelay", "name": "blockrelay", "message": "Obtained configuration"}))
		})
	}
}

// minValueWarning is the warning for a configuration that has a min_value, which Gloas ignores.
const minValueWarning = "Execution configuration min_value is ignored for Gloas proposals; set epbs_builder_config.min_bid instead"

// TestStartExecutionConfigFetchersWarning shows that of the fetchers for the check of a proposer configuration only the
// builder configuration warns of a min_value, which the block relay still uses.
func TestStartExecutionConfigFetchersWarning(t *testing.T) {
	testutil.IsolateViper(t)
	viper.Set("builderconfig.log-level", "trace")
	viper.Set("blockrelay.log-level", "trace")
	capture := logger.NewLogCapture()

	source := &executionConfigSource{
		configURL: "https://config.example/proposers",
		fallbacks: beaconblockproposer.Fallbacks{FeeRecipient: bellatrix.ExecutionAddress{0x04}, GasLimit: 1},
	}
	_, _, err := startExecutionConfigFetchers(context.Background(),
		&fetchRecorder{config: `{"version":2,"min_value":"0.1"}`},
		nullmetrics.New(),
		&jobRecorder{},
		newTestChainTime(t),
		mockaccountmanager.NewValidatingAccountsProvider(),
		&executionConfigSources{blockRelay: source, builderConfig: source})
	require.NoError(t, err)

	// There is one warning, and it is the builder configuration's: the block relay does not warn, and neither does the
	// builder configuration twice.
	var warnings []map[string]any
	for _, entry := range capture.Entries() {
		if entry["message"] == minValueWarning {
			warnings = append(warnings, entry)
		}
	}
	require.Len(t, warnings, 1, "warnings of min_value")
	// It is a warning, and the fetcher of the builder configuration gives it.
	require.True(t, capture.HasLog(map[string]any{"message": minValueWarning, "level": "warn", "service": "executionconfig", "name": "builderconfig"}), "%v", warnings)
}

// TestStartExecutionConfigFetchersLabels shows that the fetchers for the check of a proposer configuration are labelled
// as they are when Vouch runs: the block relay as it labels its own fetch, and the builder configuration as a service
// of its own, each with a job that the scheduler counts apart from the other.
func TestStartExecutionConfigFetchersLabels(t *testing.T) {
	testutil.IsolateViper(t)
	viper.Set("builderconfig.log-level", "trace")
	viper.Set("blockrelay.log-level", "trace")
	capture := logger.NewLogCapture()

	source := &executionConfigSource{
		configURL: "https://config.example/proposers",
		fallbacks: beaconblockproposer.Fallbacks{FeeRecipient: bellatrix.ExecutionAddress{0x04}, GasLimit: 1},
	}
	jobs := &jobRecorder{}
	_, _, err := startExecutionConfigFetchers(context.Background(),
		&fetchRecorder{config: `{"version":2}`},
		nullmetrics.New(),
		jobs,
		newTestChainTime(t),
		mockaccountmanager.NewValidatingAccountsProvider(),
		&executionConfigSources{blockRelay: source, builderConfig: source})
	require.NoError(t, err)

	require.Equal(t, []string{"Fetch execution configuration", "Fetch builderconfig execution configuration"}, jobs.names)
	require.Equal(t, jobs.names, jobs.classes)
	require.True(t, capture.HasLog(map[string]any{"service": "blockrelay", "impl": "standard", "name": "blockrelay", "message": "Obtained configuration"}), "log lines of the block relay")
	require.True(t, capture.HasLog(map[string]any{"service": "executionconfig", "impl": "standard", "name": "builderconfig", "message": "Obtained configuration"}), "log lines of the builder configuration")
}

// TestStartExecutionConfigFetchersFailure shows that the fetchers for the check of a proposer configuration say which
// of them cannot start.
func TestStartExecutionConfigFetchersFailure(t *testing.T) {
	// Without a fee recipient a fetcher has no fallback.
	withoutFallback := &executionConfigSource{fallbacks: beaconblockproposer.Fallbacks{GasLimit: 1}}

	tests := []struct {
		name    string
		sources *executionConfigSources
		err     string
	}{
		{
			name:    "BlockRelay",
			sources: &executionConfigSources{blockRelay: withoutFallback},
			err:     "failed to start blockrelay execution configuration: problem with parameters: no fallback fee recipient specified",
		},
		{
			name:    "BuilderConfig",
			sources: &executionConfigSources{blockRelay: blockRelaySource, builderConfig: withoutFallback},
			err:     "failed to start builderconfig execution configuration: problem with parameters: no fallback fee recipient specified",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			blockRelay, builderConfig, err := startExecutionConfigFetchers(context.Background(),
				&fetchRecorder{config: `{"version":2}`},
				nullmetrics.New(),
				&jobRecorder{},
				newTestChainTime(t),
				mockaccountmanager.NewValidatingAccountsProvider(),
				test.sources)
			require.EqualError(t, err, test.err)
			// A provider that did start is not given, as the check cannot go on without the other.
			require.Nil(t, blockRelay)
			require.Nil(t, builderConfig)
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
			testutil.IsolateViper(t)
			setExecutionConfigDefaults()
			viper.SetConfigType("yaml")
			require.NoError(t, viper.ReadConfig(strings.NewReader(test.yaml)))

			sources, err := readExecutionConfigSources(test.schedule)
			require.NoError(t, err)

			accounts := mockaccountmanager.NewValidatingAccountsProvider()
			account := newTestAccount(t)
			accounts.AddAccount(1, account)
			blockRelay, builderConfig, err := startExecutionConfigFetchers(ctx, majordomo, nullmetrics.New(), &jobRecorder{}, newTestChainTime(t), accounts, sources)
			require.NoError(t, err)

			data, err := proposerConfigsJSON(ctx, account, util.ValidatorPubkey(account), blockRelay, builderConfig)
			require.NoError(t, err)
			require.Equal(t, test.expected, string(data))
		})
	}
}
