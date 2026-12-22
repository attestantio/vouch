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
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/attestantio/go-block-relay/services/blockauctioneer"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/accountmanager"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/blockrelay"
	"github.com/attestantio/vouch/services/chaintime"
	standardexecutionconfig "github.com/attestantio/vouch/services/executionconfig/standard"
	"github.com/attestantio/vouch/services/metrics"
	standardproposalpreparer "github.com/attestantio/vouch/services/proposalpreparer/standard"
	"github.com/attestantio/vouch/services/scheduler"
	"github.com/attestantio/vouch/util"
	"github.com/spf13/viper"
	majordomo "github.com/wealdtech/go-majordomo"
)

// gloasSchedule is where the Gloas fork lies relative to the start of Vouch.
type gloasSchedule struct {
	forkEpoch phase0.Epoch
	// scheduled is true if the chain has an epoch for the fork.
	scheduled bool
	// started is true if Vouch starts at or after the fork epoch.
	started bool
}

// newGloasSchedule returns the schedule for a fork epoch, as reported by the chain, and the epoch at which Vouch starts.
func newGloasSchedule(forkEpoch phase0.Epoch, currentEpoch phase0.Epoch) gloasSchedule {
	return gloasSchedule{
		forkEpoch: forkEpoch,
		scheduled: forkEpoch != chaintime.FarFutureEpoch,
		started:   currentEpoch >= forkEpoch,
	}
}

// executionConfigSource is how one fetcher of the execution configuration is set up.
type executionConfigSource struct {
	configURL     string
	clientCertURL string
	clientKeyURL  string
	caCertURL     string
	fallbacks     beaconblockproposer.Fallbacks
	// timeout is the deadline of a fetch.  If it is zero there is no deadline.  It bounds the requests that
	// majordomo makes with the context of the request, which standardexecutionconfig.WithTimeout says more of.
	timeout time.Duration
}

// executionConfigSources are the sources that Vouch uses.
type executionConfigSources struct {
	// blockRelay supplies the execution configuration until the Gloas fork.  It is nil if Vouch starts at or after the fork.
	blockRelay *executionConfigSource
	// builderConfig supplies the execution configuration from the Gloas fork.  It is nil if the fork is not scheduled.
	builderConfig *executionConfigSource
}

// setExecutionConfigDefaults sets the defaults for the settings that fall back on nothing else.
// The settings that fall back on blockrelay, such as builderconfig.config.url, have no default: viper counts
// a default as a value, which would stop them from falling back.  Nor has builderconfig.timeout, which is read as a
// setting only if it is set.
func setExecutionConfigDefaults() {
	viper.SetDefault("blockrelay.fallback-gas-limit", uint64(60000000))
	viper.SetDefault("builderconfig.fallback-min-bid", uint64(0))
	viper.SetDefault("builderconfig.fallback-builder-boost-factor", beaconblockproposer.DefaultBuilderBoostFactor)
	viper.SetDefault("builderconfig.fallback-gas-limit", uint64(200000000))
}

// readExecutionConfigSources reads and checks the settings of the sources that the schedule calls for.
// The numbers and the config keys of builderconfig are checked whatever the schedule, so that a mistake in them
// stops Vouch now, rather than when the fork is scheduled.
func readExecutionConfigSources(schedule gloasSchedule) (*executionConfigSources, error) {
	sources := &executionConfigSources{}

	if !schedule.started {
		blockRelay, err := readBlockRelaySource()
		if err != nil {
			return nil, err
		}
		sources.blockRelay = blockRelay
	}

	builderConfig, err := readBuilderConfigSource(schedule.scheduled)
	if err != nil {
		return nil, err
	}
	if schedule.scheduled {
		sources.builderConfig = builderConfig
	}

	return sources, nil
}

func readBlockRelaySource() (*executionConfigSource, error) {
	feeRecipient, err := feeRecipientSetting("blockrelay.fallback-fee-recipient")
	if err != nil {
		return nil, err
	}
	gasLimit, err := uint64Setting("blockrelay.fallback-gas-limit")
	if err != nil {
		return nil, err
	}

	return &executionConfigSource{
		configURL:     viper.GetString("blockrelay.config.url"),
		clientCertURL: viper.GetString("blockrelay.config.client-cert"),
		clientKeyURL:  viper.GetString("blockrelay.config.client-key"),
		caCertURL:     viper.GetString("blockrelay.config.ca-cert"),
		fallbacks: beaconblockproposer.Fallbacks{
			FeeRecipient: feeRecipient,
			GasLimit:     gasLimit,
			// The ePBS fallbacks apply from Gloas, which the block relay does not serve.
			BuilderBoostFactor: beaconblockproposer.DefaultBuilderBoostFactor,
		},
	}, nil
}

// readBuilderConfigSource reads the settings of builderconfig.  The fallback fee recipient is only needed, and so
// only checked, if feeRecipientNeeded is true.
func readBuilderConfigSource(feeRecipientNeeded bool) (*executionConfigSource, error) {
	minBid, err := uint64Setting("builderconfig.fallback-min-bid")
	if err != nil {
		return nil, err
	}
	boostFactor, err := uint64Setting("builderconfig.fallback-builder-boost-factor")
	if err != nil {
		return nil, err
	}
	gasLimit, err := uint64Setting("builderconfig.fallback-gas-limit")
	if err != nil {
		return nil, err
	}
	source, err := builderConfigLocations()
	if err != nil {
		return nil, err
	}
	timeout, err := builderConfigTimeout()
	if err != nil {
		return nil, err
	}

	var feeRecipient bellatrix.ExecutionAddress
	if feeRecipientNeeded {
		feeRecipient, err = feeRecipientSetting(builderConfigKey("fallback-fee-recipient"))
		if err != nil {
			return nil, err
		}
	}

	source.fallbacks = beaconblockproposer.Fallbacks{
		FeeRecipient:       feeRecipient,
		GasLimit:           gasLimit,
		MinBid:             phase0.Gwei(minBid),
		BuilderBoostFactor: boostFactor,
	}
	source.timeout = timeout

	return source, nil
}

// builderConfigTimeout returns the deadline of a fetch of the builder configuration.  Without the setting
// there is no limit, as there is none for the fetch of the block relay, and the timeout that applies to everything is
// not used.  A setting must be a positive duration with a unit, such as 5s: viper would read a number without a unit as
// nanoseconds, and a duration that it cannot parse as 0, so the setting is parsed here and not by viper.
func builderConfigTimeout() (time.Duration, error) {
	const key = "builderconfig.timeout"

	if !viper.IsSet(key) {
		return 0, nil
	}

	value := viper.GetString(key)
	timeout, err := time.ParseDuration(value)
	if err != nil || timeout <= 0 {
		return 0, fmt.Errorf("%s: invalid value %s; must be a positive duration with a unit, such as 5s", key, value)
	}

	return timeout, nil
}

// builderConfigKey returns the key that a builderconfig setting is read from.  A setting that builderconfig does not
// set is the setting of blockrelay.  A value that is set but empty is still a value.
func builderConfigKey(setting string) string {
	if viper.IsSet("builderconfig."+setting) || !viper.IsSet("blockrelay."+setting) {
		return "builderconfig." + setting
	}

	return "blockrelay." + setting
}

// builderConfigLocations returns a source with the locations of the builder configuration and of the certificates that
// fetch it.  They come as a block, so that a fetch never mixes a server or certificate of builderconfig with one of
// blockrelay: all from builderconfig if it sets any of them, and all from blockrelay if it sets none.
func builderConfigLocations() (*executionConfigSource, error) {
	section := "blockrelay"
	for _, setting := range []string{"url", "client-cert", "client-key", "ca-cert"} {
		if viper.IsSet("builderconfig.config." + setting) {
			section = "builderconfig"
		}
	}

	switch {
	case viper.IsSet("builderconfig.config.client-cert") != viper.IsSet("builderconfig.config.client-key"):
		return nil, errors.New("builderconfig.config.client-cert and builderconfig.config.client-key must be set together")
	case section == "builderconfig" && !viper.IsSet("builderconfig.config.url"):
		return nil, errors.New("builderconfig.config.url must be set if another builderconfig.config setting is")
	}

	return &executionConfigSource{
		configURL:     viper.GetString(section + ".config.url"),
		clientCertURL: viper.GetString(section + ".config.client-cert"),
		clientKeyURL:  viper.GetString(section + ".config.client-key"),
		caCertURL:     viper.GetString(section + ".config.ca-cert"),
	}, nil
}

// feeRecipientSetting returns the named setting as a fee recipient, which cannot be missing or zero.
func feeRecipientSetting(key string) (bellatrix.ExecutionAddress, error) {
	data, err := hex.DecodeString(strings.TrimPrefix(viper.GetString(key), "0x"))
	if err != nil {
		return bellatrix.ExecutionAddress{}, fmt.Errorf("%s: invalid fallback fee recipient", key)
	}
	if len(data) == 0 {
		return bellatrix.ExecutionAddress{}, fmt.Errorf("%s: no fallback fee recipient supplied", key)
	}
	var feeRecipient bellatrix.ExecutionAddress
	if len(data) != len(feeRecipient) {
		return bellatrix.ExecutionAddress{}, fmt.Errorf("%s: incorrect length for fallback fee recipient", key)
	}
	copy(feeRecipient[:], data)
	if feeRecipient.IsZero() {
		return bellatrix.ExecutionAddress{}, fmt.Errorf("%s: fee recipient supplied is zero", key)
	}

	return feeRecipient, nil
}

// executionConfigProviders are the providers of the execution configuration that Vouch started.
type executionConfigProviders struct {
	// blockRelay is nil if Vouch started at or after the Gloas fork.
	blockRelay blockrelay.ExecutionConfigProvider
	// builderConfig is nil if Gloas is not scheduled.
	builderConfig  blockrelay.ExecutionConfigProvider
	gloasForkEpoch phase0.Epoch
}

// gloas returns the provider for Gloas.  If Gloas is not scheduled it is the block relay, which is only there to
// satisfy services that cannot be without one.
func (p *executionConfigProviders) gloas() blockrelay.ExecutionConfigProvider {
	if p.builderConfig != nil {
		return p.builderConfig
	}

	return p.blockRelay
}

// beforeGloas returns the provider for the time before Gloas.  If Vouch started at or after the fork, which leaves no
// such time, it is the builder configuration, which is only there to satisfy services that cannot be without one.
func (p *executionConfigProviders) beforeGloas() blockrelay.ExecutionConfigProvider {
	if p.blockRelay != nil {
		return p.blockRelay
	}

	return p.builderConfig
}

// proposalPreparerParameters are the parameters of the proposal preparer that say where it takes the execution
// configuration from: the block relay until the Gloas fork, and the builder configuration from it.
func (p *executionConfigProviders) proposalPreparerParameters() []standardproposalpreparer.Parameter {
	parameters := []standardproposalpreparer.Parameter{
		standardproposalpreparer.WithExecutionConfigProvider(p.beforeGloas()),
	}
	if p.builderConfig != nil {
		parameters = append(parameters,
			standardproposalpreparer.WithGloasExecutionConfigProvider(p.builderConfig),
			standardproposalpreparer.WithGloasForkEpoch(p.gloasForkEpoch),
		)
	}

	return parameters
}

// startExecutionConfig starts what supplies the execution configuration, as far as the sources call for: the block
// relay, which also gives the block auctioneer if it has one, and the builder configuration.
func startExecutionConfig(sources *executionConfigSources,
	gloasForkEpoch phase0.Epoch,
	startRelay func(*executionConfigSource) (blockrelay.ExecutionConfigProvider, blockauctioneer.BlockAuctioneer, error),
	startBuilder func(*executionConfigSource) (blockrelay.ExecutionConfigProvider, error),
) (
	*executionConfigProviders,
	blockauctioneer.BlockAuctioneer,
	error,
) {
	providers := &executionConfigProviders{gloasForkEpoch: gloasForkEpoch}
	var auctioneer blockauctioneer.BlockAuctioneer
	var err error
	if sources.blockRelay != nil {
		providers.blockRelay, auctioneer, err = startRelay(sources.blockRelay)
		if err != nil {
			return nil, nil, err
		}
	}
	if sources.builderConfig != nil {
		providers.builderConfig, err = startBuilder(sources.builderConfig)
		if err != nil {
			return nil, nil, err
		}
	}

	return providers, auctioneer, nil
}

// startRelayConfig starts the fetcher of the execution configuration that applies before Gloas.  It has the log
// lines, the log level and the scheduler job that the fetch of the block relay has when Vouch runs.
func startRelayConfig(ctx context.Context,
	majordomo majordomo.Service,
	monitor metrics.Service,
	scheduler scheduler.Service,
	chainTime chaintime.Service,
	accountManager accountmanager.Service,
	source *executionConfigSource,
) (
	blockrelay.ExecutionConfigProvider,
	error,
) {
	return startExecutionConfigFetcher(ctx, "blockrelay", majordomo, monitor, scheduler, chainTime, accountManager, source, false,
		standardexecutionconfig.WithLogLevel(util.LogLevel("blockrelay")),
		standardexecutionconfig.WithLogService("blockrelay"),
		standardexecutionconfig.WithJobName("Fetch execution configuration"),
	)
}

// startBuilderConfig starts the fetcher of the execution configuration that applies from Gloas.
func startBuilderConfig(ctx context.Context,
	majordomo majordomo.Service,
	monitor metrics.Service,
	scheduler scheduler.Service,
	chainTime chaintime.Service,
	accountManager accountmanager.Service,
	source *executionConfigSource,
) (
	blockrelay.ExecutionConfigProvider,
	error,
) {
	return startExecutionConfigFetcher(ctx, "builderconfig", majordomo, monitor, scheduler, chainTime, accountManager, source, true)
}

// startExecutionConfigFetcher starts a fetcher of the execution configuration of a source.  The name of the fetcher
// is also the module of which it takes its log level, unless the further parameters, which go to the fetcher service,
// set another.  A fetcher that warns of min_value is one for Gloas, which ignores it.
func startExecutionConfigFetcher(ctx context.Context,
	name string,
	majordomo majordomo.Service,
	monitor metrics.Service,
	scheduler scheduler.Service,
	chainTime chaintime.Service,
	accountManager accountmanager.Service,
	source *executionConfigSource,
	warnMinValue bool,
	params ...standardexecutionconfig.Parameter,
) (
	blockrelay.ExecutionConfigProvider,
	error,
) {
	provider, err := standardexecutionconfig.New(ctx, append([]standardexecutionconfig.Parameter{
		standardexecutionconfig.WithLogLevel(util.LogLevel(name)),
		standardexecutionconfig.WithName(name),
		standardexecutionconfig.WithMonitor(monitor),
		standardexecutionconfig.WithMajordomo(majordomo),
		standardexecutionconfig.WithScheduler(scheduler),
		standardexecutionconfig.WithChainTime(chainTime),
		standardexecutionconfig.WithValidatingAccountsProvider(accountManager.(accountmanager.ValidatingAccountsProvider)),
		standardexecutionconfig.WithConfigURL(source.configURL),
		standardexecutionconfig.WithClientCertURL(source.clientCertURL),
		standardexecutionconfig.WithClientKeyURL(source.clientKeyURL),
		standardexecutionconfig.WithCACertURL(source.caCertURL),
		standardexecutionconfig.WithFallbacks(source.fallbacks),
		standardexecutionconfig.WithTimeout(source.timeout),
		standardexecutionconfig.WithMinValueWarning(warnMinValue),
	}, params...)...)
	if err != nil {
		return nil, fmt.Errorf("failed to start %s execution configuration: %w", name, err)
	}

	return provider, nil
}
