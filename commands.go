// Copyright © 2022 - 2026 Attestant Limited.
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
	"encoding/json"
	"fmt"
	"strings"

	// #nosec G108
	_ "net/http/pprof"
	"os"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/accountmanager"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/blockrelay"
	"github.com/attestantio/vouch/services/chaintime"
	"github.com/attestantio/vouch/services/metrics"
	"github.com/attestantio/vouch/services/scheduler"
	mockscheduler "github.com/attestantio/vouch/services/scheduler/mock"
	"github.com/pkg/errors"
	"github.com/spf13/viper"
	e2types "github.com/wealdtech/go-eth2-types/v2"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
	majordomo "github.com/wealdtech/go-majordomo"
)

// proposerConfigCheck checks a proposer configuration.
func proposerConfigCheck(ctx context.Context, majordomo majordomo.Service) bool {
	if err := e2types.InitBLS(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialise BLS library: %v\n", err)
		return true
	}

	// Force disable metrics.
	viper.Set("metrics.prometheus.listen-address", "")
	// Create a bootstrap monitor to satisfy the startBasicServices signature; metrics are suppressed above.
	bootstrapMonitor, err := startMonitor(ctx, nil, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start metrics service: %v\n", err)
		return true
	}
	consensusClient, chainTime, monitor, err := startBasicServices(ctx, bootstrapMonitor)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start basic services: %v\n", err)
		return true
	}

	validatorsManager, err := startValidatorsManager(ctx, monitor, consensusClient)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start validators manager: %v\n", err)
		return true
	}
	accountManager, err := startAccountManager(ctx, monitor, consensusClient, validatorsManager, majordomo, chainTime)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start account manager: %v\n", err)
		return true
	}
	scheduler := mockscheduler.New()

	schedule := newGloasSchedule(chainTime.HardForkEpoch(ctx, "GLOAS_FORK_EPOCH"), chainTime.CurrentEpoch())
	sources, err := readExecutionConfigSources(schedule)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Invalid execution configuration settings: %v\n", err)
		return true
	}
	blockRelay, builderConfig, err := startExecutionConfigFetchers(ctx, majordomo, monitor, scheduler, chainTime, accountManager, sources)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start execution configuration: %v\n", err)
		return true
	}

	// Set up the required account and pubkey.
	var pubkey phase0.BLSPubKey
	data, err := hex.DecodeString(strings.TrimPrefix(viper.GetString("proposer-config-check"), "0x"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid public key: %v\n", err)
		return true
	}
	copy(pubkey[:], data)
	account, err := accountManager.(accountmanager.AccountsProvider).AccountByPublicKey(ctx, pubkey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Could not obtain account for public key: %v.  Please ensure the public key matches a validator managed by this Vouch instance.", err)
		return true
	}

	data, err = proposerConfigsJSON(ctx, account, pubkey, blockRelay, builderConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to obtain proposer config: %v\n", err)
		return true
	}

	fmt.Fprintf(os.Stdout, "%s\n", string(data))
	return true
}

// startExecutionConfigFetchers starts the fetcher of each source that the sources have, and gives the provider of each.
// It starts only what supplies the execution configuration, without what else the block relay does: the check needs
// only the configuration that the block relay would serve, and no block auctioneer.
func startExecutionConfigFetchers(ctx context.Context,
	majordomo majordomo.Service,
	monitor metrics.Service,
	scheduler scheduler.Service,
	chainTime chaintime.Service,
	accountManager accountmanager.Service,
	sources *executionConfigSources,
) (
	blockrelay.ExecutionConfigProvider,
	blockrelay.ExecutionConfigProvider,
	error,
) {
	var blockRelay, builderConfig blockrelay.ExecutionConfigProvider
	var err error
	if sources.blockRelay != nil {
		blockRelay, err = startExecutionConfigFetcher(ctx, "relay", majordomo, monitor, scheduler, chainTime, accountManager, sources.blockRelay, false)
		if err != nil {
			return nil, nil, err
		}
	}
	if sources.builderConfig != nil {
		builderConfig, err = startBuilderConfig(ctx, majordomo, monitor, scheduler, chainTime, accountManager, sources.builderConfig)
		if err != nil {
			return nil, nil, err
		}
	}

	return blockRelay, builderConfig, nil
}

// proposerConfigsJSON returns the proposer configuration from each source of execution configuration as JSON.
// A source that Vouch does not use, which is nil, is left out.
func proposerConfigsJSON(ctx context.Context,
	account e2wtypes.Account,
	pubkey phase0.BLSPubKey,
	blockRelay blockrelay.ExecutionConfigProvider,
	builderConfig blockrelay.ExecutionConfigProvider,
) (
	[]byte,
	error,
) {
	var configs struct {
		BlockRelay    *beaconblockproposer.ProposerConfig `json:"blockrelay,omitempty"`
		BuilderConfig *beaconblockproposer.ProposerConfig `json:"builderconfig,omitempty"`
	}

	var err error
	if blockRelay != nil {
		configs.BlockRelay, err = blockRelay.ProposerConfig(ctx, account, pubkey)
		if err != nil {
			return nil, errors.Wrap(err, "block relay")
		}
	}
	if builderConfig != nil {
		configs.BuilderConfig, err = builderConfig.ProposerConfig(ctx, account, pubkey)
		if err != nil {
			return nil, errors.Wrap(err, "builder configuration")
		}
	}

	data, err := json.Marshal(&configs)
	if err != nil {
		return nil, errors.Wrap(err, "invalid proposer config")
	}

	return data, nil
}
