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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/chaintime"
	"github.com/attestantio/vouch/testutil"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestNewGloasSchedule(t *testing.T) {
	tests := []struct {
		name         string
		forkEpoch    phase0.Epoch
		currentEpoch phase0.Epoch
		scheduled    bool
		started      bool
	}{
		{name: "NotScheduled", forkEpoch: chaintime.FarFutureEpoch, currentEpoch: 100},
		{name: "NotScheduledAtGenesis", forkEpoch: chaintime.FarFutureEpoch, currentEpoch: 0},
		{name: "ForkTwoEpochsAhead", forkEpoch: 102, currentEpoch: 100, scheduled: true},
		{name: "ForkNextEpoch", forkEpoch: 101, currentEpoch: 100, scheduled: true},
		{name: "ForkThisEpoch", forkEpoch: 100, currentEpoch: 100, scheduled: true, started: true},
		{name: "ForkLastEpoch", forkEpoch: 99, currentEpoch: 100, scheduled: true, started: true},
		{name: "ForkAtGenesis", forkEpoch: 0, currentEpoch: 0, scheduled: true, started: true},
		{name: "ForkAtGenesisLater", forkEpoch: 0, currentEpoch: 7, scheduled: true, started: true},
		{name: "ForkInFirstEpoch", forkEpoch: 1, currentEpoch: 0, scheduled: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t,
				gloasSchedule{forkEpoch: test.forkEpoch, scheduled: test.scheduled, started: test.started},
				newGloasSchedule(test.forkEpoch, test.currentEpoch))
		})
	}
}

const (
	feeRecipientA = "0x0101010101010101010101010101010101010101"
	feeRecipientB = "0x0202020202020202020202020202020202020202"
	zeroAddress   = "0x0000000000000000000000000000000000000000"
)

// addressOf returns an address of which every byte is the given one.
func addressOf(b byte) bellatrix.ExecutionAddress {
	var address bellatrix.ExecutionAddress
	for i := range address {
		address[i] = b
	}

	return address
}

// blockRelayYAML is a configuration that has only the blockrelay section, as one that predates the builderconfig
// section does.
const blockRelayYAML = `
blockrelay:
  fallback-fee-recipient: '` + feeRecipientA + `'
  config:
    url: 'https://relay.example/config'
    client-cert: 'file:///certs/relay.crt'
    client-key: 'file:///certs/relay.key'
    ca-cert: 'file:///certs/ca.crt'
`

var (
	notScheduled  = newGloasSchedule(chaintime.FarFutureEpoch, 100)
	beforeFork    = newGloasSchedule(200, 100)
	atFork        = newGloasSchedule(100, 100)
	afterFork     = newGloasSchedule(50, 100)
	forkAtGenesis = newGloasSchedule(0, 0)

	// blockRelaySource is what blockRelayYAML gives the block relay.
	blockRelaySource = &executionConfigSource{
		configURL:     "https://relay.example/config",
		clientCertURL: "file:///certs/relay.crt",
		clientKeyURL:  "file:///certs/relay.key",
		caCertURL:     "file:///certs/ca.crt",
		fallbacks: beaconblockproposer.Fallbacks{
			FeeRecipient:       addressOf(0x01),
			GasLimit:           60000000,
			BuilderBoostFactor: 100,
		},
	}

	// inheritedBuilderConfigSource is what blockRelayYAML gives the builder configuration.
	inheritedBuilderConfigSource = &executionConfigSource{
		configURL:     "https://relay.example/config",
		clientCertURL: "file:///certs/relay.crt",
		clientKeyURL:  "file:///certs/relay.key",
		caCertURL:     "file:///certs/ca.crt",
		fallbacks: beaconblockproposer.Fallbacks{
			FeeRecipient:       addressOf(0x01),
			GasLimit:           200000000,
			BuilderBoostFactor: 100,
		},
	}
)

// withTimeout returns the source with another timeout.
func withTimeout(source *executionConfigSource, timeout time.Duration) *executionConfigSource {
	copied := *source
	copied.timeout = timeout

	return &copied
}

// withFallbacks returns the source with other fallbacks.
func withFallbacks(source *executionConfigSource, update func(*beaconblockproposer.Fallbacks)) *executionConfigSource {
	copied := *source
	update(&copied.fallbacks)

	return &copied
}

// withURLs returns the source with other locations.
func withURLs(source *executionConfigSource, configURL, clientCertURL, clientKeyURL, caCertURL string) *executionConfigSource {
	copied := *source
	copied.configURL = configURL
	copied.clientCertURL = clientCertURL
	copied.clientKeyURL = clientKeyURL
	copied.caCertURL = caCertURL

	return &copied
}

func TestReadExecutionConfigSources(t *testing.T) {
	tests := []struct {
		name     string
		schedule gloasSchedule
		yaml     string
		// env are environment variables, without the prefix that the test gives them.
		env           map[string]string
		blockRelay    *executionConfigSource
		builderConfig *executionConfigSource
		err           string
	}{
		// What a configuration without a builderconfig section gives, as every configuration did before.
		{
			name:       "BlockRelayOnlyGloasNotScheduled",
			schedule:   notScheduled,
			yaml:       blockRelayYAML,
			blockRelay: blockRelaySource,
		},
		{
			name:          "BlockRelayOnlyBeforeFork",
			schedule:      beforeFork,
			yaml:          blockRelayYAML,
			blockRelay:    blockRelaySource,
			builderConfig: inheritedBuilderConfigSource,
		},
		{
			name:          "BlockRelayOnlyStartedAtFork",
			schedule:      atFork,
			yaml:          blockRelayYAML,
			builderConfig: inheritedBuilderConfigSource,
		},
		{
			name:          "BlockRelayOnlyStartedAfterFork",
			schedule:      afterFork,
			yaml:          blockRelayYAML,
			builderConfig: inheritedBuilderConfigSource,
		},
		{
			name:          "BlockRelayOnlyForkAtGenesis",
			schedule:      forkAtGenesis,
			yaml:          blockRelayYAML,
			builderConfig: inheritedBuilderConfigSource,
		},

		// Every key of builderconfig set.
		{
			name:     "BuilderConfigSetsEveryKey",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  fallback-fee-recipient: '` + feeRecipientB + `'
  fallback-gas-limit: 250000000
  fallback-min-bid: 7
  fallback-builder-boost-factor: 95
  config:
    url: 'https://builder.example/config'
    client-cert: 'file:///certs/builder.crt'
    client-key: 'file:///certs/builder.key'
    ca-cert: 'file:///certs/builder-ca.crt'
`,
			blockRelay: blockRelaySource,
			builderConfig: &executionConfigSource{
				configURL:     "https://builder.example/config",
				clientCertURL: "file:///certs/builder.crt",
				clientKeyURL:  "file:///certs/builder.key",
				caCertURL:     "file:///certs/builder-ca.crt",
				fallbacks: beaconblockproposer.Fallbacks{
					FeeRecipient:       addressOf(0x02),
					GasLimit:           250000000,
					MinBid:             7,
					BuilderBoostFactor: 95,
				},
			},
		},

		// The config settings come as a block, all from builderconfig if it sets any of them, so a fetch never mixes the
		// two sections.  The other keys fall back on their own.
		{
			name:     "OnlyURLSet",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    url: 'https://builder.example/config'
`,
			blockRelay:    blockRelaySource,
			builderConfig: withURLs(inheritedBuilderConfigSource, "https://builder.example/config", "", "", ""),
		},
		{
			name:     "URLAndCACertSet",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    url: 'https://builder.example/config'
    ca-cert: 'file:///certs/builder-ca.crt'
`,
			blockRelay:    blockRelaySource,
			builderConfig: withURLs(inheritedBuilderConfigSource, "https://builder.example/config", "", "", "file:///certs/builder-ca.crt"),
		},
		{
			name:     "URLAndClientPairSet",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    url: 'https://builder.example/config'
    client-cert: 'file:///certs/builder.crt'
    client-key: 'file:///certs/builder.key'
`,
			blockRelay:    blockRelaySource,
			builderConfig: withURLs(inheritedBuilderConfigSource, "https://builder.example/config", "file:///certs/builder.crt", "file:///certs/builder.key", ""),
		},
		{
			name:     "CACertWithoutURL",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    ca-cert: 'file:///certs/builder-ca.crt'
`,
			err: "builderconfig.config.url must be set if another builderconfig.config setting is",
		},
		{
			name:     "ClientPairWithoutURL",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    client-cert: 'file:///certs/builder.crt'
    client-key: 'file:///certs/builder.key'
    ca-cert: 'file:///certs/builder-ca.crt'
`,
			err: "builderconfig.config.url must be set if another builderconfig.config setting is",
		},
		{
			name:     "ClientPairWithoutURLGloasNotScheduled",
			schedule: notScheduled,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    client-cert: 'file:///certs/builder.crt'
    client-key: 'file:///certs/builder.key'
`,
			err: "builderconfig.config.url must be set if another builderconfig.config setting is",
		},
		{
			name:     "OnlyFeeRecipientSet",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  fallback-fee-recipient: '` + feeRecipientB + `'
`,
			blockRelay: blockRelaySource,
			builderConfig: withFallbacks(inheritedBuilderConfigSource, func(f *beaconblockproposer.Fallbacks) {
				f.FeeRecipient = addressOf(0x02)
			}),
		},
		{
			name:     "OnlyMinBidSet",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  fallback-min-bid: 7
`,
			blockRelay: blockRelaySource,
			builderConfig: withFallbacks(inheritedBuilderConfigSource, func(f *beaconblockproposer.Fallbacks) {
				f.MinBid = 7
			}),
		},
		{
			name:     "OnlyBoostFactorSet",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  fallback-builder-boost-factor: 95
`,
			blockRelay: blockRelaySource,
			builderConfig: withFallbacks(inheritedBuilderConfigSource, func(f *beaconblockproposer.Fallbacks) {
				f.BuilderBoostFactor = 95
			}),
		},

		// Gas limits are separate.
		{
			name:     "BlockRelayGasLimitIsNotInherited",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
  fallback-gas-limit: 30000000
`,
			blockRelay: withFallbacks(blockRelaySource, func(f *beaconblockproposer.Fallbacks) {
				f.GasLimit = 30000000
			}),
			builderConfig: inheritedBuilderConfigSource,
		},
		{
			name:     "BuilderConfigGasLimitSet",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  fallback-gas-limit: 250000000
`,
			blockRelay: blockRelaySource,
			builderConfig: withFallbacks(inheritedBuilderConfigSource, func(f *beaconblockproposer.Fallbacks) {
				f.GasLimit = 250000000
			}),
		},

		// The timeout is that of the builder configuration, and only of it.  Without it a fetch has no limit, whatever the
		// timeout that applies to everything is.
		{
			name:     "TimeoutNotSetIsNoLimit",
			schedule: beforeFork,
			yaml:     blockRelayYAML,

			blockRelay:    blockRelaySource,
			builderConfig: inheritedBuilderConfigSource,
		},
		{
			name:     "GlobalTimeoutIsNotTheTimeout",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
timeout: '3s'
`,
			blockRelay:    blockRelaySource,
			builderConfig: inheritedBuilderConfigSource,
		},
		{
			// The timeout that applies to everything is not read, so a value of it that is not valid is not blamed on this one.
			name:     "InvalidGlobalTimeoutIsNotRead",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
timeout: '-1s'
`,
			blockRelay:    blockRelaySource,
			builderConfig: inheritedBuilderConfigSource,
		},
		{
			name:     "TimeoutSet",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  timeout: '8s'
`,
			blockRelay:    blockRelaySource,
			builderConfig: withTimeout(inheritedBuilderConfigSource, 8*time.Second),
		},
		{
			// The shortest timeout there is, which is still a timeout.
			name:     "TimeoutOfOneNanosecond",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  timeout: '1ns'
`,
			blockRelay:    blockRelaySource,
			builderConfig: withTimeout(inheritedBuilderConfigSource, time.Nanosecond),
		},
		{
			name:     "TimeoutSetByEnvironment",
			schedule: beforeFork,
			yaml:     blockRelayYAML,
			env:      map[string]string{"BUILDERCONFIG_TIMEOUT": "3s"},

			blockRelay:    blockRelaySource,
			builderConfig: withTimeout(inheritedBuilderConfigSource, 3*time.Second),
		},
		// A timeout that has no value is not set.  The YAML decoder reads it as null, which viper counts as not set, as it
		// does an empty environment variable.
		{
			name:     "TimeoutWithoutValueIsNotSet",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  timeout:
`,
			blockRelay:    blockRelaySource,
			builderConfig: inheritedBuilderConfigSource,
		},
		{
			name:     "TimeoutEmptyByEnvironmentIsNotSet",
			schedule: beforeFork,
			yaml:     blockRelayYAML,
			env:      map[string]string{"BUILDERCONFIG_TIMEOUT": ""},

			blockRelay:    blockRelaySource,
			builderConfig: inheritedBuilderConfigSource,
		},
		{
			name:     "BlockRelayTimeoutIsNotInherited",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
  timeout: '8s'
`,
			blockRelay:    blockRelaySource,
			builderConfig: inheritedBuilderConfigSource,
		},

		// A timeout that is set is a positive duration with a unit, whatever the form that it is set in.  Viper would read a
		// number without a unit as nanoseconds, and a duration that it cannot parse as 0, which is no timeout at all.
		{
			name:     "TimeoutNegative",
			schedule: notScheduled,
			yaml: blockRelayYAML + `
builderconfig:
  timeout: '-1s'
`,
			err: "builderconfig.timeout: invalid value -1s; must be a positive duration with a unit, such as 5s",
		},
		{
			name:     "TimeoutOfZero",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  timeout: 0
`,
			err: "builderconfig.timeout: invalid value 0; must be a positive duration with a unit, such as 5s",
		},
		{
			name:     "TimeoutOfZeroSeconds",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  timeout: '0s'
`,
			err: "builderconfig.timeout: invalid value 0s; must be a positive duration with a unit, such as 5s",
		},
		{
			name:     "TimeoutWithoutUnit",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  timeout: 5
`,
			err: "builderconfig.timeout: invalid value 5; must be a positive duration with a unit, such as 5s",
		},
		{
			name:     "TimeoutStringWithoutUnit",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  timeout: '5'
`,
			err: "builderconfig.timeout: invalid value 5; must be a positive duration with a unit, such as 5s",
		},
		{
			name:     "TimeoutWithoutUnitByEnvironment",
			schedule: beforeFork,
			yaml:     blockRelayYAML,
			env:      map[string]string{"BUILDERCONFIG_TIMEOUT": "5"},
			err:      "builderconfig.timeout: invalid value 5; must be a positive duration with a unit, such as 5s",
		},
		{
			name:     "TimeoutWithUnknownUnit",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  timeout: '5sec'
`,
			err: "builderconfig.timeout: invalid value 5sec; must be a positive duration with a unit, such as 5s",
		},
		{
			name:     "TimeoutWithSpaceBeforeUnit",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  timeout: '5 s'
`,
			err: "builderconfig.timeout: invalid value 5 s; must be a positive duration with a unit, such as 5s",
		},
		{
			name:     "TimeoutEmpty",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  timeout: ''
`,
			err: "builderconfig.timeout: invalid value ; must be a positive duration with a unit, such as 5s",
		},

		// An explicit empty value is a value.  An empty URL alone stops the fetch.
		{
			name:     "EmptyURLDoesNotInherit",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    url: ''
`,
			blockRelay:    blockRelaySource,
			builderConfig: withURLs(inheritedBuilderConfigSource, "", "", "", ""),
		},
		{
			name:     "EmptyCACertWithoutURL",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    ca-cert: ''
`,
			err: "builderconfig.config.url must be set if another builderconfig.config setting is",
		},
		{
			// The empty URL stops the fetch, so the client pair is not used.
			name:     "EmptyURLWithClientPair",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    url: ''
    client-cert: 'file:///certs/builder.crt'
    client-key: 'file:///certs/builder.key'
`,
			blockRelay:    blockRelaySource,
			builderConfig: withURLs(inheritedBuilderConfigSource, "", "file:///certs/builder.crt", "file:///certs/builder.key", ""),
		},
		{
			// A URL with nothing after it is null, which is not set.
			name:     "URLWithoutValueInherits",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    url:
`,
			blockRelay:    blockRelaySource,
			builderConfig: inheritedBuilderConfigSource,
		},

		// The client certificate and key are a pair.
		{
			name:     "ClientCertWithoutKey",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    url: 'https://builder.example/config'
    client-cert: 'file:///certs/builder.crt'
`,
			err: "builderconfig.config.client-cert and builderconfig.config.client-key must be set together",
		},
		{
			name:     "ClientKeyWithoutCert",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    url: 'https://builder.example/config'
    client-key: 'file:///certs/builder.key'
`,
			err: "builderconfig.config.client-cert and builderconfig.config.client-key must be set together",
		},
		{
			name:     "EmptyClientCertWithoutKey",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    url: 'https://builder.example/config'
    client-cert: ''
`,
			err: "builderconfig.config.client-cert and builderconfig.config.client-key must be set together",
		},
		{
			name:     "ClientCertWithoutKeyGloasNotScheduled",
			schedule: notScheduled,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    url: 'https://builder.example/config'
    client-cert: 'file:///certs/builder.crt'
`,
			err: "builderconfig.config.client-cert and builderconfig.config.client-key must be set together",
		},
		{
			name:     "EmptyClientPair",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  config:
    url: 'https://builder.example/config'
    client-cert: ''
    client-key: ''
`,
			blockRelay:    blockRelaySource,
			builderConfig: withURLs(inheritedBuilderConfigSource, "https://builder.example/config", "", "", ""),
		},

		// Environment variables are read as the other settings are.
		{
			name:     "EnvironmentSetsBuilderConfigURL",
			schedule: beforeFork,
			yaml:     blockRelayYAML,
			env:      map[string]string{"BUILDERCONFIG_CONFIG_URL": "https://env.example/config"},

			blockRelay:    blockRelaySource,
			builderConfig: withURLs(inheritedBuilderConfigSource, "https://env.example/config", "", "", ""),
		},
		{
			name:     "EnvironmentOnlyIsInherited",
			schedule: beforeFork,
			env: map[string]string{
				"BLOCKRELAY_FALLBACK_FEE_RECIPIENT": feeRecipientA,
				"BLOCKRELAY_CONFIG_URL":             "https://env.example/config",
			},
			blockRelay: withURLs(blockRelaySource, "https://env.example/config", "", "", ""),
			builderConfig: withURLs(inheritedBuilderConfigSource,
				"https://env.example/config", "", "", ""),
		},
		{
			name:     "EnvironmentSetsGasLimits",
			schedule: beforeFork,
			yaml:     blockRelayYAML,
			env: map[string]string{
				"BLOCKRELAY_FALLBACK_GAS_LIMIT":    "40000000",
				"BUILDERCONFIG_FALLBACK_GAS_LIMIT": "250000000",
			},
			blockRelay: withFallbacks(blockRelaySource, func(f *beaconblockproposer.Fallbacks) {
				f.GasLimit = 40000000
			}),
			builderConfig: withFallbacks(inheritedBuilderConfigSource, func(f *beaconblockproposer.Fallbacks) {
				f.GasLimit = 250000000
			}),
		},
		{
			// An empty environment variable is not set, so it cannot give the explicit empty value.
			name:     "EmptyEnvironmentVariableInherits",
			schedule: beforeFork,
			yaml:     blockRelayYAML,
			env:      map[string]string{"BUILDERCONFIG_CONFIG_URL": ""},

			blockRelay:    blockRelaySource,
			builderConfig: inheritedBuilderConfigSource,
		},

		// Numbers are read strictly.
		{
			name:     "BlockRelayGasLimitNegative",
			schedule: notScheduled,
			yaml: blockRelayYAML + `
  fallback-gas-limit: -1
`,
			err: "blockrelay.fallback-gas-limit: invalid value -1; must be a non-negative integer",
		},
		{
			name:     "BuilderConfigGasLimitInvalid",
			schedule: beforeFork,
			yaml: blockRelayYAML + `
builderconfig:
  fallback-gas-limit: 'abc'
`,
			err: "builderconfig.fallback-gas-limit: invalid value abc; must be a non-negative integer",
		},
		{
			name:     "BuilderConfigGasLimitInvalidGloasNotScheduled",
			schedule: notScheduled,
			yaml: blockRelayYAML + `
builderconfig:
  fallback-gas-limit: 'abc'
`,
			err: "builderconfig.fallback-gas-limit: invalid value abc; must be a non-negative integer",
		},
		{
			name:     "MinBidInvalid",
			schedule: notScheduled,
			yaml: blockRelayYAML + `
builderconfig:
  fallback-min-bid: 1.5
`,
			err: "builderconfig.fallback-min-bid: invalid value 1.5; must be a non-negative integer",
		},
		{
			name:     "BoostFactorInvalid",
			schedule: notScheduled,
			yaml: blockRelayYAML + `
builderconfig:
  fallback-builder-boost-factor: 'x'
`,
			err: "builderconfig.fallback-builder-boost-factor: invalid value x; must be a non-negative integer",
		},
		{
			// The block relay is not used once the fork has been reached, so its numbers are not read.
			name:     "BlockRelayGasLimitIgnoredAfterFork",
			schedule: atFork,
			yaml: blockRelayYAML + `
  fallback-gas-limit: -1
`,
			builderConfig: inheritedBuilderConfigSource,
		},

		// The fallback fee recipient that each situation needs.
		{
			name:     "NoFeeRecipientGloasNotScheduled",
			schedule: notScheduled,
			err:      "blockrelay.fallback-fee-recipient: no fallback fee recipient supplied",
		},
		{
			name:     "BuilderConfigFeeRecipientOnlyGloasNotScheduled",
			schedule: notScheduled,
			yaml: `
builderconfig:
  fallback-fee-recipient: '` + feeRecipientB + `'
`,
			err: "blockrelay.fallback-fee-recipient: no fallback fee recipient supplied",
		},
		{
			name:     "BothFeeRecipientsGloasNotScheduled",
			schedule: notScheduled,
			yaml: `
blockrelay:
  fallback-fee-recipient: '` + feeRecipientA + `'
builderconfig:
  fallback-fee-recipient: '` + feeRecipientB + `'
`,
			blockRelay: &executionConfigSource{fallbacks: beaconblockproposer.Fallbacks{
				FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100,
			}},
		},
		{
			name:     "NoFeeRecipientBeforeFork",
			schedule: beforeFork,
			err:      "blockrelay.fallback-fee-recipient: no fallback fee recipient supplied",
		},
		{
			name:     "BuilderConfigFeeRecipientOnlyBeforeFork",
			schedule: beforeFork,
			yaml: `
builderconfig:
  fallback-fee-recipient: '` + feeRecipientB + `'
`,
			err: "blockrelay.fallback-fee-recipient: no fallback fee recipient supplied",
		},
		{
			name:     "BothFeeRecipientsBeforeFork",
			schedule: beforeFork,
			yaml: `
blockrelay:
  fallback-fee-recipient: '` + feeRecipientA + `'
builderconfig:
  fallback-fee-recipient: '` + feeRecipientB + `'
`,
			blockRelay: &executionConfigSource{fallbacks: beaconblockproposer.Fallbacks{
				FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100,
			}},
			builderConfig: &executionConfigSource{fallbacks: beaconblockproposer.Fallbacks{
				FeeRecipient: addressOf(0x02), GasLimit: 200000000, BuilderBoostFactor: 100,
			}},
		},
		{
			name:     "NoFeeRecipientStartedAtFork",
			schedule: atFork,
			err:      "builderconfig.fallback-fee-recipient: no fallback fee recipient supplied",
		},
		{
			name:     "NoFeeRecipientForkAtGenesis",
			schedule: forkAtGenesis,
			err:      "builderconfig.fallback-fee-recipient: no fallback fee recipient supplied",
		},
		{
			name:     "BuilderConfigFeeRecipientOnlyStartedAfterFork",
			schedule: afterFork,
			yaml: `
builderconfig:
  fallback-fee-recipient: '` + feeRecipientB + `'
`,
			builderConfig: &executionConfigSource{fallbacks: beaconblockproposer.Fallbacks{
				FeeRecipient: addressOf(0x02), GasLimit: 200000000, BuilderBoostFactor: 100,
			}},
		},
		{
			name:     "BuilderConfigFeeRecipientOnlyForkAtGenesis",
			schedule: forkAtGenesis,
			yaml: `
builderconfig:
  fallback-fee-recipient: '` + feeRecipientB + `'
`,
			builderConfig: &executionConfigSource{fallbacks: beaconblockproposer.Fallbacks{
				FeeRecipient: addressOf(0x02), GasLimit: 200000000, BuilderBoostFactor: 100,
			}},
		},

		// A bad fee recipient is named by the key that gave it.
		{
			name:     "BlockRelayFeeRecipientNotHex",
			schedule: notScheduled,
			yaml:     "blockrelay:\n  fallback-fee-recipient: '0xZZ'\n",
			err:      "blockrelay.fallback-fee-recipient: invalid fallback fee recipient",
		},
		{
			name:     "BlockRelayFeeRecipientTooShort",
			schedule: notScheduled,
			yaml:     "blockrelay:\n  fallback-fee-recipient: '0x0102'\n",
			err:      "blockrelay.fallback-fee-recipient: incorrect length for fallback fee recipient",
		},
		{
			name:     "BlockRelayFeeRecipientTooLong",
			schedule: notScheduled,
			yaml:     "blockrelay:\n  fallback-fee-recipient: '" + feeRecipientA + "01'\n",
			err:      "blockrelay.fallback-fee-recipient: incorrect length for fallback fee recipient",
		},
		{
			name:     "BlockRelayFeeRecipientZero",
			schedule: notScheduled,
			yaml:     "blockrelay:\n  fallback-fee-recipient: '" + zeroAddress + "'\n",
			err:      "blockrelay.fallback-fee-recipient: fee recipient supplied is zero",
		},
		{
			name:     "BlockRelayFeeRecipientEmpty",
			schedule: notScheduled,
			yaml:     "blockrelay:\n  fallback-fee-recipient: ''\n",
			err:      "blockrelay.fallback-fee-recipient: no fallback fee recipient supplied",
		},
		{
			name:     "BlockRelayFeeRecipientWithoutPrefix",
			schedule: notScheduled,
			yaml:     "blockrelay:\n  fallback-fee-recipient: '" + strings.TrimPrefix(feeRecipientA, "0x") + "'\n",
			blockRelay: &executionConfigSource{fallbacks: beaconblockproposer.Fallbacks{
				FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100,
			}},
		},
		{
			name:     "BuilderConfigFeeRecipientNotHex",
			schedule: beforeFork,
			yaml:     blockRelayYAML + "builderconfig:\n  fallback-fee-recipient: '0xZZ'\n",
			err:      "builderconfig.fallback-fee-recipient: invalid fallback fee recipient",
		},
		{
			name:     "BuilderConfigFeeRecipientTooShort",
			schedule: beforeFork,
			yaml:     blockRelayYAML + "builderconfig:\n  fallback-fee-recipient: '0x0102'\n",
			err:      "builderconfig.fallback-fee-recipient: incorrect length for fallback fee recipient",
		},
		{
			name:     "BuilderConfigFeeRecipientZero",
			schedule: beforeFork,
			yaml:     blockRelayYAML + "builderconfig:\n  fallback-fee-recipient: '" + zeroAddress + "'\n",
			err:      "builderconfig.fallback-fee-recipient: fee recipient supplied is zero",
		},
		{
			// An explicit empty value does not take the block relay's.
			name:     "BuilderConfigFeeRecipientEmpty",
			schedule: beforeFork,
			yaml:     blockRelayYAML + "builderconfig:\n  fallback-fee-recipient: ''\n",
			err:      "builderconfig.fallback-fee-recipient: no fallback fee recipient supplied",
		},
		{
			// The block relay's fee recipient is not read after the fork, but it is what the builder configuration
			// inherits when it has none of its own.
			name:     "InheritedFeeRecipientNotHexStartedAfterFork",
			schedule: afterFork,
			yaml:     "blockrelay:\n  fallback-fee-recipient: '0xZZ'\n",
			err:      "blockrelay.fallback-fee-recipient: invalid fallback fee recipient",
		},
		{
			name:     "BlockRelayFeeRecipientNotHexIgnoredStartedAfterFork",
			schedule: afterFork,
			yaml:     "blockrelay:\n  fallback-fee-recipient: '0xZZ'\nbuilderconfig:\n  fallback-fee-recipient: '" + feeRecipientB + "'\n",
			builderConfig: &executionConfigSource{fallbacks: beaconblockproposer.Fallbacks{
				FeeRecipient: addressOf(0x02), GasLimit: 200000000, BuilderBoostFactor: 100,
			}},
		},
	}

	for i, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)

			// A prefix of its own keeps the environment of the machine out of the test.
			prefix := fmt.Sprintf("EXECUTIONCONFIGTEST%d", i)
			viper.SetEnvPrefix(prefix)
			viper.SetEnvKeyReplacer(strings.NewReplacer("-", "_", ".", "_"))
			viper.AutomaticEnv()
			for name, value := range test.env {
				t.Setenv(prefix+"_"+name, value)
			}

			setExecutionConfigDefaults()
			viper.SetConfigType("yaml")
			require.NoError(t, viper.ReadConfig(strings.NewReader(test.yaml)))

			sources, err := readExecutionConfigSources(test.schedule)
			if test.err != "" {
				require.EqualError(t, err, test.err)

				return
			}
			require.NoError(t, err)
			require.Equal(t, test.blockRelay, sources.blockRelay, "block relay source")
			require.Equal(t, test.builderConfig, sources.builderConfig, "builder configuration source")
		})
	}
}

// TestReadExecutionConfigSourcesJSON reads the settings from a JSON configuration file, which Vouch finds without
// being told its type.  The JSON decoder gives every number as a float64, which fmt prints in exponent form from a
// million up, so the numbers that matter here are those of a million or more.
func TestReadExecutionConfigSourcesJSON(t *testing.T) {
	tests := []struct {
		name          string
		json          string
		blockRelay    beaconblockproposer.Fallbacks
		builderConfig beaconblockproposer.Fallbacks
		// timeout is the timeout of the builder configuration, which is none unless the file sets it.
		timeout time.Duration
		err     string
	}{
		{
			name: "BlockRelayGasLimitOfAMillionOrMore",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `", "fallback-gas-limit": 40000000}
}`,
			blockRelay:    beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 40000000, BuilderBoostFactor: 100},
			builderConfig: beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 200000000, BuilderBoostFactor: 100},
		},
		{
			name: "BuilderConfigGasLimitOfAMillionOrMore",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-gas-limit": 250000000}
}`,
			blockRelay:    beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100},
			builderConfig: beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 250000000, BuilderBoostFactor: 100},
		},
		{
			name: "BuilderConfigMinBidOfAMillionOrMore",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-min-bid": 10000000}
}`,
			blockRelay:    beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100},
			builderConfig: beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 200000000, MinBid: 10000000, BuilderBoostFactor: 100},
		},
		{
			name: "BuilderConfigBoostFactor",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-builder-boost-factor": 95}
}`,
			blockRelay:    beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100},
			builderConfig: beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 200000000, BuilderBoostFactor: 95},
		},
		{
			name: "ExponentNotation",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-gas-limit": 2.5e8}
}`,
			blockRelay:    beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100},
			builderConfig: beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 250000000, BuilderBoostFactor: 100},
		},
		{
			name: "WholeNumberWithDecimalPoint",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-min-bid": 7.0}
}`,
			blockRelay:    beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100},
			builderConfig: beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 200000000, MinBid: 7, BuilderBoostFactor: 100},
		},
		{
			name: "MinBidZero",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-min-bid": 0}
}`,
			blockRelay:    beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100},
			builderConfig: beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 200000000, BuilderBoostFactor: 100},
		},
		{
			// An explicit zero is a value, and not a reason to use the default of 100.
			name: "BoostFactorZero",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-builder-boost-factor": 0}
}`,
			blockRelay:    beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100},
			builderConfig: beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 200000000},
		},
		{
			// The largest whole number that a float64 tells from its neighbour.
			name: "TwoToThe53MinusOne",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-min-bid": 9007199254740991}
}`,
			blockRelay:    beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100},
			builderConfig: beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 200000000, MinBid: 9007199254740991, BuilderBoostFactor: 100},
		},
		{
			// The first whole number that a float64 cannot tell from its neighbour: 2^53 + 1 is read as 2^53.  The error is
			// not that of a number that is not an integer, and gives the number in digits, not in exponent form.
			name: "TwoToThe53",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-min-bid": 9007199254740992}
}`,
			err: "builderconfig.fallback-min-bid: invalid value 9007199254740992; too large to read exactly from a JSON number, so write it as a string",
		},
		{
			// What the file says is 2^53 + 1, which the decoder reads as 2^53, so it is not what Vouch would use.  The error
			// gives the number that the decoder read, as the digits of the file are not kept.
			name: "TwoToThe53PlusOne",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-min-bid": 9007199254740993}
}`,
			err: "builderconfig.fallback-min-bid: invalid value 9007199254740992; too large to read exactly from a JSON number, so write it as a string",
		},
		{
			// The advice of the error for 2^53 + 1: written as a string it is read as it is.
			name: "TwoToThe53PlusOneAsAString",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-min-bid": "9007199254740993"}
}`,
			blockRelay:    beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100},
			builderConfig: beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 200000000, MinBid: 9007199254740993, BuilderBoostFactor: 100},
		},
		{
			// The next float64 above 2^53, which is a whole number but not one that the file can be taken to mean.
			name: "BeyondTwoToThe53",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-min-bid": 9007199254740994}
}`,
			err: "builderconfig.fallback-min-bid: invalid value 9007199254740994; too large to read exactly from a JSON number, so write it as a string",
		},
		{
			// A number that is beyond uint64 as well is also too large for a JSON number, and is given in digits.
			name: "BeyondUint64",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-gas-limit": 1e20}
}`,
			err: "builderconfig.fallback-gas-limit: invalid value 100000000000000000000; too large to read exactly from a JSON number, so write it as a string",
		},
		{
			// The largest uint64, written as a number, is read as 2^64.  The error gives it with as few digits as tell it from
			// its neighbours, and zeros after them.
			name: "MaxUint64AsANumber",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-gas-limit": 18446744073709551615}
}`,
			err: "builderconfig.fallback-gas-limit: invalid value 18446744073709552000; too large to read exactly from a JSON number, so write it as a string",
		},
		{
			name: "Fraction",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-min-bid": 0.5}
}`,
			err: "builderconfig.fallback-min-bid: invalid value 0.5; must be a non-negative integer",
		},
		{
			name: "Negative",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `", "fallback-gas-limit": -1}
}`,
			err: "blockrelay.fallback-gas-limit: invalid value -1; must be a non-negative integer",
		},
		{
			name: "NotANumber",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"fallback-builder-boost-factor": true}
}`,
			err: "builderconfig.fallback-builder-boost-factor: invalid value true; must be a non-negative integer",
		},
		{
			name: "TimeoutWithUnit",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"timeout": "8s"}
}`,
			blockRelay:    beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100},
			builderConfig: beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 200000000, BuilderBoostFactor: 100},
			timeout:       8 * time.Second,
		},
		{
			// A null is nil to viper, which counts the key as not set.
			name: "TimeoutNullIsNotSet",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"timeout": null}
}`,
			blockRelay:    beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 60000000, BuilderBoostFactor: 100},
			builderConfig: beaconblockproposer.Fallbacks{FeeRecipient: addressOf(0x01), GasLimit: 200000000, BuilderBoostFactor: 100},
		},
		{
			// The decoder gives a number as a float64, which is nanoseconds to viper.
			name: "TimeoutWithoutUnit",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"timeout": 5}
}`,
			err: "builderconfig.timeout: invalid value 5; must be a positive duration with a unit, such as 5s",
		},
		{
			name: "TimeoutOfZero",
			json: `{
  "blockrelay": {"fallback-fee-recipient": "` + feeRecipientA + `"},
  "builderconfig": {"timeout": 0}
}`,
			err: "builderconfig.timeout: invalid value 0; must be a positive duration with a unit, such as 5s",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			testutil.IsolateViper(t)

			// Find the file as fetchConfig does, from its name alone.
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "vouch.json"), []byte(test.json), 0o600))
			viper.AddConfigPath(dir)
			viper.SetConfigName("vouch")
			setExecutionConfigDefaults()
			require.NoError(t, viper.ReadInConfig())

			sources, err := readExecutionConfigSources(beforeFork)
			if test.err != "" {
				require.EqualError(t, err, test.err)

				return
			}
			require.NoError(t, err)
			require.Equal(t, test.blockRelay, sources.blockRelay.fallbacks, "block relay fallbacks")
			require.Equal(t, test.builderConfig, sources.builderConfig.fallbacks, "builder configuration fallbacks")
			require.Equal(t, test.timeout, sources.builderConfig.timeout, "builder configuration timeout")
		})
	}
}

// TestExecutionConfigDefaults shows the defaults that take part in the settings.  A setting that falls back on
// another has no default, as a default counts as set, and neither has the timeout, which is no limit until it is set.
func TestExecutionConfigDefaults(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)

	setExecutionConfigDefaults()

	require.Equal(t, uint64(60000000), viper.GetUint64("blockrelay.fallback-gas-limit"))
	require.Equal(t, uint64(200000000), viper.GetUint64("builderconfig.fallback-gas-limit"))
	require.Equal(t, uint64(0), viper.GetUint64("builderconfig.fallback-min-bid"))
	require.Equal(t, uint64(100), viper.GetUint64("builderconfig.fallback-builder-boost-factor"))
	for _, key := range []string{
		"builderconfig.timeout",
		"builderconfig.fallback-fee-recipient",
		"builderconfig.config.url",
		"builderconfig.config.client-cert",
		"builderconfig.config.client-key",
		"builderconfig.config.ca-cert",
		"builderconfig.log-results",
	} {
		require.False(t, viper.IsSet(key), "%s has a default", key)
	}
}
