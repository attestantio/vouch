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
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/executionconfig/standard"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/stretchr/testify/require"
	fileconfidant "github.com/wealdtech/go-majordomo/confidants/file"
	standardmajordomo "github.com/wealdtech/go-majordomo/standard"
)

func TestProposerConfig(t *testing.T) {
	ctx := context.Background()

	testAccount := newTestAccount(t, "Interop 0")
	validatingAccounts := mockaccountmanager.NewValidatingAccountsProvider()
	validatingAccounts.AddAccount(1, testAccount)

	majordomoSvc, err := standardmajordomo.New(ctx)
	require.NoError(t, err)
	fileConfidant, err := fileconfidant.New(ctx)
	require.NoError(t, err)
	require.NoError(t, majordomoSvc.RegisterConfidant(ctx, fileConfidant))

	base := t.TempDir()
	write := func(name string, content string) string {
		path := filepath.Join(base, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

		return fmt.Sprintf("file://%s", path)
	}
	configURL := write("config.json", `{"default_config":{"fee_recipient":"0x0200000000000000000000000000000000000000","gas_limit":"20000000","builder":{"enabled":false}}}`)
	badConfigURL := write("badconfig.json", `bad`)
	epbsConfigURL := write("epbsconfig.json", `{"version":2,"epbs_builder_config":{"builders":[{"url":"https://builder.example","auth_data":"0xdeadbeef","builder_pubkeys":[],"max_execution_payment":"0","min_bid":"1","builder_boost_factor":100}]}}`)
	inheritingConfigURL := write("inheritingconfig.json", `{"version":2,"epbs_builder_config":{"builder_boost_factor":120,"builders":[{"url":"https://builder.example","auth_data":"0xdeadbeef","builder_pubkeys":[],"max_execution_payment":"0"}]}}`)
	minValueConfigURL := write("minvalueconfig.json", `{"version":2,"min_value":"0.1"}`)

	fallbacks := beaconblockproposer.Fallbacks{
		FeeRecipient:       bellatrix.ExecutionAddress{0x01},
		GasLimit:           10000000,
		BuilderBoostFactor: 100,
	}
	withEPBSFallbacks := fallbacks
	withEPBSFallbacks.MinBid = 5
	withEPBSFallbacks.BuilderBoostFactor = 0
	withMinBid := fallbacks
	withMinBid.MinBid = 5

	tests := []struct {
		name           string
		configURL      string
		fallbacks      beaconblockproposer.Fallbacks
		warnMinValue   bool
		proposerConfig string
		gasLimit       uint64
		notInLogs      string
		logEntries     []map[string]any
		logOnce        string
	}{
		{
			name:           "Fallback",
			fallbacks:      fallbacks,
			proposerConfig: `{"fee_recipient":"0x0100000000000000000000000000000000000000","gas_limit":"10000000","epbs_builder_config":{"min_bid":"0","builder_boost_factor":100,"builders":[]},"relays":[]}`,
			gasLimit:       10000000,
		},
		{
			name:           "File",
			configURL:      configURL,
			fallbacks:      fallbacks,
			proposerConfig: `{"fee_recipient":"0x0200000000000000000000000000000000000000","gas_limit":"20000000","epbs_builder_config":{"min_bid":"0","builder_boost_factor":100,"builders":[]},"relays":[]}`,
			gasLimit:       20000000,
			logEntries:     []map[string]any{{"message": "Obtained configuration"}},
		},
		{
			name:           "EPBSAuthRedacted",
			configURL:      epbsConfigURL,
			fallbacks:      fallbacks,
			proposerConfig: `{"fee_recipient":"0x0100000000000000000000000000000000000000","gas_limit":"10000000","epbs_builder_config":{"min_bid":"0","builder_boost_factor":100,"builders":[{"url":"https://builder.example","auth_data":"redacted","builder_pubkeys":[],"max_execution_payment":"0","min_bid":"1","builder_boost_factor":100}]},"relays":[]}`,
			gasLimit:       10000000,
			notInLogs:      "deadbeef",
		},
		{
			name:           "BadFile",
			configURL:      badConfigURL,
			fallbacks:      fallbacks,
			proposerConfig: `{"fee_recipient":"0x0100000000000000000000000000000000000000","gas_limit":"10000000","epbs_builder_config":{"min_bid":"0","builder_boost_factor":100,"builders":[]},"relays":[]}`,
			gasLimit:       10000000,
			logEntries:     []map[string]any{{"message": "Failed to obtain execution configuration"}},
		},
		{
			name:           "FallbackEPBSValues",
			fallbacks:      withEPBSFallbacks,
			proposerConfig: `{"fee_recipient":"0x0100000000000000000000000000000000000000","gas_limit":"10000000","epbs_builder_config":{"min_bid":"5","builder_boost_factor":0,"builders":[]},"relays":[]}`,
			gasLimit:       10000000,
		},
		{
			name:           "BadFileFallbackEPBSValues",
			configURL:      badConfigURL,
			fallbacks:      withEPBSFallbacks,
			proposerConfig: `{"fee_recipient":"0x0100000000000000000000000000000000000000","gas_limit":"10000000","epbs_builder_config":{"min_bid":"5","builder_boost_factor":0,"builders":[]},"relays":[]}`,
			gasLimit:       10000000,
		},
		{
			name:           "FileFallbackEPBSValues",
			configURL:      configURL,
			fallbacks:      withEPBSFallbacks,
			proposerConfig: `{"fee_recipient":"0x0200000000000000000000000000000000000000","gas_limit":"20000000","epbs_builder_config":{"min_bid":"5","builder_boost_factor":0,"builders":[]},"relays":[]}`,
			gasLimit:       20000000,
		},
		{
			name:           "EPBSEntryShowsInheritedValues",
			configURL:      inheritingConfigURL,
			fallbacks:      withMinBid,
			proposerConfig: `{"fee_recipient":"0x0100000000000000000000000000000000000000","gas_limit":"10000000","epbs_builder_config":{"min_bid":"5","builder_boost_factor":120,"builders":[{"url":"https://builder.example","auth_data":"redacted","builder_pubkeys":[],"max_execution_payment":"0","min_bid":"5","builder_boost_factor":120}]},"relays":[]}`,
			gasLimit:       10000000,
			notInLogs:      "deadbeef",
		},
		{
			name:           "MinValueIgnoredWarning",
			configURL:      minValueConfigURL,
			fallbacks:      withMinBid,
			warnMinValue:   true,
			proposerConfig: `{"fee_recipient":"0x0100000000000000000000000000000000000000","gas_limit":"10000000","epbs_builder_config":{"min_bid":"5","builder_boost_factor":100,"builders":[]},"relays":[]}`,
			gasLimit:       10000000,
			logOnce:        "Execution configuration min_value is ignored for Gloas proposals; set epbs_builder_config.min_bid instead",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			capture := logger.NewLogCapture()
			s, err := standard.New(ctx,
				standard.WithName("relay"),
				standard.WithMonitor(nullmetrics.New()),
				standard.WithMajordomo(majordomoSvc),
				standard.WithScheduler(&recordingScheduler{}),
				standard.WithChainTime(&fakeChainTime{}),
				standard.WithValidatingAccountsProvider(validatingAccounts),
				standard.WithConfigURL(test.configURL),
				standard.WithFallbacks(test.fallbacks),
				standard.WithMinValueWarning(test.warnMinValue),
			)
			require.NoError(t, err)

			proposerConfig, err := s.ProposerConfig(ctx, testAccount, phase0.BLSPubKey{})
			require.NoError(t, err)
			data, err := json.Marshal(proposerConfig)
			require.NoError(t, err)
			require.Equal(t, test.proposerConfig, string(data))
			require.Equal(t, test.gasLimit, proposerConfig.GasLimit)

			for _, logEntry := range test.logEntries {
				require.True(t, capture.HasLog(logEntry), "missing log entry %v in %v", logEntry, capture.Entries())
			}
			if test.logOnce != "" {
				count := 0
				for _, entry := range capture.Entries() {
					if entry["message"] == test.logOnce && entry["level"] == "warn" {
						count++
					}
				}
				require.Equal(t, 1, count)
			}
			if test.notInLogs != "" {
				require.NotContains(t, fmt.Sprint(capture.Entries()), test.notInLogs)
			}
		})
	}
}
