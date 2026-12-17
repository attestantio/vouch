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

package beaconblockproposer_test

import (
	"encoding/json"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/stretchr/testify/require"
)

func TestProposerConfigMarshalJSON(t *testing.T) {
	tests := []struct {
		name     string
		config   *beaconblockproposer.ProposerConfig
		expected string
	}{
		{
			name: "GasLimit",
			config: &beaconblockproposer.ProposerConfig{
				FeeRecipient: bellatrix.ExecutionAddress{0x01},
				GasLimit:     60000000,
				Relays:       []*beaconblockproposer.RelayConfig{},
			},
			expected: `{"fee_recipient":"0x0100000000000000000000000000000000000000","gas_limit":"60000000","relays":[]}`,
		},
		{
			name: "ZeroGasLimitIsStillShown",
			config: &beaconblockproposer.ProposerConfig{
				FeeRecipient: bellatrix.ExecutionAddress{0x01},
				Relays:       []*beaconblockproposer.RelayConfig{},
			},
			expected: `{"fee_recipient":"0x0100000000000000000000000000000000000000","gas_limit":"0","relays":[]}`,
		},
		{
			name: "GasLimitBeyondFloat64Precision",
			config: &beaconblockproposer.ProposerConfig{
				FeeRecipient: bellatrix.ExecutionAddress{0x01},
				GasLimit:     18446744073709551615,
				Relays:       []*beaconblockproposer.RelayConfig{},
			},
			expected: `{"fee_recipient":"0x0100000000000000000000000000000000000000","gas_limit":"18446744073709551615","relays":[]}`,
		},
		{
			name: "BuilderAuthRedacted",
			config: &beaconblockproposer.ProposerConfig{
				FeeRecipient: bellatrix.ExecutionAddress{0x02},
				GasLimit:     200000000,
				EPBSBuilderConfig: &beaconblockproposer.EPBSBuilderConfig{
					BuilderBoostFactor: 100,
					Builders: []*beaconblockproposer.EPBSBuilder{
						{URL: "https://builder.example", AuthData: []byte{0xde, 0xad, 0xbe, 0xef}},
					},
				},
				Relays: []*beaconblockproposer.RelayConfig{
					{Address: "https://relay.example", FeeRecipient: bellatrix.ExecutionAddress{0x03}, GasLimit: 30000000},
				},
			},
			expected: `{"fee_recipient":"0x0200000000000000000000000000000000000000","gas_limit":"200000000","epbs_builder_config":{"min_bid":"0","builder_boost_factor":100,"builders":[{"url":"https://builder.example","auth_data":"redacted","builder_pubkeys":[],"max_execution_payment":"0","min_bid":"0","builder_boost_factor":0}]},"relays":[{"address":"https://relay.example","fee_recipient":"0x0300000000000000000000000000000000000000","gas_limit":"30000000"}]}`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data, err := json.Marshal(test.config)
			require.NoError(t, err)
			require.Equal(t, test.expected, string(data))
			require.NotContains(t, string(data), "deadbeef")
			require.Equal(t, test.expected, test.config.String())
		})
	}
}
