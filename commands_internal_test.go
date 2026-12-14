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
	"testing"

	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/blockrelay"
	"github.com/stretchr/testify/require"
	e2types "github.com/wealdtech/go-eth2-types/v2"
	keystorev4 "github.com/wealdtech/go-eth2-wallet-encryptor-keystorev4"
	nd "github.com/wealdtech/go-eth2-wallet-nd/v2"
	scratch "github.com/wealdtech/go-eth2-wallet-store-scratch"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
)

// stubProvider is an execution configuration provider that returns what it is given, and keeps what it is asked.
type stubProvider struct {
	config  *beaconblockproposer.ProposerConfig
	err     error
	account e2wtypes.Account
	pubkey  phase0.BLSPubKey
}

func (p *stubProvider) ProposerConfig(_ context.Context,
	account e2wtypes.Account,
	pubkey phase0.BLSPubKey,
) (
	*beaconblockproposer.ProposerConfig,
	error,
) {
	p.account = account
	p.pubkey = pubkey

	return p.config, p.err
}

// asProvider returns the stub as a provider, or a nil provider if there is no stub.
func asProvider(stub *stubProvider) blockrelay.ExecutionConfigProvider {
	if stub == nil {
		return nil
	}

	return stub
}

// newTestAccount creates an account with a random key.
func newTestAccount(t *testing.T) e2wtypes.Account {
	t.Helper()
	ctx := context.Background()

	require.NoError(t, e2types.InitBLS())
	wallet, err := nd.CreateWallet(ctx, "Test wallet", scratch.New(), keystorev4.New())
	require.NoError(t, err)
	require.NoError(t, wallet.(e2wtypes.WalletLocker).Unlock(ctx, nil))
	key, err := e2types.GenerateBLSPrivateKey()
	require.NoError(t, err)
	account, err := wallet.(e2wtypes.WalletAccountImporter).ImportAccount(ctx, "Interop 0", key.Marshal(), []byte("pass"))
	require.NoError(t, err)

	return account
}

func TestProposerConfigsJSON(t *testing.T) {
	blockRelayConfig := &beaconblockproposer.ProposerConfig{
		FeeRecipient: bellatrix.ExecutionAddress{0x01},
		GasLimit:     60000000,
		EPBSBuilderConfig: &beaconblockproposer.EPBSBuilderConfig{
			BuilderBoostFactor: 100,
		},
		Relays: []*beaconblockproposer.RelayConfig{
			{Address: "https://relay.example", FeeRecipient: bellatrix.ExecutionAddress{0x01}, GasLimit: 60000000},
		},
	}
	builderConfig := &beaconblockproposer.ProposerConfig{
		FeeRecipient: bellatrix.ExecutionAddress{0x02},
		GasLimit:     200000000,
		EPBSBuilderConfig: &beaconblockproposer.EPBSBuilderConfig{
			MinBid:             5,
			BuilderBoostFactor: 120,
			Builders: []*beaconblockproposer.EPBSBuilder{
				{URL: "https://builder.example", AuthData: []byte{0xde, 0xad, 0xbe, 0xef}, BuilderBoostFactor: 120},
			},
		},
		Relays: []*beaconblockproposer.RelayConfig{},
	}

	const (
		blockRelayJSON = `{"fee_recipient":"0x0100000000000000000000000000000000000000","gas_limit":"60000000","epbs_builder_config":{"min_bid":"0","builder_boost_factor":100,"builders":[]},"relays":[{"address":"https://relay.example","fee_recipient":"0x0100000000000000000000000000000000000000","gas_limit":"60000000"}]}`
		// The authorization data of the builder is redacted.
		builderConfigJSON = `{"fee_recipient":"0x0200000000000000000000000000000000000000","gas_limit":"200000000","epbs_builder_config":{"min_bid":"5","builder_boost_factor":120,"builders":[{"url":"https://builder.example","auth_data":"redacted","builder_pubkeys":[],"max_execution_payment":"0","min_bid":"0","builder_boost_factor":120}]},"relays":[]}`
	)

	tests := []struct {
		name          string
		blockRelay    *stubProvider
		builderConfig *stubProvider
		expected      string
		err           string
	}{
		{
			name:          "BothSources",
			blockRelay:    &stubProvider{config: blockRelayConfig},
			builderConfig: &stubProvider{config: builderConfig},
			expected:      `{"blockrelay":` + blockRelayJSON + `,"builderconfig":` + builderConfigJSON + `}`,
		},
		{
			name:       "BlockRelayOnly",
			blockRelay: &stubProvider{config: blockRelayConfig},
			expected:   `{"blockrelay":` + blockRelayJSON + `}`,
		},
		{
			name:          "BuilderConfigOnly",
			builderConfig: &stubProvider{config: builderConfig},
			expected:      `{"builderconfig":` + builderConfigJSON + `}`,
		},
		{
			name:          "BlockRelayError",
			blockRelay:    &stubProvider{err: errors.New("no configuration")},
			builderConfig: &stubProvider{config: builderConfig},
			err:           "block relay: no configuration",
		},
		{
			name:          "BuilderConfigError",
			blockRelay:    &stubProvider{config: blockRelayConfig},
			builderConfig: &stubProvider{err: errors.New("no configuration")},
			err:           "builder configuration: no configuration",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			account := newTestAccount(t)
			pubkey := phase0.BLSPubKey{0x03}

			data, err := proposerConfigsJSON(context.Background(), account, pubkey, asProvider(test.blockRelay), asProvider(test.builderConfig))
			if test.err != "" {
				require.EqualError(t, err, test.err)

				return
			}
			require.NoError(t, err)
			require.Equal(t, test.expected, string(data))
			require.NotContains(t, string(data), "deadbeef")

			// Each source is asked about the validator.
			for _, provider := range []*stubProvider{test.blockRelay, test.builderConfig} {
				if provider != nil {
					require.Equal(t, account, provider.account)
					require.Equal(t, pubkey, provider.pubkey)
				}
			}
		})
	}
}
