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
	"errors"
	"testing"

	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestStableProviderName(t *testing.T) {
	viper.Set("beacon-node-addresses", []string{"https://node-a.example:5052", "https://node-b.example:5052"})
	t.Cleanup(func() { viper.Reset() })

	tests := []struct {
		name     string
		provider string
		expected string
	}{
		{name: "FirstProvider", provider: "https://node-a.example:5052", expected: "beacon-1"},
		{name: "SecondProvider", provider: "https://node-b.example:5052", expected: "beacon-2"},
		{name: "UnavailableProvider", provider: "https://node-c.example:5052", expected: "beacon-unknown"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.expected, beaconblockproposer.StableProviderName(test.provider))
		})
	}
}

func TestStableProviderNameWithNormalizedAddress(t *testing.T) {
	viper.Set("beacon-node-addresses", []string{"node-a.example:5052"})
	t.Cleanup(func() { viper.Reset() })

	require.Equal(t, "beacon-1", beaconblockproposer.StableProviderName("http://node-a.example:5052"))
}

func TestStableProviderNameWithStrategyOverride(t *testing.T) {
	viper.Set("beacon-node-addresses", []string{"https://default.example:5052"})
	viper.Set("strategies.beaconblockproposal.best.beacon-node-addresses", []string{"https://node-b.example:5052", "https://node-a.example:5052"})
	t.Cleanup(func() { viper.Reset() })

	require.Equal(t, "beacon-2", beaconblockproposer.StableProviderName("https://node-b.example:5052"))
	require.Equal(t, "beacon-3", beaconblockproposer.StableProviderName("https://node-a.example:5052"))
	require.Equal(t, "stable-provider", beaconblockproposer.StableProviderName("stable-provider"))
}

func TestSafeError(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		sensitive []string
		expected  string
	}{
		{
			name:     "Plain",
			err:      errors.New("request failed"),
			expected: "request failed",
		},
		{
			name:     "URL",
			err:      errors.New("request to https://user:secret@example.com/path?token=secret failed"),
			expected: "request to <redacted> failed",
		},
		{
			name:      "ConfiguredEndpoint",
			err:       errors.New("dial user:secret@example.com failed"),
			sensitive: []string{"user:secret@example.com"},
			expected:  "dial <redacted> failed",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.expected, beaconblockproposer.SafeError(test.err, test.sensitive...))
		})
	}
}

func TestBuilderURL(t *testing.T) {
	tests := []struct {
		name     string
		metadata map[string]any
		expected string
	}{
		{
			name:     "Header",
			metadata: map[string]any{"Eth-Builder-Url": "https://builder.example", "Eth-Consensus-Version": "gloas"},
			expected: "https://builder.example",
		},
		{
			name:     "NoBuilderURL",
			metadata: map[string]any{"Eth-Consensus-Version": "gloas"},
		},
		{
			name:     "OtherCasing",
			metadata: map[string]any{"eth-builder-url": "https://builder.example"},
			expected: "https://builder.example",
		},
		{
			name:     "EmptyHeaderOtherCasing",
			metadata: map[string]any{"Eth-Builder-Url": "", "eth-builder-url": "https://builder.example"},
			expected: "https://builder.example",
		},
		{
			// The response body's top-level keys are merged into the metadata, so another
			// spelling can carry a different value; the header wins.
			name: "ConflictingSpellings",
			metadata: map[string]any{
				"Eth-Builder-Url": "https://header.example",
				"eth-builder-url": "https://body.example",
				"ETH-BUILDER-URL": "https://other.example",
			},
			expected: "https://header.example",
		},
		{
			// Without the header, other spellings are checked in sorted key order.
			name: "ConflictingSpellingsNoHeader",
			metadata: map[string]any{
				"eth-builder-url": "https://lower.example",
				"ETH-BUILDER-URL": "https://upper.example",
			},
			expected: "https://upper.example",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// Map iteration order is random, so repeat to catch an order-dependent answer.
			for range 64 {
				require.Equal(t, test.expected, beaconblockproposer.BuilderURL(test.metadata))
				require.Equal(t, test.expected != "", beaconblockproposer.BuilderURLPresent(test.metadata))
			}
		})
	}
}
