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

package standard

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/blockrelay"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/attestantio/vouch/testutil"
	"github.com/attestantio/vouch/util"
	zerologger "github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
)

func TestBuilderConfigRejectsNilBuilder(t *testing.T) {
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service := &Service{
		executionConfigProvider: &builderConfigProvider{config: &beaconblockproposer.ProposerConfig{
			EPBSBuilderConfig: &beaconblockproposer.EPBSBuilderConfig{
				BuilderBoostFactor: 100,
				Builders:           []*beaconblockproposer.EPBSBuilder{nil},
			},
		}},
		builderRequestAuthSigner: builderConfigSigner{},
	}

	duty := beaconblockproposer.NewDuty(1, 0)
	duty.SetAccount(accounts[1])
	config, err := service.builderConfig(context.Background(), duty)
	require.Nil(t, config)
	require.EqualError(t, err, "direct builder 0 is missing")
}

type builderConfigProvider struct {
	config *beaconblockproposer.ProposerConfig
}

func (p *builderConfigProvider) ProposerConfig(context.Context, e2wtypes.Account, phase0.BLSPubKey) (*beaconblockproposer.ProposerConfig, error) {
	return p.config, nil
}

func TestBuilderConfigBindsAuthToEachDutySlot(t *testing.T) {
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	signer := &recordingBuilderConfigSigner{}
	service := &Service{
		executionConfigProvider: &builderConfigProvider{config: &beaconblockproposer.ProposerConfig{
			EPBSBuilderConfig: &beaconblockproposer.EPBSBuilderConfig{
				BuilderBoostFactor: 100,
				Builders:           []*beaconblockproposer.EPBSBuilder{{URL: "https://builder.example", AuthData: []byte{0x12}}},
			},
		}},
		builderRequestAuthSigner: signer,
	}

	for _, slot := range []phase0.Slot{1, 2} {
		duty := beaconblockproposer.NewDuty(slot, 0)
		duty.SetAccount(accounts[1])
		config, err := service.builderConfig(context.Background(), duty)
		require.NoError(t, err)
		require.Equal(t, slot, config.Builders[0].Auth.Message.Slot)
	}
	require.Equal(t, []phase0.Slot{1, 2}, signer.slots)
}

// TestBuilderConfigSignsDecodedAuthData follows a direct builder from its JSON to the signer: an omitted
// auth_data reaches the signer as the bytes of the URL hostname, and an explicit one reaches it unchanged.
func TestBuilderConfigSignsDecodedAuthData(t *testing.T) {
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, testutil.TestAccountKey)
	require.NoError(t, err)
	account := accounts[1]

	tests := []struct {
		name     string
		authData string
		expected []byte
	}{
		{name: "Omitted", expected: []byte("builder.example.com")},
		{name: "Explicit", authData: `"auth_data":"0xdeadbeef",`, expected: []byte{0xde, 0xad, 0xbe, 0xef}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := fmt.Sprintf(`{"version":2,"epbs_builder_config":{"builders":[{"url":"HTTPS://Builder.Example.com:8443/bids?x=1",%s"builder_pubkeys":[],"max_execution_payment":"0"}]}}`, test.authData)
			executionConfig, err := blockrelay.UnmarshalJSON([]byte(input))
			require.NoError(t, err)
			proposerConfig, err := executionConfig.ProposerConfig(context.Background(), account, util.ValidatorPubkey(account),
				beaconblockproposer.Fallbacks{GasLimit: 30_000_000, BuilderBoostFactor: 100})
			require.NoError(t, err)

			signer := &recordingBuilderConfigSigner{}
			service := &Service{
				executionConfigProvider:  &builderConfigProvider{config: proposerConfig},
				builderRequestAuthSigner: signer,
			}
			duty := beaconblockproposer.NewDuty(1, 0)
			duty.SetAccount(account)
			config, err := service.builderConfig(context.Background(), duty)
			require.NoError(t, err)

			require.Equal(t, [][]byte{test.expected}, signer.data)
			require.Len(t, config.Builders, 1)
			require.Equal(t, test.expected, config.Builders[0].Auth.Message.Data)
		})
	}
}

func TestBuilderConfigDropsDirectBuildersOnSigningFailure(t *testing.T) {
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	capture := logger.NewLogCapture()
	authData := []byte("private-auth-value")
	service := &Service{
		log: zerologger.With().Logger(),
		executionConfigProvider: &builderConfigProvider{config: &beaconblockproposer.ProposerConfig{
			EPBSBuilderConfig: &beaconblockproposer.EPBSBuilderConfig{
				MinBid:             12345,
				BuilderBoostFactor: 80,
				Builders: []*beaconblockproposer.EPBSBuilder{{
					URL:      "https://builder.example",
					AuthData: authData,
				}},
			},
		}},
		builderRequestAuthSigner: builderConfigSigner{err: errors.New("signer unavailable")},
	}
	duty := beaconblockproposer.NewDuty(1, 0)
	duty.SetAccount(accounts[1])

	config, err := service.builderConfig(context.Background(), duty)
	require.NoError(t, err)
	require.Equal(t, &gloas.BuilderConfig{
		MinBid:             12345,
		BuilderBoostFactor: 80,
		Builders:           []*gloas.BuilderEntry{},
	}, config)
	require.True(t, capture.HasLog(map[string]any{
		"message": "Failed to sign direct-builder request authorization; proposing without direct builders",
		"error":   "failed to sign direct-builder request authorization: signer unavailable",
	}))
	entries := fmt.Sprint(capture.Entries())
	require.NotContains(t, entries, string(authData))
	require.NotContains(t, entries, hex.EncodeToString(authData))
}

type builderConfigSigner struct {
	err error
}

func (s builderConfigSigner) SignBuilderRequestAuth(context.Context, e2wtypes.Account, *gloas.BuilderRequestAuth) (phase0.BLSSignature, error) {
	return phase0.BLSSignature{}, s.err
}

// recordingBuilderConfigSigner is not safe for concurrent signing, so a test that uses it has one builder.
type recordingBuilderConfigSigner struct {
	slots []phase0.Slot
	data  [][]byte
}

func (s *recordingBuilderConfigSigner) SignBuilderRequestAuth(_ context.Context, _ e2wtypes.Account, auth *gloas.BuilderRequestAuth) (phase0.BLSSignature, error) {
	s.slots = append(s.slots, auth.Slot)
	s.data = append(s.data, append([]byte(nil), auth.Data...))
	return phase0.BLSSignature{}, nil
}

func TestBuilderConfigSignsBuildersConcurrently(t *testing.T) {
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	builders := make([]*beaconblockproposer.EPBSBuilder, 4)
	for i := range builders {
		builders[i] = &beaconblockproposer.EPBSBuilder{URL: fmt.Sprintf("https://builder%d.example", i), AuthData: []byte{byte(i)}}
	}
	signer := newBarrierBuilderConfigSigner(len(builders))
	service := &Service{
		executionConfigProvider: &builderConfigProvider{config: &beaconblockproposer.ProposerConfig{
			EPBSBuilderConfig: &beaconblockproposer.EPBSBuilderConfig{BuilderBoostFactor: 100, Builders: builders},
		}},
		builderRequestAuthSigner: signer,
	}
	duty := beaconblockproposer.NewDuty(1, 0)
	duty.SetAccount(accounts[1])

	// Each signature is released only once every builder is being signed, so serial signing times out.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	config, err := service.builderConfig(ctx, duty)
	require.NoError(t, err)
	require.Len(t, config.Builders, len(builders))
	for i, entry := range config.Builders {
		require.Equal(t, fmt.Sprintf("https://builder%d.example", i), string(entry.URL))
		require.Equal(t, phase0.BLSSignature{byte(i)}, entry.Auth.Signature)
	}
}

// barrierBuilderConfigSigner blocks each call until all expected calls are in flight, and
// signs with the first byte of the auth data so entries can be matched to builders.
type barrierBuilderConfigSigner struct {
	mu       sync.Mutex
	pending  int
	released chan struct{}
}

func newBarrierBuilderConfigSigner(expected int) *barrierBuilderConfigSigner {
	return &barrierBuilderConfigSigner{pending: expected, released: make(chan struct{})}
}

func (s *barrierBuilderConfigSigner) SignBuilderRequestAuth(ctx context.Context, _ e2wtypes.Account, auth *gloas.BuilderRequestAuth) (phase0.BLSSignature, error) {
	s.mu.Lock()
	s.pending--
	if s.pending == 0 {
		close(s.released)
	}
	s.mu.Unlock()
	select {
	case <-s.released:
		return phase0.BLSSignature{auth.Data[0]}, nil
	case <-ctx.Done():
		return phase0.BLSSignature{}, ctx.Err()
	}
}

func TestBuilderConfigStopsSigningOnFirstFailure(t *testing.T) {
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	service := &Service{
		log: zerologger.With().Logger(),
		executionConfigProvider: &builderConfigProvider{config: &beaconblockproposer.ProposerConfig{
			EPBSBuilderConfig: &beaconblockproposer.EPBSBuilderConfig{BuilderBoostFactor: 100, Builders: []*beaconblockproposer.EPBSBuilder{
				{URL: "https://failing.example", AuthData: []byte{0x00}},
				{URL: "https://stalled.example", AuthData: []byte{0x01}},
			}},
		}},
		builderRequestAuthSigner: failOrStallBuilderConfigSigner{},
	}
	duty := beaconblockproposer.NewDuty(1, 0)
	duty.SetAccount(accounts[1])

	done := make(chan *gloas.BuilderConfig, 1)
	go func() {
		config, err := service.builderConfig(t.Context(), duty)
		assert.NoError(t, err)
		done <- config
	}()
	select {
	case config := <-done:
		require.Empty(t, config.Builders)
	case <-time.After(time.Second):
		require.Fail(t, "a stalled signer held up the proposal after another signer failed")
	}
}

// failOrStallBuilderConfigSigner fails for auth data 0x00 and otherwise waits for cancellation.
type failOrStallBuilderConfigSigner struct{}

func (failOrStallBuilderConfigSigner) SignBuilderRequestAuth(ctx context.Context, _ e2wtypes.Account, auth *gloas.BuilderRequestAuth) (phase0.BLSSignature, error) {
	if auth.Data[0] == 0x00 {
		return phase0.BLSSignature{}, errors.New("signer unavailable")
	}
	<-ctx.Done()

	return phase0.BLSSignature{}, ctx.Err()
}
