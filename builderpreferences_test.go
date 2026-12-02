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
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	nethttp "net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	mocketh2client "github.com/attestantio/go-eth2-client/mock"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/mock"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	standardbeaconblockproposer "github.com/attestantio/vouch/services/beaconblockproposer/standard"
	standardchaintime "github.com/attestantio/vouch/services/chaintime/standard"
	"github.com/attestantio/vouch/services/metrics/null"
	mocksigner "github.com/attestantio/vouch/services/signer/mock"
	"github.com/attestantio/vouch/services/submitter"
	"github.com/attestantio/vouch/testutil"
	"github.com/attestantio/vouch/util"
	"github.com/rs/zerolog"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
)

// TestBuilderPreferencesReachEveryBuilderThroughABeaconNode publishes builder preferences ahead of
// a proposal through the multinode submitter.  One beacon node lacks the route; the other must
// receive one entry per direct builder.
func TestBuilderPreferencesReachEveryBuilderThroughABeaconNode(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	var received []*gloas.BuilderPreferencesEntry
	newServer := func(serveBuilderPreferences bool) *httptest.Server {
		return httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
			switch r.URL.Path {
			case "/eth/v1/node/version":
				_, _ = w.Write([]byte(`{"data":{"version":"test"}}`))
			case "/eth/v1/node/syncing":
				_, _ = w.Write([]byte(`{"data":{"is_syncing":false,"is_optimistic":false,"el_offline":false,"head_slot":"1","sync_distance":"0"}}`))
			case "/eth/v1/config/spec":
				// The client falls back to the mainnet preferences limit without a spec.
				w.WriteHeader(nethttp.StatusNotFound)
			case "/eth/v1/validator/builder_preferences":
				assert.Equal(t, nethttp.MethodPost, r.Method)
				if !serveBuilderPreferences {
					w.WriteHeader(nethttp.StatusNotFound)
					return
				}
				body, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				entries, err := decodeBuilderPreferences(r.Header.Get("Content-Type"), body)
				if !assert.NoError(t, err) {
					w.WriteHeader(nethttp.StatusBadRequest)
					return
				}
				mu.Lock()
				received = append(received, entries...)
				mu.Unlock()
			default:
				t.Errorf("unexpected request %s", r.URL.Path)
				w.WriteHeader(nethttp.StatusNotFound)
			}
		}))
	}
	withoutRoute := newServer(false)
	defer withoutRoute.Close()
	withRoute := newServer(true)
	defer withRoute.Close()

	viper.Set("timeout", time.Second)
	viper.Set("eth2client.timeout", time.Second)
	viper.Set("process-concurrency", int64(1))
	viper.Set("beacon-node-addresses", []string{withoutRoute.URL})
	viper.Set("strategies.beaconblockproposal.beacon-node-addresses", []string{withoutRoute.URL, withRoute.URL})
	t.Cleanup(func() {
		viper.Reset()
		knownClientsMu.Lock()
		delete(knownClients, withoutRoute.URL)
		delete(knownClients, withRoute.URL)
		knownClientsMu.Unlock()
	})

	client, err := mocketh2client.New(ctx)
	require.NoError(t, err)
	submitterSvc, err := startMultinodeSubmitter(ctx, null.New(), client)
	require.NoError(t, err)
	builderPreferencesSubmitter, ok := submitterSvc.(submitter.BuilderPreferencesSubmitter)
	require.True(t, ok)

	chainTime, err := standardchaintime.New(ctx,
		standardchaintime.WithLogLevel(zerolog.Disabled),
		standardchaintime.WithGenesisProvider(mock.NewGenesisProvider(time.Now())),
		standardchaintime.WithSpecProvider(mock.NewSpecProvider()),
	)
	require.NoError(t, err)
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)
	builders := []*beaconblockproposer.EPBSBuilder{
		{URL: "https://builder-a.example", AuthData: []byte{0x0a}, MaxExecutionPayment: 200_000_000_000},
		{URL: "https://builder-b.example", AuthData: []byte{0x0b}, MaxExecutionPayment: 1},
	}
	signerSvc := mocksigner.New()
	proposer, err := standardbeaconblockproposer.New(ctx,
		standardbeaconblockproposer.WithLogLevel(zerolog.Disabled),
		standardbeaconblockproposer.WithChainTime(chainTime),
		standardbeaconblockproposer.WithProposalDataProvider(client),
		standardbeaconblockproposer.WithExecutionConfigProvider(&staticBuildersConfigProvider{builders: builders}),
		standardbeaconblockproposer.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
		standardbeaconblockproposer.WithMonitor(null.New()),
		standardbeaconblockproposer.WithProposalSubmitter(submitterSvc.(submitter.ProposalSubmitter)),
		standardbeaconblockproposer.WithExecutionPayloadEnvelopeSubmitter(submitterSvc.(submitter.ExecutionPayloadEnvelopeSubmitter)),
		standardbeaconblockproposer.WithRANDAORevealSigner(signerSvc),
		standardbeaconblockproposer.WithBeaconBlockSigner(signerSvc),
		standardbeaconblockproposer.WithBuilderRequestAuthSigner(builderRequestAuthSigner{}),
		standardbeaconblockproposer.WithExecutionPayloadEnvelopeSigner(signerSvc),
		standardbeaconblockproposer.WithBlobSidecarSigner(signerSvc),
		standardbeaconblockproposer.WithBuilderPreferencesSubmitter(builderPreferencesSubmitter),
	)
	require.NoError(t, err)

	// The proposal is in the next epoch.
	proposalSlot := phase0.Slot(32)
	proposer.PublishBuilderPreferences(ctx, accounts[1], proposalSlot, builders)

	mu.Lock()
	entries := append([]*gloas.BuilderPreferencesEntry(nil), received...)
	mu.Unlock()
	require.Len(t, entries, len(builders))
	for i, entry := range entries {
		require.Equal(t, util.ValidatorPubkey(accounts[1]), entry.ProposerPubkey)
		require.Equal(t, builders[i].URL, string(entry.URL))
		require.Equal(t, builders[i].MaxExecutionPayment, entry.MaxExecutionPayment)
		require.Equal(t, proposalSlot, entry.Auth.Message.Slot)
		require.Equal(t, builders[i].AuthData, entry.Auth.Message.Data)
	}
}

type builderRequestAuthSigner struct{}

func (builderRequestAuthSigner) SignBuilderRequestAuth(context.Context, e2wtypes.Account, *gloas.BuilderRequestAuth) (phase0.BLSSignature, error) {
	return phase0.BLSSignature{0x01}, nil
}

type staticBuildersConfigProvider struct {
	builders []*beaconblockproposer.EPBSBuilder
}

func (p *staticBuildersConfigProvider) ProposerConfig(context.Context, e2wtypes.Account, phase0.BLSPubKey) (*beaconblockproposer.ProposerConfig, error) {
	return &beaconblockproposer.ProposerConfig{
		EPBSBuilderConfig: &beaconblockproposer.EPBSBuilderConfig{BuilderBoostFactor: 100, Builders: p.builders},
	}, nil
}

// decodeBuilderPreferences decodes a submitted list, which is SSZ unless sent as JSON.
func decodeBuilderPreferences(contentType string, body []byte) ([]*gloas.BuilderPreferencesEntry, error) {
	var entries []*gloas.BuilderPreferencesEntry
	if contentType == "application/json" {
		err := json.Unmarshal(body, &entries)
		return entries, err
	}
	// An SSZ list of variable-size elements: a 4-byte offset per element, then the elements.
	if len(body) < 4 {
		return nil, errors.New("short SSZ list")
	}
	count := int(binary.LittleEndian.Uint32(body)) / 4
	for i := range count {
		end := len(body)
		if i+1 < count {
			end = int(binary.LittleEndian.Uint32(body[4*(i+1):]))
		}
		entry := new(gloas.BuilderPreferencesEntry)
		if err := entry.UnmarshalSSZ(body[binary.LittleEndian.Uint32(body[4*i:]):end]); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}

	return entries, nil
}
