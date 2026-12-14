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
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/attestantio/go-block-relay/types"
	builderapi "github.com/attestantio/go-builder-client/api"
	apiv1 "github.com/attestantio/go-builder-client/api/v1"
	consensusclient "github.com/attestantio/go-eth2-client"
	consensusapi "github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/chaintime"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	"github.com/attestantio/vouch/util"
	"github.com/rs/zerolog"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	e2types "github.com/wealdtech/go-eth2-types/v2"
	keystorev4 "github.com/wealdtech/go-eth2-wallet-encryptor-keystorev4"
	nd "github.com/wealdtech/go-eth2-wallet-nd/v2"
	scratch "github.com/wealdtech/go-eth2-wallet-store-scratch"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
	"golang.org/x/sync/semaphore"
)

// epochChainTime is a chain time that stands at a settable epoch.  Only the current epoch is available; asking
// for anything else is a fault in the test.
type epochChainTime struct {
	chaintime.Service
	epoch atomic.Uint64
}

func (c *epochChainTime) CurrentEpoch() phase0.Epoch { return phase0.Epoch(c.epoch.Load()) }

// countingSigner counts the registrations it is asked to sign, and can act as it signs.
type countingSigner struct {
	signed atomic.Int32
	onSign func()
}

func (s *countingSigner) SignValidatorRegistration(_ context.Context,
	_ e2wtypes.Account,
	_ *builderapi.VersionedValidatorRegistration,
) (
	phase0.BLSSignature,
	error,
) {
	s.signed.Add(1)
	if s.onSign != nil {
		s.onSign()
	}

	return phase0.BLSSignature{}, nil
}

// countingBeaconNode is a beacon node that counts the validator registrations it is sent.
type countingBeaconNode struct {
	submissions atomic.Int32
}

func (*countingBeaconNode) Name() string    { return "counting" }
func (*countingBeaconNode) Address() string { return "http://beacon.example" }
func (*countingBeaconNode) IsActive() bool  { return true }
func (*countingBeaconNode) IsSynced() bool  { return true }

func (n *countingBeaconNode) SubmitValidatorRegistrations(_ context.Context, _ []*consensusapi.VersionedSignedValidatorRegistration) error {
	n.submissions.Add(1)

	return nil
}

// countingRelayConfig is an execution configuration provider that gives every validator one relay, and can act
// as it is asked.
type countingRelayConfig struct {
	relay     string
	onRequest func()
	requests  atomic.Int32
}

func (p *countingRelayConfig) ProposerConfig(_ context.Context,
	_ e2wtypes.Account,
	_ phase0.BLSPubKey,
) (
	*beaconblockproposer.ProposerConfig,
	error,
) {
	p.requests.Add(1)
	if p.onRequest != nil {
		p.onRequest()
	}

	return &beaconblockproposer.ProposerConfig{
		FeeRecipient: bellatrix.ExecutionAddress{0x01},
		GasLimit:     60000000,
		Relays: []*beaconblockproposer.RelayConfig{
			{Address: p.relay, FeeRecipient: bellatrix.ExecutionAddress{0x01}, GasLimit: 60000000},
		},
	}, nil
}

// countingAccounts is a validating accounts provider that counts the requests for accounts.
type countingAccounts struct {
	*mockaccountmanager.ValidatingAccountsProvider
	requests atomic.Int32
}

func (a *countingAccounts) ValidatingAccountsForEpoch(ctx context.Context, epoch phase0.Epoch) (map[phase0.ValidatorIndex]e2wtypes.Account, error) {
	a.requests.Add(1)

	return a.ValidatingAccountsProvider.ValidatingAccountsForEpoch(ctx, epoch)
}

// registrationsFixture is a block relay service with everything that can receive a registration counted.
type registrationsFixture struct {
	service    *Service
	chainTime  *epochChainTime
	signer     *countingSigner
	beaconNode *countingBeaconNode
	config     *countingRelayConfig
	accounts   *countingAccounts
	account    e2wtypes.Account
	// relayRequests is the number of requests that the relay has received.
	relayRequests atomic.Int32
	// onRelayRequest runs when the relay receives a request.
	onRelayRequest func()
}

func newRegistrationsFixture(t *testing.T, currentEpoch phase0.Epoch, forkEpoch phase0.Epoch) *registrationsFixture {
	t.Helper()
	ctx := context.Background()

	// The relay client takes its timeout from the configuration, which Vouch fills with defaults when it starts.
	viper.Reset()
	util.SetBuilderClientTimeoutDefaults()
	t.Cleanup(viper.Reset)

	f := &registrationsFixture{
		chainTime:  &epochChainTime{},
		signer:     &countingSigner{},
		beaconNode: &countingBeaconNode{},
	}
	f.chainTime.epoch.Store(uint64(currentEpoch))

	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.relayRequests.Add(1)
		if f.onRelayRequest != nil {
			f.onRelayRequest()
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(relay.Close)
	f.config = &countingRelayConfig{relay: relay.URL}

	require.NoError(t, e2types.InitBLS())
	wallet, err := nd.CreateWallet(ctx, "Test wallet", scratch.New(), keystorev4.New())
	require.NoError(t, err)
	require.NoError(t, wallet.(e2wtypes.WalletLocker).Unlock(ctx, nil))
	key, err := e2types.GenerateBLSPrivateKey()
	require.NoError(t, err)
	f.account, err = wallet.(e2wtypes.WalletAccountImporter).ImportAccount(ctx, "Interop 0", key.Marshal(), []byte("pass"))
	require.NoError(t, err)
	f.accounts = &countingAccounts{ValidatingAccountsProvider: mockaccountmanager.NewValidatingAccountsProvider()}
	f.accounts.AddAccount(1, f.account)

	f.service = &Service{
		log:                         zerolog.Nop(),
		monitor:                     nullmetrics.New(),
		validatingAccountsProvider:  f.accounts,
		executionConfigProvider:     f.config,
		chainTime:                   f.chainTime,
		fallbackFeeRecipient:        bellatrix.ExecutionAddress{0x01},
		validatorRegistrationSigner: f.signer,
		secondaryValidatorRegistrationsSubmitters: []consensusclient.ValidatorRegistrationsSubmitter{f.beaconNode},
		latestValidatorRegistrations:              make(map[phase0.BLSPubKey]phase0.Root),
		signedValidatorRegistrations:              make(map[phase0.Root]*apiv1.SignedValidatorRegistration),
		releaseVersion:                            "test",
		controlledValidators:                      make(map[phase0.BLSPubKey]struct{}),
		activitySem:                               semaphore.NewWeighted(1),
		gloasForkEpoch:                            forkEpoch,
	}

	return f
}

// registrationPaths are the ways in which a registration leaves the block relay.
var registrationPaths = []struct {
	name string
	// run sends registrations along the path.
	run func(ctx context.Context, t *testing.T, f *registrationsFixture)
	// fetchesAccounts is true if the path looks up the validating accounts, as opposed to being given them.
	fetchesAccounts bool
	// signs is true if the path signs registrations, as opposed to forwarding those that a beacon node signed.
	signs bool
	// reachesBeaconNodes is true if the path submits registrations to the beacon nodes as well as the relays.
	reachesBeaconNodes bool
}{
	{
		name: "PeriodicJob",
		run: func(ctx context.Context, _ *testing.T, f *registrationsFixture) {
			f.service.submitValidatorRegistrations(ctx)
		},
		fetchesAccounts:    true,
		signs:              true,
		reachesBeaconNodes: true,
	},
	{
		name: "DirectSubmission",
		run: func(ctx context.Context, t *testing.T, f *registrationsFixture) {
			require.NoError(t, f.service.SubmitValidatorRegistrations(ctx, map[phase0.ValidatorIndex]e2wtypes.Account{1: f.account}))
		},
		signs:              true,
		reachesBeaconNodes: true,
	},
	{
		name: "Listener",
		run: func(ctx context.Context, t *testing.T, f *registrationsFixture) {
			// A validator that Vouch does not control, whose registration a beacon node forwards.
			_, err := f.service.ValidatorRegistrations(ctx, []*types.SignedValidatorRegistration{{
				Message: &types.ValidatorRegistration{FeeRecipient: bellatrix.ExecutionAddress{0x02}, GasLimit: 60000000, Pubkey: phase0.BLSPubKey{0x03}},
			}})
			require.NoError(t, err)
		},
	},
}

// TestRegistrationsStopAtGloasFork shows that from the Gloas fork epoch no registration is signed or sent, on any
// of the ways in which one leaves the block relay.  The chain is at epoch 5.
func TestRegistrationsStopAtGloasFork(t *testing.T) {
	const currentEpoch = phase0.Epoch(5)

	forks := []struct {
		name      string
		forkEpoch phase0.Epoch
		// stopped is true if the fork has been reached.
		stopped bool
	}{
		{name: "ForkNotScheduled", forkEpoch: chaintime.FarFutureEpoch},
		{name: "ForkNextEpoch", forkEpoch: currentEpoch + 1},
		{name: "ForkThisEpoch", forkEpoch: currentEpoch, stopped: true},
		{name: "ForkLastEpoch", forkEpoch: currentEpoch - 1, stopped: true},
		{name: "ForkAtGenesis", forkEpoch: 0, stopped: true},
	}

	for _, path := range registrationPaths {
		for _, fork := range forks {
			t.Run(path.name+"/"+fork.name, func(t *testing.T) {
				f := newRegistrationsFixture(t, currentEpoch, fork.forkEpoch)

				path.run(context.Background(), t, f)

				accountRequests, configRequests, signed, relayRequests, beaconNodeSubmissions := int32(0), int32(0), int32(0), int32(0), int32(0)
				if !fork.stopped {
					configRequests = 1
					relayRequests = 1
					if path.fetchesAccounts {
						accountRequests = 1
					}
					if path.signs {
						signed = 1
					}
					if path.reachesBeaconNodes {
						beaconNodeSubmissions = 1
					}
				}
				require.Equal(t, accountRequests, f.accounts.requests.Load(), "requests for the validating accounts")
				require.Equal(t, configRequests, f.config.requests.Load(), "requests for the execution configuration")
				require.Equal(t, signed, f.signer.signed.Load(), "registrations signed")
				require.Equal(t, relayRequests, f.relayRequests.Load(), "requests to the relay")
				require.Equal(t, beaconNodeSubmissions, f.beaconNode.submissions.Load(), "submissions to the beacon node")
			})
		}
	}
}

// TestRegistrationsStopWhenForkArrivesDuringRun shows that the fork is checked again right before each submission,
// as a run that started before the fork can reach the submission after it.
func TestRegistrationsStopWhenForkArrivesDuringRun(t *testing.T) {
	const forkEpoch = phase0.Epoch(6)

	tests := []struct {
		name string
		// arrive makes the fork arrive when the registration is at the given point.
		arrive func(f *registrationsFixture, arrive func())
		// paths are those that pass the point.
		paths []string
		// Counts that remain once the fork arrives.
		signed                int32
		relayRequests         int32
		beaconNodeSubmissions int32
	}{
		{
			name:   "AfterSigning",
			arrive: func(f *registrationsFixture, arrive func()) { f.signer.onSign = arrive },
			paths:  []string{"PeriodicJob", "DirectSubmission"},
			signed: 1,
		},
		{
			name:   "AfterObtainingExecutionConfiguration",
			arrive: func(f *registrationsFixture, arrive func()) { f.config.onRequest = arrive },
			paths:  []string{"Listener"},
		},
		{
			name:                  "AfterSubmittingToRelay",
			arrive:                func(f *registrationsFixture, arrive func()) { f.onRelayRequest = arrive },
			paths:                 []string{"PeriodicJob", "DirectSubmission"},
			signed:                1,
			relayRequests:         1,
			beaconNodeSubmissions: 0,
		},
	}

	for _, test := range tests {
		for _, path := range registrationPaths {
			if !slices.Contains(test.paths, path.name) {
				continue
			}
			t.Run(test.name+"/"+path.name, func(t *testing.T) {
				f := newRegistrationsFixture(t, forkEpoch-1, forkEpoch)
				test.arrive(f, func() { f.chainTime.epoch.Store(uint64(forkEpoch)) })

				path.run(context.Background(), t, f)

				require.Equal(t, test.signed, f.signer.signed.Load(), "registrations signed")
				require.Equal(t, test.relayRequests, f.relayRequests.Load(), "requests to the relay")
				require.Equal(t, test.beaconNodeSubmissions, f.beaconNode.submissions.Load(), "submissions to the beacon node")
			})
		}
	}
}
