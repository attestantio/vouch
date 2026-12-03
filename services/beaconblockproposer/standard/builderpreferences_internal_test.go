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
	"testing/synctest"
	"time"

	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/chaintime"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/attestantio/vouch/testutil"
	"github.com/attestantio/vouch/util"
	zerologger "github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
	"golang.org/x/sync/semaphore"
)

const builderPreferencesProposalSlot = phase0.Slot(40)

func builderPreferencesAccount(t *testing.T) e2wtypes.Account {
	t.Helper()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{1}, "0x25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866")
	require.NoError(t, err)

	return accounts[1]
}

func testBuilders(n int) []*beaconblockproposer.EPBSBuilder {
	builders := make([]*beaconblockproposer.EPBSBuilder, n)
	for i := range builders {
		builders[i] = &beaconblockproposer.EPBSBuilder{
			URL:                 fmt.Sprintf("https://builder%d.example/path", i),
			AuthData:            []byte{byte(i), 0xaa},
			MaxExecutionPayment: phase0.Gwei(1000 + i),
		}
	}

	return builders
}

func newBuilderPreferencesService(builders []*beaconblockproposer.EPBSBuilder,
	authSigner *countingBuilderRequestAuthSigner,
	preferencesSubmitter *recordingBuilderPreferencesSubmitter,
) (*Service, *builderConfigProvider, *slotChainTime) {
	provider := &builderConfigProvider{config: &beaconblockproposer.ProposerConfig{
		EPBSBuilderConfig: &beaconblockproposer.EPBSBuilderConfig{BuilderBoostFactor: 100, Builders: builders},
	}}
	clock := &slotChainTime{slot: builderPreferencesProposalSlot - 20}

	return &Service{
		log:                            zerologger.With().Logger(),
		chainTime:                      clock,
		executionConfigProvider:        provider,
		builderRequestAuthSigner:       authSigner,
		builderPreferencesSubmitter:    preferencesSubmitter,
		builderPreferences:             make(map[builderPreferenceKey]*builderPreference),
		builderPreferencesAttempts:     make(map[builderPreferencesDuty]phase0.Slot),
		builderPreferencesPublications: semaphore.NewWeighted(1),
	}, provider, clock
}

func TestPublishBuilderPreferencesSubmitsOneSignedEntryPerBuilder(t *testing.T) {
	account := builderPreferencesAccount(t)
	builders := testBuilders(2)
	authSigner := &countingBuilderRequestAuthSigner{}
	preferencesSubmitter := &recordingBuilderPreferencesSubmitter{}
	service, provider, _ := newBuilderPreferencesService(builders, authSigner, preferencesSubmitter)

	service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)

	require.Len(t, preferencesSubmitter.calls, 1)
	entries := preferencesSubmitter.calls[0]
	require.Len(t, entries, 2)
	for i, entry := range entries {
		require.Equal(t, util.ValidatorPubkey(account), entry.ProposerPubkey)
		require.Equal(t, builders[i].URL, string(entry.URL))
		require.Equal(t, builders[i].MaxExecutionPayment, entry.MaxExecutionPayment)
		require.Equal(t, builderPreferencesProposalSlot, entry.Auth.Message.Slot)
		require.Equal(t, builders[i].AuthData, entry.Auth.Message.Data)
		require.Equal(t, testSignature(builders[i].AuthData), entry.Auth.Signature)
	}
}

func TestPublishBuilderPreferencesMakesNoCallWithoutDirectBuilders(t *testing.T) {
	tests := []struct {
		name     string
		builders []*beaconblockproposer.EPBSBuilder
	}{
		{name: "NoBuilders"},
		{name: "EmptyBuilders", builders: []*beaconblockproposer.EPBSBuilder{}},
		{name: "MissingBuilder", builders: []*beaconblockproposer.EPBSBuilder{testBuilders(1)[0], nil}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authSigner := &countingBuilderRequestAuthSigner{}
			preferencesSubmitter := &recordingBuilderPreferencesSubmitter{}
			service, _, _ := newBuilderPreferencesService(nil, authSigner, preferencesSubmitter)

			service.PublishBuilderPreferences(context.Background(), builderPreferencesAccount(t), builderPreferencesProposalSlot, test.builders)

			require.Empty(t, preferencesSubmitter.calls)
			require.Empty(t, authSigner.signed())
		})
	}
}

func TestPublishBuilderPreferencesDisabledWithoutSubmitter(t *testing.T) {
	authSigner := &countingBuilderRequestAuthSigner{}
	service, provider, _ := newBuilderPreferencesService(testBuilders(1), authSigner, nil)
	service.builderPreferencesSubmitter = nil

	service.PublishBuilderPreferences(context.Background(), builderPreferencesAccount(t), builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)

	require.Empty(t, authSigner.signed())
}

func TestPublishBuilderPreferencesStopsAtTheProposalSlot(t *testing.T) {
	authSigner := &countingBuilderRequestAuthSigner{}
	preferencesSubmitter := &recordingBuilderPreferencesSubmitter{}
	service, provider, clock := newBuilderPreferencesService(testBuilders(1), authSigner, preferencesSubmitter)
	clock.slot = builderPreferencesProposalSlot

	service.PublishBuilderPreferences(context.Background(), builderPreferencesAccount(t), builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)

	require.Empty(t, preferencesSubmitter.calls)
	require.Empty(t, authSigner.signed())
}

func TestBuilderConfigReusesPreSignedAuth(t *testing.T) {
	account := builderPreferencesAccount(t)
	authSigner := &countingBuilderRequestAuthSigner{}
	preferencesSubmitter := &recordingBuilderPreferencesSubmitter{}
	service, provider, clock := newBuilderPreferencesService(testBuilders(3), authSigner, preferencesSubmitter)
	service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)
	require.Len(t, authSigner.signed(), 3)

	clock.slot = builderPreferencesProposalSlot
	duty := beaconblockproposer.NewDuty(builderPreferencesProposalSlot, 1)
	duty.SetAccount(account)
	config, err := service.builderConfig(context.Background(), duty)
	require.NoError(t, err)

	require.Len(t, authSigner.signed(), 3, "proposal path must not sign again")
	require.Len(t, config.Builders, 3)
	for i, entry := range config.Builders {
		require.Same(t, preferencesSubmitter.calls[0][i].Auth, entry.Auth)
	}
}

func TestBuilderConfigSignsOnlyEntriesChangedAfterPublish(t *testing.T) {
	account := builderPreferencesAccount(t)
	authSigner := &countingBuilderRequestAuthSigner{}
	builders := testBuilders(3)
	service, provider, _ := newBuilderPreferencesService(builders, authSigner, &recordingBuilderPreferencesSubmitter{})
	service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)
	require.Len(t, authSigner.signed(), 3)

	changed := []*beaconblockproposer.EPBSBuilder{
		builders[0],
		{URL: builders[1].URL, AuthData: []byte{0x11}, MaxExecutionPayment: builders[1].MaxExecutionPayment},
		{URL: "https://replacement.example", AuthData: builders[2].AuthData, MaxExecutionPayment: builders[2].MaxExecutionPayment},
	}
	provider.config.EPBSBuilderConfig.Builders = changed
	duty := beaconblockproposer.NewDuty(builderPreferencesProposalSlot, 1)
	duty.SetAccount(account)
	config, err := service.builderConfig(context.Background(), duty)
	require.NoError(t, err)

	signed := authSigner.signed()
	require.Len(t, signed, 5)
	require.ElementsMatch(t, [][]byte{changed[1].AuthData, changed[2].AuthData}, signed[3:])
	for i, entry := range config.Builders {
		require.Equal(t, changed[i].URL, string(entry.URL))
		require.Equal(t, changed[i].AuthData, entry.Auth.Message.Data)
		require.Equal(t, testSignature(changed[i].AuthData), entry.Auth.Signature)
	}
}

func TestPublishBuilderPreferencesSignsConcurrently(t *testing.T) {
	account := builderPreferencesAccount(t)
	builders := testBuilders(4)
	preferencesSubmitter := &recordingBuilderPreferencesSubmitter{}
	service, provider, _ := newBuilderPreferencesService(builders, nil, preferencesSubmitter)
	service.builderRequestAuthSigner = newBarrierBuilderConfigSigner(len(builders))

	// Each signature is released only once every builder is being signed, so serial signing times out.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	service.PublishBuilderPreferences(ctx, account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)

	require.Len(t, preferencesSubmitter.calls, 1)
	require.Len(t, preferencesSubmitter.calls[0], len(builders))
}

func TestPublishBuilderPreferencesLogsEachBuilderNotReached(t *testing.T) {
	account := builderPreferencesAccount(t)
	builders := testBuilders(3)
	capture := logger.NewLogCapture()
	preferencesSubmitter := &recordingBuilderPreferencesSubmitter{outcomes: []map[string]error{{
		"missing-route": errors.Join(errors.New("failed to submit builder preferences"), &api.Error{StatusCode: 404, Data: []byte("echo https://builder2.example")}),
		"rejecting": errors.Join(errors.New("failed to submit builder preferences"),
			&api.IndexedError{Failures: []api.IndexedFailure{{Index: 1, Message: "builder1 unreachable"}, {Index: 2, Message: "builder2 unreachable"}}},
			&api.Error{StatusCode: 400}),
	}}}
	authSigner := &countingBuilderRequestAuthSigner{}
	service, provider, clock := newBuilderPreferencesService(builders, authSigner, preferencesSubmitter)

	service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)

	require.False(t, capture.HasLog(map[string]any{"level": "warn", "builder": "builder0.example"}))
	for _, host := range []string{"builder1.example", "builder2.example"} {
		require.True(t, capture.HasLog(map[string]any{
			"level":         "warn",
			"message":       "Builder preferences did not reach direct builder",
			"builder":       host,
			"proposal_slot": float64(builderPreferencesProposalSlot),
		}), host)
	}
	entries := fmt.Sprint(capture.Entries())
	for _, builder := range builders {
		require.NotContains(t, entries, hex.EncodeToString(builder.AuthData))
		require.NotContains(t, entries, builder.URL)
	}
	require.NotContains(t, entries, "unreachable")

	// The proposal still goes ahead with every direct builder.
	clock.slot = builderPreferencesProposalSlot
	duty := beaconblockproposer.NewDuty(builderPreferencesProposalSlot, 1)
	duty.SetAccount(account)
	config, err := service.builderConfig(context.Background(), duty)
	require.NoError(t, err)
	require.Len(t, config.Builders, 3)
	require.Len(t, authSigner.signed(), 3)
}

func TestPublishBuilderPreferencesRetriesUnreachedEntriesOncePerSlot(t *testing.T) {
	account := builderPreferencesAccount(t)
	builders := testBuilders(2)
	capture := logger.NewLogCapture()
	preferencesSubmitter := &recordingBuilderPreferencesSubmitter{outcomes: []map[string]error{
		{"node": errors.Join(&api.IndexedError{Failures: []api.IndexedFailure{{Index: 1}}}, &api.Error{StatusCode: 400})},
		{"node": &api.Error{StatusCode: 503}},
		{"node": nil},
	}}
	service, provider, clock := newBuilderPreferencesService(builders, &countingBuilderRequestAuthSigner{}, preferencesSubmitter)
	ctx := context.Background()

	service.PublishBuilderPreferences(ctx, account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)
	service.PublishBuilderPreferences(ctx, account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)
	require.Len(t, preferencesSubmitter.calls, 1, "one attempt per slot")

	clock.slot++
	service.PublishBuilderPreferences(ctx, account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)
	clock.slot++
	service.PublishBuilderPreferences(ctx, account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)
	clock.slot++
	service.PublishBuilderPreferences(ctx, account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)

	require.Len(t, preferencesSubmitter.calls, 3, "no attempt once every entry is reached")
	for _, entries := range preferencesSubmitter.calls[1:] {
		require.Len(t, entries, 1)
		require.Equal(t, builders[1].URL, string(entries[0].URL))
	}
	warnings := 0
	for _, entry := range capture.Entries() {
		if entry["level"] == "warn" && entry["builder"] == "builder1.example" {
			warnings++
		}
	}
	require.Equal(t, 1, warnings, "warn once per entry")
}

func TestPublishBuilderPreferencesTreatsDroppedFailuresAsUnconfirmed(t *testing.T) {
	builders := testBuilders(2)
	preferencesSubmitter := &recordingBuilderPreferencesSubmitter{outcomes: []map[string]error{
		{"node": errors.Join(&api.IndexedError{Failures: []api.IndexedFailure{{Index: 1}}, Dropped: 1}, &api.Error{StatusCode: 400})},
	}}
	service, provider, clock := newBuilderPreferencesService(builders, &countingBuilderRequestAuthSigner{}, preferencesSubmitter)
	account := builderPreferencesAccount(t)

	service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)
	clock.slot++
	service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)

	require.Len(t, preferencesSubmitter.calls, 2)
	require.Len(t, preferencesSubmitter.calls[1], 2)
}

func TestPublishBuilderPreferencesResubmitsChangedPayment(t *testing.T) {
	builders := testBuilders(2)
	authSigner := &countingBuilderRequestAuthSigner{}
	preferencesSubmitter := &recordingBuilderPreferencesSubmitter{}
	service, provider, clock := newBuilderPreferencesService(builders, authSigner, preferencesSubmitter)
	account := builderPreferencesAccount(t)
	ctx := context.Background()
	service.PublishBuilderPreferences(ctx, account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)

	changed := *builders[1]
	changed.MaxExecutionPayment = 7
	provider.config.EPBSBuilderConfig.Builders = []*beaconblockproposer.EPBSBuilder{builders[0], &changed}
	clock.slot++
	service.PublishBuilderPreferences(ctx, account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)

	// Reverting the payment is a change too.
	provider.config.EPBSBuilderConfig.Builders = builders
	clock.slot++
	service.PublishBuilderPreferences(ctx, account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)

	require.Len(t, preferencesSubmitter.calls, 3)
	require.Len(t, preferencesSubmitter.calls[1], 1)
	require.Equal(t, phase0.Gwei(7), preferencesSubmitter.calls[1][0].MaxExecutionPayment)
	require.Len(t, preferencesSubmitter.calls[2], 1)
	require.Equal(t, builders[1].MaxExecutionPayment, preferencesSubmitter.calls[2][0].MaxExecutionPayment)
	require.Len(t, authSigner.signed(), 2, "the signature does not cover the payment")
}

func TestPublishBuilderPreferencesPrunesPassedSlots(t *testing.T) {
	service, provider, clock := newBuilderPreferencesService(testBuilders(1), &countingBuilderRequestAuthSigner{}, &recordingBuilderPreferencesSubmitter{})
	account := builderPreferencesAccount(t)
	builders := provider.config.EPBSBuilderConfig.Builders
	service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot, builders)
	service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot+1, builders)
	require.Len(t, service.builderPreferences, 2)

	// The proposal at the current slot still needs its authorization.
	clock.slot = builderPreferencesProposalSlot + 1
	service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot+10, builders)

	require.Len(t, service.builderPreferences, 2)
	for key := range service.builderPreferences {
		require.NotEqual(t, builderPreferencesProposalSlot, key.slot)
	}
	require.Len(t, service.builderPreferencesAttempts, 2)
}

func testSignature(authData []byte) phase0.BLSSignature {
	var signature phase0.BLSSignature
	copy(signature[:], authData)

	return signature
}

// countingBuilderRequestAuthSigner signs with the auth data and records each call.
type countingBuilderRequestAuthSigner struct {
	mu    sync.Mutex
	calls [][]byte
}

func (s *countingBuilderRequestAuthSigner) SignBuilderRequestAuth(_ context.Context, _ e2wtypes.Account, auth *gloas.BuilderRequestAuth) (phase0.BLSSignature, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, auth.Data)

	return testSignature(auth.Data), nil
}

func (s *countingBuilderRequestAuthSigner) signed() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([][]byte(nil), s.calls...)
}

// recordingBuilderPreferencesSubmitter records each call and returns the next configured outcomes,
// or acceptance by one node once they run out.
type recordingBuilderPreferencesSubmitter struct {
	calls    [][]*gloas.BuilderPreferencesEntry
	outcomes []map[string]error
}

func (s *recordingBuilderPreferencesSubmitter) SubmitBuilderPreferences(_ context.Context, entries []*gloas.BuilderPreferencesEntry) map[string]error {
	s.calls = append(s.calls, entries)
	if len(s.outcomes) == 0 {
		return map[string]error{"node": nil}
	}
	outcomes := s.outcomes[0]
	s.outcomes = s.outcomes[1:]

	return outcomes
}

// slotChainTime reports a settable current slot and slot start.
type slotChainTime struct {
	chaintime.Service
	mu    sync.Mutex
	slot  phase0.Slot
	start time.Time
}

func (c *slotChainTime) CurrentSlot() phase0.Slot {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.slot
}

func (c *slotChainTime) set(slot phase0.Slot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.slot = slot
}

// setStart sets the start of every slot; zero restores the default of a minute from now.
func (c *slotChainTime) setStart(start time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.start = start
}

func (c *slotChainTime) StartOfSlot(phase0.Slot) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.start.IsZero() {
		return c.start
	}

	return time.Now().Add(time.Minute)
}

func TestPublishBuilderPreferencesSubmitsNothingWhenSigningFails(t *testing.T) {
	capture := logger.NewLogCapture()
	preferencesSubmitter := &recordingBuilderPreferencesSubmitter{}
	service, provider, clock := newBuilderPreferencesService(testBuilders(2), nil, preferencesSubmitter)
	service.builderRequestAuthSigner = builderConfigSigner{err: errors.New("signer unavailable")}
	account := builderPreferencesAccount(t)

	service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)
	clock.set(clock.CurrentSlot() + 1)
	service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)

	require.Empty(t, preferencesSubmitter.calls)
	require.Empty(t, service.builderPreferences)
	levels := make([]any, 0)
	for _, entry := range capture.Entries() {
		if entry["message"] == "Failed to sign builder preferences" {
			levels = append(levels, entry["level"])
		}
	}
	require.Equal(t, []any{"warn", "debug"}, levels, "warn once per duty")
}

func TestBuilderHostDropsCredentials(t *testing.T) {
	require.Equal(t, "builder.example:8443", builderHost("https://user:secret@builder.example:8443/path?token=secret"))
	require.Empty(t, builderHost("http://[::1"))
}

func TestPublishBuilderPreferencesDoesNotLetAnOlderAttemptConfirmANewerPayment(t *testing.T) {
	account := builderPreferencesAccount(t)
	builders := testBuilders(1)
	preferencesSubmitter := &blockingBuilderPreferencesSubmitter{
		started: make(chan int, 3),
		gates:   []chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})},
		outcomes: []map[string]error{
			{"node": nil},
			{"node": &api.Error{StatusCode: 503}},
			{"node": nil},
		},
	}
	close(preferencesSubmitter.gates[2])
	service, _, clock := newBuilderPreferencesService(builders, &countingBuilderRequestAuthSigner{}, nil)
	service.builderPreferencesSubmitter = preferencesSubmitter
	ctx := context.Background()

	// The first attempt, with the original payment, is held at the beacon node.
	first := make(chan struct{})
	go func() {
		service.PublishBuilderPreferences(ctx, account, builderPreferencesProposalSlot, builders)
		close(first)
	}()
	require.Equal(t, 0, <-preferencesSubmitter.started)

	// The payment changes and the next slot's attempt starts before the first completes.
	changed := *builders[0]
	changed.MaxExecutionPayment = 7
	clock.set(clock.CurrentSlot() + 1)
	second := make(chan struct{})
	go func() {
		service.PublishBuilderPreferences(ctx, account, builderPreferencesProposalSlot, []*beaconblockproposer.EPBSBuilder{&changed})
		close(second)
	}()
	// If the second attempt reaches the beacon node while the first is held, it fails first and
	// the first succeeds afterwards.
	select {
	case <-preferencesSubmitter.started:
		close(preferencesSubmitter.gates[1])
		<-second
		close(preferencesSubmitter.gates[0])
		<-first
	case <-time.After(200 * time.Millisecond):
		close(preferencesSubmitter.gates[0])
		<-first
		<-preferencesSubmitter.started
		close(preferencesSubmitter.gates[1])
		<-second
	}

	// The newer payment failed, so the following slot submits it again.
	clock.set(clock.CurrentSlot() + 1)
	service.PublishBuilderPreferences(ctx, account, builderPreferencesProposalSlot, []*beaconblockproposer.EPBSBuilder{&changed})

	calls := preferencesSubmitter.submitted()
	require.Len(t, calls, 3)
	require.Equal(t, builders[0].MaxExecutionPayment, calls[0][0].MaxExecutionPayment)
	require.Equal(t, phase0.Gwei(7), calls[1][0].MaxExecutionPayment)
	require.Equal(t, phase0.Gwei(7), calls[2][0].MaxExecutionPayment)
}

// blockingBuilderPreferencesSubmitter holds each call until its gate closes, then returns the
// call's configured outcomes.
type blockingBuilderPreferencesSubmitter struct {
	mu       sync.Mutex
	started  chan int
	gates    []chan struct{}
	calls    [][]*gloas.BuilderPreferencesEntry
	outcomes []map[string]error
}

func (s *blockingBuilderPreferencesSubmitter) SubmitBuilderPreferences(_ context.Context, entries []*gloas.BuilderPreferencesEntry) map[string]error {
	s.mu.Lock()
	call := len(s.calls)
	s.calls = append(s.calls, entries)
	s.mu.Unlock()
	s.started <- call
	<-s.gates[call]

	return s.outcomes[call]
}

func (s *blockingBuilderPreferencesSubmitter) submitted() [][]*gloas.BuilderPreferencesEntry {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([][]*gloas.BuilderPreferencesEntry(nil), s.calls...)
}

func TestPublishBuilderPreferencesEmptyListLeavesTheSlotAttempt(t *testing.T) {
	builders := testBuilders(1)
	preferencesSubmitter := &recordingBuilderPreferencesSubmitter{}
	service, _, _ := newBuilderPreferencesService(builders, &countingBuilderRequestAuthSigner{}, preferencesSubmitter)
	account := builderPreferencesAccount(t)

	service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot, nil)
	// A reload adds a builder in the same slot.
	service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot, builders)

	require.Len(t, preferencesSubmitter.calls, 1)
}

// failingBuilderPreferencesSubmitter returns the configured outcomes.  It first ends the
// publication context with cancel, if set, and, if waitForCutoff is set, waits for that context to
// end and records its deadline.  It records the error of the context it waited on.
type failingBuilderPreferencesSubmitter struct {
	outcomes      map[string]error
	cancel        func()
	waitForCutoff bool
	// detached waits on a copy of the deadline without the cancellation, as the immediate submitter does.
	detached bool
	deadline time.Time
	ctxErr   error
}

func (s *failingBuilderPreferencesSubmitter) SubmitBuilderPreferences(ctx context.Context, _ []*gloas.BuilderPreferencesEntry) map[string]error {
	if s.cancel != nil {
		s.cancel()
	}
	waitCtx := ctx
	if s.waitForCutoff {
		s.deadline, _ = ctx.Deadline()
		if s.detached {
			var cancel context.CancelFunc
			waitCtx, cancel = context.WithDeadline(context.WithoutCancel(ctx), s.deadline)
			defer cancel()
		}
		<-waitCtx.Done()
	}
	s.ctxErr = waitCtx.Err()

	return s.outcomes
}

func TestPublishBuilderPreferencesLogsACutoffAtDebug(t *testing.T) {
	rejected := errors.New("rejected")
	tests := []struct {
		name       string
		slotSoon   bool
		detached   bool
		shutdown   bool
		outcomes   map[string]error
		wantCtxErr error
		level      string
	}{
		// The publication stopped at the proposal slot, which says nothing about the builder.
		{name: "ProposalSlotReached", slotSoon: true, outcomes: map[string]error{"timing-out": context.DeadlineExceeded, "rejecting": rejected}, wantCtxErr: context.DeadlineExceeded, level: "debug"},
		// The immediate submitter's copy of the deadline can fire before the publication context reports it.
		{name: "ProposalSlotReachedByDetachedCall", slotSoon: true, detached: true, outcomes: map[string]error{"timing-out": context.DeadlineExceeded}, wantCtxErr: context.DeadlineExceeded, level: "debug"},
		{name: "ProposalSlotReachedAfterRejection", slotSoon: true, outcomes: map[string]error{"rejecting": rejected}, wantCtxErr: context.DeadlineExceeded, level: "debug"},
		{name: "Shutdown", shutdown: true, outcomes: map[string]error{"cancelled": context.Canceled}, wantCtxErr: context.Canceled, level: "debug"},
		// A node's own timeout, as the multinode submitter applies, is a node problem.
		{name: "NodeTimedOut", outcomes: map[string]error{"timing-out": context.DeadlineExceeded}, level: "warn"},
	}
	account := builderPreferencesAccount(t)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				capture := logger.NewLogCapture()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				preferencesSubmitter := &failingBuilderPreferencesSubmitter{outcomes: test.outcomes, waitForCutoff: test.slotSoon || test.shutdown, detached: test.detached}
				if test.shutdown {
					preferencesSubmitter.cancel = cancel
				}
				service, provider, clock := newBuilderPreferencesService(testBuilders(1), &countingBuilderRequestAuthSigner{}, nil)
				service.builderPreferencesSubmitter = preferencesSubmitter
				slotStart := time.Now().Add(time.Second)
				if test.slotSoon {
					clock.setStart(slotStart)
				}

				service.PublishBuilderPreferences(ctx, account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)

				if test.wantCtxErr == nil {
					require.NoError(t, preferencesSubmitter.ctxErr)
				} else {
					require.ErrorIs(t, preferencesSubmitter.ctxErr, test.wantCtxErr)
				}
				if test.slotSoon {
					require.Equal(t, slotStart, preferencesSubmitter.deadline)
				}
				require.True(t, capture.HasLog(map[string]any{"level": test.level, "builder": "builder0.example"}))
				require.Len(t, capture.Entries(), 1)
				if test.level == "warn" {
					return
				}

				// A cutoff uses up no warning: the next attempt that fails still warns.
				preferencesSubmitter.cancel = nil
				preferencesSubmitter.waitForCutoff = false
				preferencesSubmitter.detached = false
				preferencesSubmitter.outcomes = map[string]error{"rejecting": rejected}
				clock.set(clock.CurrentSlot() + 1)
				clock.setStart(time.Time{})
				service.PublishBuilderPreferences(context.Background(), account, builderPreferencesProposalSlot, provider.config.EPBSBuilderConfig.Builders)
				require.True(t, capture.HasLog(map[string]any{"level": "warn", "builder": "builder0.example"}))
			})
		})
	}
}
