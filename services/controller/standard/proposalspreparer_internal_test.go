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
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/mock"
	"github.com/attestantio/vouch/services/chaintime"
	standardchaintime "github.com/attestantio/vouch/services/chaintime/standard"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

const gloasForkPreparationJobName = "Prepare proposals before Gloas fork"

// farFutureChainTime puts slots that are far off in the far future, where the arithmetic of a slot number
// that has wrapped around would put them anywhere.
type farFutureChainTime struct {
	chaintime.Service
}

func (c farFutureChainTime) StartOfSlot(slot phase0.Slot) time.Time {
	if slot > 1<<40 {
		return time.Date(9999, time.January, 1, 0, 0, 0, 0, time.UTC)
	}

	return c.Service.StartOfSlot(slot)
}

// jobRuntime returns the time for which the named job is scheduled.
func (s *recordingScheduler) jobRuntime(name string) (time.Time, bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	for _, job := range s.jobs {
		if job.name == name {
			return job.runtime, true
		}
	}

	return time.Time{}, false
}

// TestScheduleGloasForkPreparation shows that a preparation is scheduled for halfway through the last slot before
// the Gloas fork, so that the first proposals of the fork are prepared with the Gloas configuration.  The time
// stands still in the bubble, so a job that is due a nanosecond before or after the check is told from one that is due
// at the check.
func TestScheduleGloasForkPreparation(t *testing.T) {
	const (
		slotDuration = 12 * time.Second
		forkEpoch    = phase0.Epoch(10)
		// The last slot before the fork is 319, and the job is due halfway through it.
		runtimeOffset = 319*slotDuration + slotDuration/2
	)

	tests := []struct {
		name      string
		forkEpoch phase0.Epoch
		// until is how long from now until the job is due.
		until     time.Duration
		scheduled bool
	}{
		{name: "InAnHour", forkEpoch: forkEpoch, until: time.Hour, scheduled: true},
		{name: "JustInTheFuture", forkEpoch: forkEpoch, until: time.Nanosecond, scheduled: true},
		{name: "DueNow", forkEpoch: forkEpoch, until: 0},
		{name: "JustPassed", forkEpoch: forkEpoch, until: -time.Nanosecond},
		{name: "PassedAnHourAgo", forkEpoch: forkEpoch, until: -time.Hour},
		{name: "GloasNotScheduled", forkEpoch: chaintime.FarFutureEpoch, until: time.Hour},
		{name: "GloasAtGenesis", forkEpoch: 0, until: time.Hour},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				specProvider, chainTime := newForkChainTime(t, time.Now().Add(test.until-runtimeOffset),
					map[string]uint64{"BELLATRIX_FORK_EPOCH": 0, "GLOAS_FORK_EPOCH": uint64(test.forkEpoch)})
				recorder := &recordingScheduler{}

				newProposerPreferencesController(t, &recordingEventsProvider{},
					WithSpecProvider(specProvider),
					WithChainTimeService(farFutureChainTime{chainTime}),
					WithScheduler(recorder),
				)

				runtime, scheduled := recorder.jobRuntime(gloasForkPreparationJobName)
				require.Equal(t, test.scheduled, scheduled)
				if test.scheduled {
					expected := time.Now().Add(test.until)
					require.True(t, expected.Equal(runtime), "expected %v, got %v", expected, runtime)
				}
			})
		})
	}
}

// forkSpecProvider adds fork epochs to the spec.
type forkSpecProvider struct {
	eth2client.SpecProvider
	epochs map[string]uint64
}

func (p *forkSpecProvider) Spec(ctx context.Context, opts *api.SpecOpts) (*api.Response[map[string]any], error) {
	response, err := p.SpecProvider.Spec(ctx, opts)
	if err != nil {
		return nil, err
	}
	for name, epoch := range p.epochs {
		response.Data[name] = epoch
	}

	return response, nil
}

type preparationMarker struct{}

// markedPreparer counts the preparations that are asked for under a context that carries a preparationMarker.
type markedPreparer struct {
	mutex  sync.Mutex
	marked int
}

func (p *markedPreparer) UpdatePreparations(ctx context.Context) error {
	if ctx.Value(preparationMarker{}) == nil {
		return nil
	}
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.marked++

	return nil
}

func (p *markedPreparer) markedCount() int {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	return p.marked
}

// newForkChainTime returns a spec provider and the chain time that it gives, for a chain with the given fork epochs.
func newForkChainTime(t *testing.T, genesis time.Time, epochs map[string]uint64) (*forkSpecProvider, *standardchaintime.Service) {
	t.Helper()

	specProvider := &forkSpecProvider{SpecProvider: mock.NewSpecProvider(), epochs: epochs}
	chainTime, err := standardchaintime.New(context.Background(),
		standardchaintime.WithLogLevel(zerolog.Disabled),
		standardchaintime.WithGenesisProvider(mock.NewGenesisProvider(genesis)),
		standardchaintime.WithSpecProvider(specProvider),
	)
	require.NoError(t, err)

	return specProvider, chainTime
}

// TestNewSchedulesGloasForkPreparation shows that the controller schedules the preparation when it starts, and
// that the job prepares proposals.  The test runs in a bubble, so that the time at which the preparation is due does
// not depend on how long the controller takes to start.
func TestNewSchedulesGloasForkPreparation(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name      string
		epochs    map[string]uint64
		scheduled bool
	}{
		{
			name:      "GloasScheduled",
			epochs:    map[string]uint64{"BELLATRIX_FORK_EPOCH": 0, "GLOAS_FORK_EPOCH": 10},
			scheduled: true,
		},
		{
			name:   "GloasNotScheduled",
			epochs: map[string]uint64{"BELLATRIX_FORK_EPOCH": 0},
		},
		{
			name:   "NotHandlingBellatrix",
			epochs: map[string]uint64{"GLOAS_FORK_EPOCH": 10},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				genesis := time.Now()
				specProvider, chainTime := newForkChainTime(t, genesis, test.epochs)
				recorder := &recordingScheduler{}
				preparer := &markedPreparer{}

				newProposerPreferencesController(t, &recordingEventsProvider{},
					WithSpecProvider(specProvider),
					WithChainTimeService(chainTime),
					WithScheduler(recorder),
					WithProposalsPreparer(preparer),
				)

				runtime, scheduled := recorder.jobRuntime(gloasForkPreparationJobName)
				require.Equal(t, test.scheduled, scheduled)
				if !test.scheduled {
					return
				}
				// Halfway through the last slot of epoch 9.
				require.True(t, genesis.Add(319*12*time.Second+6*time.Second).Equal(runtime), "got %v", runtime)

				require.Equal(t, 0, preparer.markedCount())
				recorder.RunJobIfExists(context.WithValue(ctx, preparationMarker{}, true), gloasForkPreparationJobName)
				require.Equal(t, 1, preparer.markedCount())
			})
		})
	}
}

// TestNewFailsWhenGloasForkPreparationCannotBeScheduled shows that the controller does not start if the preparation
// for the Gloas fork cannot be scheduled.  It runs in a bubble because the preparation is not scheduled if it is due
// by the time that the controller checks.
func TestNewFailsWhenGloasForkPreparationCannotBeScheduled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		specProvider, chainTime := newForkChainTime(t, time.Now(), map[string]uint64{"BELLATRIX_FORK_EPOCH": 0, "GLOAS_FORK_EPOCH": 10})

		err := tryNewProposerPreferencesController(t, &recordingEventsProvider{},
			WithSpecProvider(specProvider),
			WithChainTimeService(chainTime),
			WithScheduler(&recordingScheduler{err: errors.New("scheduler failed")}),
			WithProposalsPreparer(&markedPreparer{}),
		)
		require.EqualError(t, err, "failed to start controller tickers: failed to schedule proposals preparation for the Gloas fork: scheduler failed")
	})
}
