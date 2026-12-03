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

package immediate_test

import (
	"context"
	"maps"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/vouch/mock"
	"github.com/attestantio/vouch/services/submitter"
	"github.com/attestantio/vouch/services/submitter/immediate"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// recordingClientMonitor records each client operation's provider and outcome.
type recordingClientMonitor struct {
	mu         sync.Mutex
	operations map[string]bool
}

func (m *recordingClientMonitor) ClientOperation(provider string, _ string, succeeded bool, _ time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.operations[provider] = succeeded
}

func (m *recordingClientMonitor) snapshot() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	return maps.Clone(m.operations)
}

func (*recordingClientMonitor) StrategyOperation(_ string, _ string, _ string, _ time.Duration) {}

func newBuilderPreferencesTestService(t *testing.T, submitters map[string]eth2client.BuilderPreferencesSubmitter) (*immediate.Service, *recordingClientMonitor) {
	t.Helper()
	monitor := &recordingClientMonitor{operations: make(map[string]bool)}
	service, err := immediate.New(context.Background(),
		immediate.WithLogLevel(zerolog.Disabled),
		immediate.WithClientMonitor(monitor),
		immediate.WithExecutionPayloadEnvelopeSubmitter(&capturingExecutionPayloadEnvelopeSubmitter{}),
		immediate.WithAttestationsSubmitter(mock.NewAttestationsSubmitter()),
		immediate.WithProposalSubmitter(mock.NewProposalSubmitter()),
		immediate.WithBeaconCommitteeSubscriptionsSubmitter(mock.NewBeaconCommitteeSubscriptionsSubmitter()),
		immediate.WithAggregateAttestationsSubmitter(mock.NewAggregateAttestationsSubmitter()),
		immediate.WithProposalPreparationsSubmitter(mock.NewProposalPreparationsSubmitter()),
		immediate.WithSyncCommitteeSubscriptionsSubmitter(mock.NewSyncCommitteeSubscriptionsSubmitter()),
		immediate.WithSyncCommitteeMessagesSubmitter(mock.NewSyncCommitteeMessagesSubmitter()),
		immediate.WithSyncCommitteeContributionsSubmitter(mock.NewSyncCommitteeContributionsSubmitter()),
		immediate.WithBuilderPreferencesSubmitters(submitters),
	)
	require.NoError(t, err)

	return service, monitor
}

func TestSubmitBuilderPreferencesReportsEveryFailedNode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		missingRoute := &mock.BuilderPreferencesSubmitter{Err: &api.Error{StatusCode: 404}}
		rejecting := &mock.BuilderPreferencesSubmitter{Err: &api.Error{StatusCode: 400}}
		service, monitor := newBuilderPreferencesTestService(t, map[string]eth2client.BuilderPreferencesSubmitter{"missing-route": missingRoute, "rejecting": rejecting})
		require.Implements(t, (*submitter.BuilderPreferencesSubmitter)(nil), service)

		entries := []*gloas.BuilderPreferencesEntry{{URL: []byte("https://builder.example"), MaxExecutionPayment: 7}}
		outcomes := service.SubmitBuilderPreferences(context.Background(), entries)

		require.Equal(t, map[string]error{"missing-route": missingRoute.Err, "rejecting": rejecting.Err}, outcomes)
		require.Equal(t, entries, missingRoute.Entries)
		require.Equal(t, entries, rejecting.Entries)
		require.Equal(t, map[string]bool{"missing-route": false, "rejecting": false}, monitor.snapshot())
	})
}

// gatedBuilderPreferencesSubmitter reports its call and keeps its context, then holds the call
// until released, when it returns err, or until its context ends.
type gatedBuilderPreferencesSubmitter struct {
	err     error
	started chan struct{}
	gate    chan struct{}
	release func()
	ctx     context.Context
}

func newGatedBuilderPreferencesSubmitter(t *testing.T, err error) *gatedBuilderPreferencesSubmitter {
	t.Helper()
	g := &gatedBuilderPreferencesSubmitter{err: err, started: make(chan struct{}, 1), gate: make(chan struct{})}
	g.release = sync.OnceFunc(func() { close(g.gate) })
	t.Cleanup(g.release)

	return g
}

func (g *gatedBuilderPreferencesSubmitter) SubmitBuilderPreferences(ctx context.Context, _ *api.SubmitBuilderPreferencesOpts) error {
	g.ctx = ctx
	g.started <- struct{}{}
	select {
	case <-g.gate:
		return g.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// startBuilderPreferences submits to the gated nodes, and waits until every node has the request.
func startBuilderPreferences(ctx context.Context, t *testing.T, nodes map[string]*gatedBuilderPreferencesSubmitter) (chan map[string]error, *recordingClientMonitor) {
	t.Helper()
	submitters := make(map[string]eth2client.BuilderPreferencesSubmitter, len(nodes))
	for address, node := range nodes {
		submitters[address] = node
	}
	service, monitor := newBuilderPreferencesTestService(t, submitters)
	done := make(chan map[string]error, 1)
	go func() {
		done <- service.SubmitBuilderPreferences(ctx, []*gloas.BuilderPreferencesEntry{{MaxExecutionPayment: 7}})
	}()
	// Every node gets the request while none has answered.
	for _, node := range nodes {
		select {
		case <-node.started:
		case <-time.After(time.Second):
			t.Fatal("a node did not get the request while another was held")
		}
	}

	return done, monitor
}

func TestSubmitBuilderPreferencesReturnsAtTheFirstDelivery(t *testing.T) {
	for _, order := range [][]string{{"one", "two"}, {"two", "one"}} {
		t.Run(order[0]+"Delivers", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				nodes := map[string]*gatedBuilderPreferencesSubmitter{"one": newGatedBuilderPreferencesSubmitter(t, nil), "two": newGatedBuilderPreferencesSubmitter(t, nil)}
				deadline := time.Now().Add(time.Minute)
				ctx, cancel := context.WithDeadline(context.Background(), deadline)
				done, monitor := startBuilderPreferences(ctx, t, nodes)

				nodes[order[0]].release()
				synctest.Wait()

				// One node delivered every entry, so the call has returned while the other is still held.
				select {
				case outcomes := <-done:
					require.Equal(t, map[string]error{order[0]: nil}, outcomes)
				default:
					t.Fatal("submission did not return at the first delivery")
				}
				// The other node keeps the deadline but not the caller's cancellation, so it is not
				// cancelled and reported failed.
				cancel()
				waiting := nodes[order[1]]
				require.NoError(t, waiting.ctx.Err())
				waitingDeadline, ok := waiting.ctx.Deadline()
				require.True(t, ok)
				require.Equal(t, deadline, waitingDeadline)
				waiting.release()
				synctest.Wait()
				require.Equal(t, map[string]bool{"one": true, "two": true}, monitor.snapshot())
			})
		})
	}
}

func TestSubmitBuilderPreferencesWaitsPastAFailedNode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		missingRoute := &api.Error{StatusCode: 404}
		nodes := map[string]*gatedBuilderPreferencesSubmitter{"missing-route": newGatedBuilderPreferencesSubmitter(t, missingRoute), "accepting": newGatedBuilderPreferencesSubmitter(t, nil)}
		done, monitor := startBuilderPreferences(context.Background(), t, nodes)

		nodes["missing-route"].release()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("submission returned before any node delivered")
		default:
		}
		nodes["accepting"].release()

		require.Equal(t, map[string]error{"missing-route": missingRoute, "accepting": nil}, <-done)
		require.Equal(t, map[string]bool{"missing-route": false, "accepting": true}, monitor.snapshot())
	})
}

func TestSubmitBuilderPreferencesReturnsWhenTheCallerEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nodes := map[string]*gatedBuilderPreferencesSubmitter{"held": newGatedBuilderPreferencesSubmitter(t, nil)}
		ctx, cancel := context.WithCancel(context.Background())
		done, _ := startBuilderPreferences(ctx, t, nodes)

		cancel()

		require.Empty(t, <-done)
		require.NoError(t, nodes["held"].ctx.Err())
	})
}
