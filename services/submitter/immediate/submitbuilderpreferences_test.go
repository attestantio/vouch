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

func newBuilderPreferencesTestService(t *testing.T, submitters map[string]eth2client.BuilderPreferencesSubmitter) *immediate.Service {
	t.Helper()
	service, err := immediate.New(context.Background(),
		immediate.WithLogLevel(zerolog.Disabled),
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

	return service
}

func TestSubmitBuilderPreferencesSubmitsToEveryNode(t *testing.T) {
	ctx := context.Background()
	accepting := &mock.BuilderPreferencesSubmitter{}
	missingRoute := &mock.BuilderPreferencesSubmitter{Err: &api.Error{StatusCode: 404}}
	service := newBuilderPreferencesTestService(t, map[string]eth2client.BuilderPreferencesSubmitter{"accepting": accepting, "missing-route": missingRoute})
	require.Implements(t, (*submitter.BuilderPreferencesSubmitter)(nil), service)

	entries := []*gloas.BuilderPreferencesEntry{{URL: []byte("https://builder.example"), MaxExecutionPayment: 7}}
	outcomes := service.SubmitBuilderPreferences(ctx, entries)

	require.Len(t, outcomes, 2)
	require.NoError(t, outcomes["accepting"])
	require.Equal(t, missingRoute.Err, outcomes["missing-route"])
	require.Equal(t, entries, accepting.Entries)
	require.Equal(t, entries, missingRoute.Entries)
}

// gatedBuilderPreferencesSubmitter reports its call, then holds it until released or cancelled.
type gatedBuilderPreferencesSubmitter struct {
	started chan struct{}
	gate    chan struct{}
	release func()
}

func newGatedBuilderPreferencesSubmitter(t *testing.T) *gatedBuilderPreferencesSubmitter {
	t.Helper()
	g := &gatedBuilderPreferencesSubmitter{started: make(chan struct{}, 1), gate: make(chan struct{})}
	g.release = sync.OnceFunc(func() { close(g.gate) })
	t.Cleanup(g.release)

	return g
}

func (g *gatedBuilderPreferencesSubmitter) SubmitBuilderPreferences(ctx context.Context, _ *api.SubmitBuilderPreferencesOpts) error {
	g.started <- struct{}{}
	select {
	case <-g.gate:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestSubmitBuilderPreferencesCallsNodesConcurrently(t *testing.T) {
	for _, order := range [][]string{{"one", "two"}, {"two", "one"}} {
		t.Run(order[0]+"AnswersFirst", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				nodes := map[string]*gatedBuilderPreferencesSubmitter{"one": newGatedBuilderPreferencesSubmitter(t), "two": newGatedBuilderPreferencesSubmitter(t)}
				service := newBuilderPreferencesTestService(t, map[string]eth2client.BuilderPreferencesSubmitter{"one": nodes["one"], "two": nodes["two"]})
				done := make(chan map[string]error, 1)
				go func() {
					done <- service.SubmitBuilderPreferences(context.Background(), []*gloas.BuilderPreferencesEntry{{MaxExecutionPayment: 7}})
				}()

				// Both nodes get the request while neither has answered.
				for _, node := range nodes {
					select {
					case <-node.started:
					case <-time.After(time.Second):
						t.Fatal("a node did not get the request while another was held")
					}
				}
				nodes[order[0]].release()
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("submission returned before every node answered")
				default:
				}
				nodes[order[1]].release()
				require.Equal(t, map[string]error{"one": nil, "two": nil}, <-done)
			})
		})
	}
}
