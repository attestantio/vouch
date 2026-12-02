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
	"testing"

	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/vouch/mock"
	"github.com/attestantio/vouch/services/submitter"
	"github.com/attestantio/vouch/services/submitter/immediate"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func TestSubmitBuilderPreferencesSubmitsToEveryNode(t *testing.T) {
	ctx := context.Background()
	accepting := &recordingBuilderPreferencesSubmitter{}
	missingRoute := &recordingBuilderPreferencesSubmitter{err: &api.Error{StatusCode: 404}}
	service, err := newTestService(ctx,
		immediate.WithLogLevel(zerolog.Disabled),
		immediate.WithAttestationsSubmitter(mock.NewAttestationsSubmitter()),
		immediate.WithProposalSubmitter(mock.NewProposalSubmitter()),
		immediate.WithBeaconCommitteeSubscriptionsSubmitter(mock.NewBeaconCommitteeSubscriptionsSubmitter()),
		immediate.WithAggregateAttestationsSubmitter(mock.NewAggregateAttestationsSubmitter()),
		immediate.WithProposalPreparationsSubmitter(mock.NewProposalPreparationsSubmitter()),
		immediate.WithSyncCommitteeSubscriptionsSubmitter(mock.NewSyncCommitteeSubscriptionsSubmitter()),
		immediate.WithSyncCommitteeMessagesSubmitter(mock.NewSyncCommitteeMessagesSubmitter()),
		immediate.WithSyncCommitteeContributionsSubmitter(mock.NewSyncCommitteeContributionsSubmitter()),
		immediate.WithBuilderPreferencesSubmitters(map[string]eth2client.BuilderPreferencesSubmitter{"accepting": accepting, "missing-route": missingRoute}),
	)
	require.NoError(t, err)
	require.Implements(t, (*submitter.BuilderPreferencesSubmitter)(nil), service)

	entries := []*gloas.BuilderPreferencesEntry{{URL: []byte("https://builder.example"), MaxExecutionPayment: 7}}
	outcomes := service.SubmitBuilderPreferences(ctx, entries)

	require.Len(t, outcomes, 2)
	require.NoError(t, outcomes["accepting"])
	require.Equal(t, missingRoute.err, outcomes["missing-route"])
	require.Equal(t, entries, accepting.entries)
	require.Equal(t, entries, missingRoute.entries)
}

type recordingBuilderPreferencesSubmitter struct {
	entries []*gloas.BuilderPreferencesEntry
	err     error
}

func (s *recordingBuilderPreferencesSubmitter) SubmitBuilderPreferences(_ context.Context, opts *api.SubmitBuilderPreferencesOpts) error {
	s.entries = opts.Entries

	return s.err
}
