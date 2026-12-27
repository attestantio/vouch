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
	"testing"
	"time"

	builderclient "github.com/attestantio/go-builder-client"
	builderapi "github.com/attestantio/go-builder-client/api"
	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/pkg/errors"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// failingUnblinder is a relay that never returns a block.
type failingUnblinder struct {
	err error
}

func (*failingUnblinder) Name() string { return "failing" }

func (*failingUnblinder) Address() string { return "failing:12345" }

func (*failingUnblinder) Pubkey() *phase0.BLSPubKey { return nil }

func (f *failingUnblinder) UnblindProposal(_ context.Context,
	_ *builderapi.UnblindProposalOpts,
) (
	*builderapi.Response[*api.VersionedSignedProposal],
	error,
) {
	return nil, f.err
}

func TestUnblindProposalNoRelayReturnsBlock(t *testing.T) {
	rejected := &failingUnblinder{err: errors.New("POST failed with status 400")}
	broken := &failingUnblinder{err: errors.New("connection refused")}

	tests := []struct {
		name      string
		providers []builderclient.UnblindedProposalProvider
	}{
		{name: "Rejected", providers: []builderclient.UnblindedProposalProvider{rejected}},
		{name: "RetriesExhausted", providers: []builderclient.UnblindedProposalProvider{broken}},
		{name: "Several", providers: []builderclient.UnblindedProposalProvider{rejected, broken, rejected}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := &Service{log: zerolog.Nop()}
			errCh := make(chan error, 1)
			go func() {
				// The scheduler's context has no deadline.
				errCh <- s.unblindProposal(context.Background(), &api.VersionedSignedProposal{Version: spec.DataVersionFulu}, test.providers)
			}()

			select {
			case err := <-errCh:
				require.EqualError(t, err, "failed to obtain unblinded block")
			case <-time.After(10 * time.Second):
				t.Fatal("unblindProposal is still waiting")
			}
		})
	}
}
