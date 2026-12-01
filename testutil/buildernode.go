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

package testutil

import (
	"context"
	"testing"

	"github.com/attestantio/go-eth2-client/api"
	apiv1 "github.com/attestantio/go-eth2-client/api/v1"
	mockconsensusclient "github.com/attestantio/go-eth2-client/mock"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// BuilderNode returns a beacon node whose proposal is won through builderURL, and which resolves
// every builder index to builderKey, or fails the lookup with buildersErr if it is set.
func BuilderNode(t *testing.T,
	proposal *api.VersionedEPBSProposal,
	builderURL string,
	builderKey phase0.BLSPubKey,
	buildersErr error,
) *mockconsensusclient.Service {
	t.Helper()
	// Not cancelled: the mock's shutdown goroutine reads a package logger that the next mock.New
	// writes, which the race detector reports.
	node, err := mockconsensusclient.New(context.Background(), mockconsensusclient.WithLogLevel(zerolog.Disabled))
	require.NoError(t, err)
	node.EPBSProposalFunc = func(context.Context, *api.EPBSProposalOpts) (*api.Response[*api.VersionedEPBSProposal], error) {
		return &api.Response[*api.VersionedEPBSProposal]{Data: proposal, Metadata: map[string]any{"Eth-Builder-Url": builderURL}}, nil
	}
	node.BuildersFunc = func(_ context.Context, opts *api.BuildersOpts) (*api.Response[map[gloas.BuilderIndex]*apiv1.Builder], error) {
		if buildersErr != nil {
			return nil, buildersErr
		}
		data := make(map[gloas.BuilderIndex]*apiv1.Builder)
		for _, index := range opts.Indices {
			data[index] = &apiv1.Builder{Index: index, Builder: &gloas.Builder{PublicKey: builderKey}}
		}

		return &api.Response[map[gloas.BuilderIndex]*apiv1.Builder]{Data: data}, nil
	}

	return node
}
