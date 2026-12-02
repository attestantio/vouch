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

package immediate

import (
	"context"
	"sync"
	"time"

	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/gloas"
)

// SubmitBuilderPreferences submits builder preferences to each configured beacon node concurrently.
// It returns once a node accepts every entry, as that node has delivered them to every builder,
// once every node has answered, or once ctx ends.  Calls still running then finish in the
// background under ctx's deadline but not its cancellation, so a healthy node is never cancelled
// and reported failed.
func (s *Service) SubmitBuilderPreferences(ctx context.Context, entries []*gloas.BuilderPreferencesEntry) map[string]error {
	submitCtx := context.WithoutCancel(ctx)
	cancel := context.CancelFunc(func() {})
	if deadline, ok := ctx.Deadline(); ok {
		submitCtx, cancel = context.WithDeadline(submitCtx, deadline)
	}
	type outcome struct {
		address string
		err     error
	}
	// Buffered so that calls finishing after the return never block.
	results := make(chan outcome, len(s.builderPreferencesSubmitters))
	var wg sync.WaitGroup
	for address, submitter := range s.builderPreferencesSubmitters {
		wg.Go(func() {
			started := time.Now()
			err := submitter.SubmitBuilderPreferences(submitCtx, &api.SubmitBuilderPreferencesOpts{Entries: entries})
			s.clientMonitor.ClientOperation(address, "submit builder preferences", err == nil, time.Since(started))
			results <- outcome{address: address, err: err}
		})
	}
	go func() {
		wg.Wait()
		cancel()
	}()

	outcomes := make(map[string]error, len(s.builderPreferencesSubmitters))
	for range len(s.builderPreferencesSubmitters) {
		select {
		case result := <-results:
			outcomes[result.address] = result.err
			if result.err == nil {
				return outcomes
			}
		case <-ctx.Done():
			return outcomes
		}
	}

	return outcomes
}
