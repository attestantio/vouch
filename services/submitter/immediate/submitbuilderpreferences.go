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

// SubmitBuilderPreferences submits builder preferences to each configured beacon node, concurrently
// so that a hung node does not hold up the others.
func (s *Service) SubmitBuilderPreferences(ctx context.Context, entries []*gloas.BuilderPreferencesEntry) map[string]error {
	outcomes := make(map[string]error, len(s.builderPreferencesSubmitters))
	var outcomesMutex sync.Mutex
	var wg sync.WaitGroup
	for address, submitter := range s.builderPreferencesSubmitters {
		wg.Go(func() {
			started := time.Now()
			err := submitter.SubmitBuilderPreferences(ctx, &api.SubmitBuilderPreferencesOpts{Entries: entries})
			s.clientMonitor.ClientOperation(address, "submit builder preferences", err == nil, time.Since(started))
			outcomesMutex.Lock()
			outcomes[address] = err
			outcomesMutex.Unlock()
		})
	}
	wg.Wait()

	return outcomes
}
