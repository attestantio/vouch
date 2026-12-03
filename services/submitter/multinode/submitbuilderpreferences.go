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

package multinode

import (
	"context"
	"sync"
	"time"

	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"golang.org/x/sync/semaphore"
)

// SubmitBuilderPreferences submits builder preferences to every configured beacon node.
func (s *Service) SubmitBuilderPreferences(ctx context.Context, entries []*gloas.BuilderPreferencesEntry) map[string]error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	outcomes := make(map[string]error, len(s.builderPreferencesSubmitters))
	sem := semaphore.NewWeighted(s.processConcurrency)
	var outcomesMutex sync.Mutex
	var wg sync.WaitGroup
	for address, submitter := range s.builderPreferencesSubmitters {
		wg.Go(func() {
			err := sem.Acquire(ctx, 1)
			if err == nil {
				started := time.Now()
				err = submitter.SubmitBuilderPreferences(ctx, &api.SubmitBuilderPreferencesOpts{Entries: entries})
				s.clientMonitor.ClientOperation(address, "submit builder preferences", err == nil, time.Since(started))
				sem.Release(1)
			}
			outcomesMutex.Lock()
			outcomes[address] = err
			outcomesMutex.Unlock()
		})
	}
	wg.Wait()

	return outcomes
}
