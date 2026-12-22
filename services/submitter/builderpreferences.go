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

package submitter

import (
	"context"

	"github.com/attestantio/go-eth2-client/spec/gloas"
)

// BuilderPreferencesSubmitter submits builder preferences through the configured providers.
type BuilderPreferencesSubmitter interface {
	// SubmitBuilderPreferences returns an outcome for each provider it has a result for; nil
	// indicates acceptance.  It can return before every provider answers, once one accepts every
	// entry or ctx ends.  Calls still running when it returns keep reading entries, so callers must
	// not modify them.
	SubmitBuilderPreferences(ctx context.Context, entries []*gloas.BuilderPreferencesEntry) map[string]error
}
