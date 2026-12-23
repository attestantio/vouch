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
	"fmt"
	"strings"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	mockscheduler "github.com/attestantio/vouch/services/scheduler/mock"
	"github.com/attestantio/vouch/testutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// staticMajordomo is a majordomo that answers every request with the same value.
type staticMajordomo string

func (m staticMajordomo) Fetch(_ context.Context, _ string) ([]byte, error) {
	return []byte(m), nil
}

// TestProposerConfigReleasesTheConfiguration shows that reading a proposer configuration leaves the lock on the
// configuration free, whether the read works or fails.  A refresh takes the lock to replace the configuration, so a
// lock that stayed taken would hold every refresh up.  The test asks for the lock rather than for a refresh: a refresh
// that is held up never returns, which would strand the goroutine that makes it.
func TestProposerConfigReleasesTheConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		config string
		err    string
	}{
		{
			name:   "Works",
			config: `{"version":2}`,
		},
		{
			// A proposer entry for the all-zero public key names neither an account nor a validator, so every
			// proposer configuration request fails.
			name:   "Fails",
			config: fmt.Sprintf(`{"version":2,"proposers":[{"proposer":"0x%s"}]}`, strings.Repeat("00", 48)),
			err:    "proposer config without either account or validator; cannot apply",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			chainTime, _ := testutil.NewTestChainTime(ctx, t)
			s, err := New(ctx,
				WithLogLevel(zerolog.Disabled),
				WithName("blockrelay"),
				WithMonitor(nullmetrics.New()),
				WithMajordomo(staticMajordomo(test.config)),
				WithScheduler(mockscheduler.New()),
				WithChainTime(chainTime),
				WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
				WithConfigURL("file:///config.json"),
				WithFallbacks(beaconblockproposer.Fallbacks{
					FeeRecipient: bellatrix.ExecutionAddress{0x01},
					GasLimit:     60000000,
				}),
			)
			require.NoError(t, err)

			_, err = s.ProposerConfig(ctx, nil, phase0.BLSPubKey{})
			if test.err != "" {
				require.EqualError(t, err, test.err)
			} else {
				require.NoError(t, err)
			}

			require.True(t, s.executionConfigMu.TryLock(), "the configuration is still locked after the read")
			s.executionConfigMu.Unlock()
		})
	}
}
