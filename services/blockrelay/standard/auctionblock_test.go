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

package standard_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/mock"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/blockrelay/standard"
	standardchaintime "github.com/attestantio/vouch/services/chaintime/standard"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	mocksigner "github.com/attestantio/vouch/services/signer/mock"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
	fileconfidant "github.com/wealdtech/go-majordomo/confidants/file"
	standardmajordomo "github.com/wealdtech/go-majordomo/standard"
)

const fetchJobName = "Fetch relay execution configuration"

// TestAuctionBlockFailureDoesNotBlockRefresh proves that an auction failing on its proposer
// configuration leaves the execution configuration refresh able to run.
func TestAuctionBlockFailureDoesNotBlockRefresh(t *testing.T) {
	ctx := context.Background()

	chainTime, err := standardchaintime.New(ctx,
		standardchaintime.WithLogLevel(zerolog.Disabled),
		standardchaintime.WithGenesisProvider(mock.NewGenesisProvider(time.Now())),
		standardchaintime.WithSpecProvider(mock.NewSpecProvider()),
	)
	require.NoError(t, err)
	majordomoSvc, err := standardmajordomo.New(ctx)
	require.NoError(t, err)
	fileConfidant, err := fileconfidant.New(ctx)
	require.NoError(t, err)
	require.NoError(t, majordomoSvc.RegisterConfidant(ctx, fileConfidant))

	// A proposer entry for the all-zero public key names neither an account nor a validator, so every
	// proposer configuration request fails.
	configFile := filepath.Join(t.TempDir(), "config.json")
	config := fmt.Sprintf(`{"version":2,"proposers":[{"proposer":"0x%s"}]}`, strings.Repeat("00", 48))
	require.NoError(t, os.WriteFile(configFile, []byte(config), 0o600))

	recorder := newRecordingScheduler()
	s, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.Disabled),
		standard.WithMonitor(nullmetrics.New()),
		standard.WithMajordomo(majordomoSvc),
		standard.WithScheduler(recorder),
		standard.WithListenAddress("localhost:13541"),
		standard.WithChainTime(chainTime),
		standard.WithConfigURL(fmt.Sprintf("file://%s", configFile)),
		standard.WithFallbackFeeRecipient(bellatrix.ExecutionAddress{0x01}),
		standard.WithFallbackGasLimit(10000000),
		standard.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
		standard.WithAccountsProvider(mockaccountmanager.NewAccountsProvider()),
		standard.WithValidatorsProvider(mock.NewValidatorsProvider()),
		standard.WithValidatorRegistrationSigner(mocksigner.New()),
		standard.WithReleaseVersion("test"),
		standard.WithBuilderBidProvider(mock.BuilderBidProvider{}),
	)
	require.NoError(t, err)

	_, err = s.AuctionBlock(ctx, 1, phase0.Hash32{}, phase0.BLSPubKey{})
	require.EqualError(t, err, "failed to obtain proposer configuration: proposer config without either account or validator; cannot apply")

	refresh := recorder.job(fetchJobName)
	require.NotNil(t, refresh)
	done := make(chan struct{})
	go func() {
		refresh(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		require.Fail(t, "the execution configuration refresh is blocked")
	}
}

// TestSubmitValidatorRegistrationsDuringRefresh submits validator registrations while the execution
// configuration refreshes.  It is a data race test, so it asserts through the race detector.
func TestSubmitValidatorRegistrationsDuringRefresh(t *testing.T) {
	ctx := context.Background()

	chainTime, err := standardchaintime.New(ctx,
		standardchaintime.WithLogLevel(zerolog.Disabled),
		standardchaintime.WithGenesisProvider(mock.NewGenesisProvider(time.Now())),
		standardchaintime.WithSpecProvider(mock.NewSpecProvider()),
	)
	require.NoError(t, err)
	majordomoSvc, err := standardmajordomo.New(ctx)
	require.NoError(t, err)
	fileConfidant, err := fileconfidant.New(ctx)
	require.NoError(t, err)
	require.NoError(t, majordomoSvc.RegisterConfidant(ctx, fileConfidant))

	configFile := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, os.WriteFile(configFile, []byte(`{"version":2}`), 0o600))

	recorder := newRecordingScheduler()
	s, err := standard.New(ctx,
		standard.WithLogLevel(zerolog.Disabled),
		standard.WithMonitor(nullmetrics.New()),
		standard.WithMajordomo(majordomoSvc),
		standard.WithScheduler(recorder),
		standard.WithListenAddress("localhost:13542"),
		standard.WithChainTime(chainTime),
		standard.WithConfigURL(fmt.Sprintf("file://%s", configFile)),
		standard.WithFallbackFeeRecipient(bellatrix.ExecutionAddress{0x01}),
		standard.WithFallbackGasLimit(10000000),
		standard.WithValidatingAccountsProvider(mockaccountmanager.NewValidatingAccountsProvider()),
		standard.WithAccountsProvider(mockaccountmanager.NewAccountsProvider()),
		standard.WithValidatorsProvider(mock.NewValidatorsProvider()),
		standard.WithValidatorRegistrationSigner(mocksigner.New()),
		standard.WithReleaseVersion("test"),
		standard.WithBuilderBidProvider(mock.BuilderBidProvider{}),
	)
	require.NoError(t, err)
	refresh := recorder.job(fetchJobName)
	require.NotNil(t, refresh)

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			refresh(ctx)
		}
	})
	wg.Go(func() {
		for range 100 {
			_ = s.SubmitValidatorRegistrations(ctx, map[phase0.ValidatorIndex]e2wtypes.Account{})
		}
	})
	wg.Wait()
}
