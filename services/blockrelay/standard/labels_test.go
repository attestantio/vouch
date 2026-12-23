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
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/vouch/mock"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/blockrelay/standard"
	standardchaintime "github.com/attestantio/vouch/services/chaintime/standard"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	mocksigner "github.com/attestantio/vouch/services/signer/mock"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	standardmajordomo "github.com/wealdtech/go-majordomo/standard"
)

// TestExecutionConfigLabels shows that the fetch of the execution configuration looks to an operator as it did when
// the block relay made it itself: its log lines name the blockrelay service, and its scheduler job has the name, and
// the class under which the metrics of the scheduler count it, that the block relay gave its job.
func TestExecutionConfigLabels(t *testing.T) {
	capture := logger.NewLogCapture()
	ctx := t.Context()
	chainTime, err := standardchaintime.New(ctx,
		standardchaintime.WithLogLevel(zerolog.Disabled),
		standardchaintime.WithGenesisProvider(mock.NewGenesisProvider(time.Now())),
		standardchaintime.WithSpecProvider(mock.NewSpecProvider()),
	)
	require.NoError(t, err)
	// With no confidant registered the first fetch fails, and logs an error.
	majordomoSvc, err := standardmajordomo.New(ctx)
	require.NoError(t, err)
	recorder := newRecordingScheduler()

	_, err = standard.New(ctx,
		standard.WithLogLevel(zerolog.ErrorLevel),
		standard.WithMonitor(nullmetrics.New()),
		standard.WithMajordomo(majordomoSvc),
		standard.WithScheduler(recorder),
		standard.WithListenAddress("127.0.0.1:0"),
		standard.WithChainTime(chainTime),
		standard.WithConfigURL("file:///config.json"),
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

	require.True(t, capture.HasLog(map[string]any{
		"service": "blockrelay",
		"impl":    "standard",
		"name":    "blockrelay",
		"message": "Failed to obtain execution configuration",
	}))
	require.NotNil(t, recorder.job("Fetch execution configuration"), "job of the fetch")
	require.Equal(t, "Fetch execution configuration", recorder.class("Fetch execution configuration"))
}
