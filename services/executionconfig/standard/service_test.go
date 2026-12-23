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
	"errors"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/vouch/services/accountmanager"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/chaintime"
	"github.com/attestantio/vouch/services/executionconfig/standard"
	"github.com/attestantio/vouch/services/metrics"
	nullmetrics "github.com/attestantio/vouch/services/metrics/null"
	"github.com/attestantio/vouch/services/scheduler"
	mockscheduler "github.com/attestantio/vouch/services/scheduler/mock"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"github.com/wealdtech/go-majordomo"
)

// goodParams are parameters that are sufficient to create a service.
type goodParams struct {
	monitor   metrics.Service
	majordomo majordomo.Service
	scheduler scheduler.Service
	chainTime chaintime.Service
	accounts  accountmanager.ValidatingAccountsProvider
	fallbacks beaconblockproposer.Fallbacks
	configURL string
	name      string
	logLevel  zerolog.Level
	timeout   time.Duration
}

func newGoodParams() *goodParams {
	return &goodParams{
		name:      "blockrelay",
		logLevel:  zerolog.Disabled,
		monitor:   nullmetrics.New(),
		majordomo: newRecordingMajordomo(),
		scheduler: mockscheduler.New(),
		chainTime: &fakeChainTime{},
		accounts:  mockaccountmanager.NewValidatingAccountsProvider(),
		fallbacks: beaconblockproposer.Fallbacks{
			FeeRecipient:       bellatrix.ExecutionAddress{0x01},
			GasLimit:           10000000,
			BuilderBoostFactor: 100,
		},
	}
}

func (p *goodParams) options() []standard.Parameter {
	return []standard.Parameter{
		standard.WithLogLevel(p.logLevel),
		standard.WithName(p.name),
		standard.WithMonitor(p.monitor),
		standard.WithMajordomo(p.majordomo),
		standard.WithScheduler(p.scheduler),
		standard.WithChainTime(p.chainTime),
		standard.WithValidatingAccountsProvider(p.accounts),
		standard.WithConfigURL(p.configURL),
		standard.WithFallbacks(p.fallbacks),
		standard.WithTimeout(p.timeout),
	}
}

func TestNew(t *testing.T) {
	tests := []struct {
		name   string
		adjust func(p *goodParams)
		err    string
	}{
		{
			name:   "NameMissing",
			adjust: func(p *goodParams) { p.name = "" },
			err:    "problem with parameters: name must be blockrelay or builderconfig",
		},
		{
			// The name is the value of the config label of the shared metrics, so it is one of a closed set.
			name:   "NameUnknown",
			adjust: func(p *goodParams) { p.name = "relay" },
			err:    "problem with parameters: name must be blockrelay or builderconfig",
		},
		{
			name:   "MonitorMissing",
			adjust: func(p *goodParams) { p.monitor = nil },
			err:    "problem with parameters: no monitor specified",
		},
		{
			name:   "MajordomoMissing",
			adjust: func(p *goodParams) { p.majordomo = nil },
			err:    "problem with parameters: no majordomo specified",
		},
		{
			name:   "SchedulerMissing",
			adjust: func(p *goodParams) { p.scheduler = nil },
			err:    "problem with parameters: no scheduler specified",
		},
		{
			name:   "ChainTimeMissing",
			adjust: func(p *goodParams) { p.chainTime = nil },
			err:    "problem with parameters: no chaintime specified",
		},
		{
			name:   "ValidatingAccountsProviderMissing",
			adjust: func(p *goodParams) { p.accounts = nil },
			err:    "problem with parameters: no validating accounts provider specified",
		},
		{
			name:   "FallbackFeeRecipientZero",
			adjust: func(p *goodParams) { p.fallbacks.FeeRecipient = bellatrix.ExecutionAddress{} },
			err:    "problem with parameters: no fallback fee recipient specified",
		},
		{
			name:   "FallbackGasLimitZero",
			adjust: func(p *goodParams) { p.fallbacks.GasLimit = 0 },
			err:    "problem with parameters: no fallback gas limit specified",
		},
		{
			name:   "TimeoutNegative",
			adjust: func(p *goodParams) { p.timeout = -time.Nanosecond },
			err:    "problem with parameters: timeout must not be negative",
		},
		{
			name:   "SchedulerFailing",
			adjust: func(p *goodParams) { p.scheduler = &recordingScheduler{err: errors.New("scheduler failed")} },
			err:    "failed to start execution config fetcher: scheduler failed",
		},
		{
			name:   "Good",
			adjust: func(*goodParams) {},
		},
		{
			name:   "GoodTimeout",
			adjust: func(p *goodParams) { p.timeout = fetchTimeout },
		},
		{
			// Fallback min bid and builder boost factor of 0 are valid values.
			name: "GoodZeroEPBSFallbacks",
			adjust: func(p *goodParams) {
				p.fallbacks.MinBid = 0
				p.fallbacks.BuilderBoostFactor = 0
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			params := newGoodParams()
			test.adjust(params)
			_, err := standard.New(context.Background(), params.options()...)
			if test.err != "" {
				require.EqualError(t, err, test.err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
