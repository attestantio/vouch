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
	"sync"
	"sync/atomic"
	"time"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/accountmanager"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/blockrelay"
	v2 "github.com/attestantio/vouch/services/blockrelay/v2"
	"github.com/attestantio/vouch/services/chaintime"
	"github.com/pkg/errors"
	"github.com/rs/zerolog"
	zerologger "github.com/rs/zerolog/log"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
	"github.com/wealdtech/go-majordomo"
)

// Service fetches an execution configuration, and provides the proposer configuration that it resolves.
// Several instances can run side by side, each with its own name, source and fallbacks.
type Service struct {
	log                        zerolog.Logger
	fetchMetrics               *fetchMetrics
	validatingAccountsProvider accountmanager.ValidatingAccountsProvider
	majordomo                  majordomo.Service
	chainTime                  chaintime.Service
	name                       string
	configURL                  string
	clientCertURL              string
	clientKeyURL               string
	caCertURL                  string
	fallbacks                  beaconblockproposer.Fallbacks
	activeUntil                phase0.Epoch
	warnMinValue               bool
	// timeout is the longest that a fetch of the configuration can take.  If it is zero there is no limit.  It bounds the
	// requests that majordomo makes with the context of the request, which WithTimeout says more of.
	timeout time.Duration
	// executionConfig is the latest configuration fetched, or an empty one that resolves every value from the
	// fallbacks.  It is never nil.
	executionConfig blockrelay.ExecutionConfigurator
	// minValueWarned is set while the loaded execution configuration has min_value without an ePBS min_bid,
	// so the warning is logged once per change rather than on every fetch.
	minValueWarned    atomic.Bool
	executionConfigMu sync.RWMutex
}

// New creates a new execution configuration service.
// It fetches the configuration once before returning, as other services need it immediately, then keeps
// it up to date.
func New(ctx context.Context, params ...Parameter) (*Service, error) {
	parameters, err := parseAndCheckParameters(params...)
	if err != nil {
		return nil, errors.Wrap(err, "problem with parameters")
	}

	// Set logging.
	logService := parameters.logServiceName
	if logService == "" {
		logService = "executionconfig"
	}
	log := zerologger.With().Str("service", logService).Str("impl", "standard").Str("name", parameters.name).Logger()
	if parameters.logLevel != log.GetLevel() {
		log = log.Level(parameters.logLevel)
	}

	fetchMetrics, err := newFetchMetrics(parameters.monitor, parameters.name)
	if err != nil {
		return nil, errors.Wrap(err, "failed to register metrics")
	}

	s := &Service{
		log:                        log,
		fetchMetrics:               fetchMetrics,
		validatingAccountsProvider: parameters.validatingAccountsProvider,
		majordomo:                  parameters.majordomo,
		chainTime:                  parameters.chainTime,
		name:                       parameters.name,
		configURL:                  parameters.configURL,
		clientCertURL:              parameters.clientCertURL,
		clientKeyURL:               parameters.clientKeyURL,
		caCertURL:                  parameters.caCertURL,
		fallbacks:                  parameters.fallbacks,
		activeUntil:                parameters.activeUntil,
		warnMinValue:               parameters.warnMinValue,
		timeout:                    parameters.timeout,
		executionConfig:            &v2.ExecutionConfig{Version: 2},
	}

	// Carry out initial fetch of execution configuration.
	// Need to run this inline, as other modules need this information.
	s.fetch(ctx)

	// Periodically fetch the execution configuration.  The job is its own class, so that the metrics of the scheduler
	// count the jobs of one instance apart from those of another.
	jobName := parameters.jobName
	if jobName == "" {
		jobName = fmt.Sprintf("Fetch %s execution configuration", s.name)
	}
	if err := parameters.scheduler.SchedulePeriodicJob(ctx,
		jobName,
		jobName,
		s.fetchRuntime,
		s.fetch,
	); err != nil {
		return nil, errors.Wrap(err, "failed to start execution config fetcher")
	}

	return s, nil
}

// ProposerConfig returns the proposer configuration for the given validator.
func (s *Service) ProposerConfig(ctx context.Context,
	account e2wtypes.Account,
	pubkey phase0.BLSPubKey,
) (
	*beaconblockproposer.ProposerConfig,
	error,
) {
	s.executionConfigMu.RLock()
	executionConfig := s.executionConfig
	s.executionConfigMu.RUnlock()

	return executionConfig.ProposerConfig(ctx, account, pubkey, s.fallbacks)
}
