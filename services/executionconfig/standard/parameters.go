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
	"time"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/accountmanager"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/services/chaintime"
	"github.com/attestantio/vouch/services/metrics"
	"github.com/attestantio/vouch/services/scheduler"
	"github.com/pkg/errors"
	"github.com/rs/zerolog"
	"github.com/wealdtech/go-majordomo"
)

type parameters struct {
	monitor                    metrics.Service
	validatingAccountsProvider accountmanager.ValidatingAccountsProvider
	logLevel                   zerolog.Level
	majordomo                  majordomo.Service
	scheduler                  scheduler.Service
	chainTime                  chaintime.Service
	name                       string
	configURL                  string
	clientCertURL              string
	clientKeyURL               string
	caCertURL                  string
	fallbacks                  beaconblockproposer.Fallbacks
	activeUntil                phase0.Epoch
	warnMinValue               bool
	timeout                    time.Duration
	logServiceName             string
	jobName                    string
}

// Parameter is the interface for service parameters.
type Parameter interface {
	apply(p *parameters)
}

type parameterFunc func(*parameters)

func (f parameterFunc) apply(p *parameters) {
	f(p)
}

// WithLogLevel sets the log level for the module.
func WithLogLevel(logLevel zerolog.Level) Parameter {
	return parameterFunc(func(p *parameters) {
		p.logLevel = logLevel
	})
}

// WithMonitor sets the monitor for the module.
func WithMonitor(monitor metrics.Service) Parameter {
	return parameterFunc(func(p *parameters) {
		p.monitor = monitor
	})
}

// WithMajordomo sets majordomo for the module.
func WithMajordomo(majordomo majordomo.Service) Parameter {
	return parameterFunc(func(p *parameters) {
		p.majordomo = majordomo
	})
}

// WithScheduler provides the scheduler service.
func WithScheduler(scheduler scheduler.Service) Parameter {
	return parameterFunc(func(p *parameters) {
		p.scheduler = scheduler
	})
}

// WithChainTime sets the chaintime service.
func WithChainTime(service chaintime.Service) Parameter {
	return parameterFunc(func(p *parameters) {
		p.chainTime = service
	})
}

// WithValidatingAccountsProvider sets the validating accounts provider.
func WithValidatingAccountsProvider(provider accountmanager.ValidatingAccountsProvider) Parameter {
	return parameterFunc(func(p *parameters) {
		p.validatingAccountsProvider = provider
	})
}

// WithName sets the name of this instance.  The name is in the instance's log lines, and in its scheduler job name
// unless WithJobName sets one, so that several instances can run side by side.  The instances share their metrics, in
// which the name is the value of the config label, so it must be blockrelay or builderconfig: the execution
// configuration that the instance fetches, whichever section its settings come from.
func WithName(name string) Parameter {
	return parameterFunc(func(p *parameters) {
		p.name = name
	})
}

// WithLogService sets the service that the log lines of this instance name.  Without it they name executionconfig.
func WithLogService(service string) Parameter {
	return parameterFunc(func(p *parameters) {
		p.logServiceName = service
	})
}

// WithJobName sets the name of the scheduler job that fetches the configuration.  The job is also the class under
// which the scheduler's metrics count it.  Without it the name is "Fetch <name> execution configuration".
func WithJobName(name string) Parameter {
	return parameterFunc(func(p *parameters) {
		p.jobName = name
	})
}

// WithConfigURL sets the URL for the config server.  Without it only the fallbacks apply.
func WithConfigURL(url string) Parameter {
	return parameterFunc(func(p *parameters) {
		p.configURL = url
	})
}

// WithClientCertURL sets the URL for the client certificate when carrying out dynamic requests.
func WithClientCertURL(url string) Parameter {
	return parameterFunc(func(p *parameters) {
		p.clientCertURL = url
	})
}

// WithClientKeyURL sets the URL for the client key when carrying out dynamic requests.
func WithClientKeyURL(url string) Parameter {
	return parameterFunc(func(p *parameters) {
		p.clientKeyURL = url
	})
}

// WithCACertURL sets the URL for the CA certificate when carrying out dynamic requests.
func WithCACertURL(url string) Parameter {
	return parameterFunc(func(p *parameters) {
		p.caCertURL = url
	})
}

// WithFallbacks sets the values used when the execution configuration does not supply them.
func WithFallbacks(fallbacks beaconblockproposer.Fallbacks) Parameter {
	return parameterFunc(func(p *parameters) {
		p.fallbacks = fallbacks
	})
}

// WithActiveUntil sets the epoch from which the service no longer fetches the execution configuration.  The last
// configuration fetched keeps being served.  Without it the service fetches indefinitely.
func WithActiveUntil(epoch phase0.Epoch) Parameter {
	return parameterFunc(func(p *parameters) {
		p.activeUntil = epoch
	})
}

// WithMinValueWarning sets whether to warn when a loaded configuration has a min_value that Gloas ignores.
func WithMinValueWarning(warn bool) Parameter {
	return parameterFunc(func(p *parameters) {
		p.warnMinValue = warn
	})
}

// WithTimeout sets the deadline of a fetch of the execution configuration, including the first, which New
// carries out.  A fetch that takes longer fails like any other.  Without it a fetch has no deadline.
// The limit is the deadline of the context of each request that the fetch makes, so it holds only where majordomo
// honours the context.  In majordomo v1.1.2 it does for requests to an http or https location, except the read of the
// client certificate, which majordomo makes without the context, and for gsm reads.  It does not for asm or file reads.
// The lookup of the validating accounts before the first request is not limited either.
func WithTimeout(timeout time.Duration) Parameter {
	return parameterFunc(func(p *parameters) {
		p.timeout = timeout
	})
}

// parseAndCheckParameters parses and checks parameters to ensure that mandatory parameters are present and correct.
func parseAndCheckParameters(params ...Parameter) (*parameters, error) {
	parameters := parameters{
		logLevel:    zerolog.GlobalLevel(),
		activeUntil: chaintime.FarFutureEpoch,
	}
	for _, p := range params {
		p.apply(&parameters)
	}

	if err := parameters.validate(); err != nil {
		return nil, err
	}

	return &parameters, nil
}

func (p *parameters) validate() error {
	checks := []struct {
		valid bool
		err   string
	}{
		{p.name == "blockrelay" || p.name == "builderconfig", "name must be blockrelay or builderconfig"},
		{p.monitor != nil, "no monitor specified"},
		{p.majordomo != nil, "no majordomo specified"},
		{p.scheduler != nil, "no scheduler specified"},
		{p.chainTime != nil, "no chaintime specified"},
		{p.validatingAccountsProvider != nil, "no validating accounts provider specified"},
		{!p.fallbacks.FeeRecipient.IsZero(), "no fallback fee recipient specified"},
		{p.fallbacks.GasLimit != 0, "no fallback gas limit specified"},
		{p.timeout >= 0, "timeout must not be negative"},
	}
	for _, check := range checks {
		if !check.valid {
			return errors.New(check.err)
		}
	}

	return nil
}
