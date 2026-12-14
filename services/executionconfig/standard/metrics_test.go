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

	"github.com/attestantio/vouch/services/executionconfig/standard"
	prometheusmetrics "github.com/attestantio/vouch/services/metrics/prometheus"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
)

// counterValue returns the value of the "result" labelled counter in the family, or -1 if there is none.
func counterValue(t *testing.T, family string, result string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, candidate := range families {
		if candidate.GetName() != family {
			continue
		}
		for _, metric := range candidate.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "result" && label.GetValue() == result {
					return metric.GetCounter().GetValue()
				}
			}
		}
	}

	return -1
}

// timerCount returns the number of observations in the histogram family, or -1 if there is none.
func timerCount(t *testing.T, family string) int64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, candidate := range families {
		if candidate.GetName() == family {
			return int64(candidate.GetMetric()[0].GetHistogram().GetSampleCount())
		}
	}

	return -1
}

func newPrometheusMonitor(t *testing.T) *prometheusmetrics.Service {
	t.Helper()
	monitor, err := prometheusmetrics.New(context.Background(),
		prometheusmetrics.WithAddress(":12345"),
		prometheusmetrics.WithChainTime(&fakeChainTime{}),
	)
	require.NoError(t, err)

	return monitor
}

// TestMetricsPerInstance shows that two instances count into metrics of their own, under the names that
// the block relay and the builder configuration use.
func TestMetricsPerInstance(t *testing.T) {
	ctx := context.Background()
	monitor := newPrometheusMonitor(t)
	recorder := &recordingScheduler{}

	relayMajordomo := newRecordingMajordomo()
	relayMajordomo.respond(configURL, feeRecipient1)
	relay := newGoodParams()
	relay.name = "relay"
	relay.monitor = monitor
	relay.majordomo = relayMajordomo
	relay.scheduler = recorder
	relay.configURL = configURL
	_, err := standard.New(ctx, relay.options()...)
	require.NoError(t, err)

	builderMajordomo := newRecordingMajordomo()
	builderMajordomo.fail(configURL, errors.New("source unavailable"))
	builder := newGoodParams()
	builder.name = "builderconfig"
	builder.monitor = monitor
	builder.majordomo = builderMajordomo
	builder.scheduler = recorder
	builder.configURL = configURL
	_, err = standard.New(ctx, builder.options()...)
	require.NoError(t, err)

	// Each instance has fetched once, the relay successfully and the builder configuration not.
	require.InDelta(t, 1, counterValue(t, "vouch_relay_execution_config_total", "succeeded"), 0)
	require.InDelta(t, 0, counterValue(t, "vouch_relay_execution_config_total", "failed"), 0)
	require.InDelta(t, 0, counterValue(t, "vouch_builderconfig_execution_config_total", "succeeded"), 0)
	require.InDelta(t, 1, counterValue(t, "vouch_builderconfig_execution_config_total", "failed"), 0)
	require.EqualValues(t, 1, timerCount(t, "vouch_relay_execution_config_duration_seconds"))
	require.EqualValues(t, 1, timerCount(t, "vouch_builderconfig_execution_config_duration_seconds"))

	// A later fetch counts into its own instance only.
	recorder.job(t, "Fetch builderconfig execution configuration").job(ctx)
	require.InDelta(t, 1, counterValue(t, "vouch_relay_execution_config_total", "succeeded"), 0)
	require.InDelta(t, 2, counterValue(t, "vouch_builderconfig_execution_config_total", "failed"), 0)
	require.EqualValues(t, 1, timerCount(t, "vouch_relay_execution_config_duration_seconds"))
	require.EqualValues(t, 2, timerCount(t, "vouch_builderconfig_execution_config_duration_seconds"))
}

// TestMetricsSameName shows that a second instance of a name shares the metrics of the first, rather than
// failing to register them.
func TestMetricsSameName(t *testing.T) {
	ctx := context.Background()
	monitor := newPrometheusMonitor(t)

	for range 2 {
		majordomoSvc := newRecordingMajordomo()
		majordomoSvc.respond(configURL, feeRecipient1)
		params := newGoodParams()
		params.name = "samename"
		params.monitor = monitor
		params.majordomo = majordomoSvc
		params.configURL = configURL
		_, err := standard.New(ctx, params.options()...)
		require.NoError(t, err)
	}

	require.InDelta(t, 2, counterValue(t, "vouch_samename_execution_config_total", "succeeded"), 0)
	require.EqualValues(t, 2, timerCount(t, "vouch_samename_execution_config_duration_seconds"))
}

// TestMetricsFailedAccounts shows that a fetch that cannot obtain the validating accounts counts as failed.
func TestMetricsFailedAccounts(t *testing.T) {
	ctx := context.Background()
	monitor := newPrometheusMonitor(t)
	accounts := newSwitchableAccounts()
	accounts.setFailing(true)
	params := newGoodParams()
	params.name = "accountsfailing"
	params.monitor = monitor
	params.accounts = accounts
	_, err := standard.New(ctx, params.options()...)
	require.NoError(t, err)

	require.InDelta(t, 1, counterValue(t, "vouch_accountsfailing_execution_config_total", "failed"), 0)
	require.InDelta(t, 0, counterValue(t, "vouch_accountsfailing_execution_config_total", "succeeded"), 0)
}
