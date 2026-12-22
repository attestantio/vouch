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
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/attestantio/vouch/services/executionconfig/standard"
	prometheusmetrics "github.com/attestantio/vouch/services/metrics/prometheus"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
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

// The default registry outlives a test, so a run of a test finds what the runs before it in the same process left, as
// with -count.  A test reads a metric as it grows from when it first looks at it, and not as it stands.

// counterWatch is a "result" labelled counter that is read as it grows.
type counterWatch struct {
	family string
	result string
	start  float64
}

// watchCounter starts to watch the counter, as it stands now.  A counter that does not exist yet starts from zero.
func watchCounter(t *testing.T, family string, result string) *counterWatch {
	t.Helper()

	return &counterWatch{family: family, result: result, start: max(counterValue(t, family, result), 0)}
}

// increase returns by how much the counter has grown since it was watched, or -1 if there is no such counter.
func (w *counterWatch) increase(t *testing.T) float64 {
	t.Helper()
	value := counterValue(t, w.family, w.result)
	if value < 0 {
		return -1
	}

	return value - w.start
}

// timerWatch is a timer that is read as it grows.
type timerWatch struct {
	family string
	start  int64
}

// watchTimer starts to watch the timer, as it stands now.  A timer that does not exist yet starts from zero.
func watchTimer(t *testing.T, family string) *timerWatch {
	t.Helper()

	return &timerWatch{family: family, start: max(timerCount(t, family), 0)}
}

// increase returns by how many observations the timer has grown since it was watched, or -1 if there is no such timer.
func (w *timerWatch) increase(t *testing.T) int64 {
	t.Helper()
	count := timerCount(t, w.family)
	if count < 0 {
		return -1
	}

	return count - w.start
}

func newPrometheusMonitor(t *testing.T) *prometheusmetrics.Service {
	t.Helper()
	monitor, err := prometheusmetrics.New(context.Background(),
		prometheusmetrics.WithLogLevel(zerolog.Disabled),
		prometheusmetrics.WithAddress(":12345"),
		prometheusmetrics.WithChainTime(&fakeChainTime{}),
	)
	require.NoError(t, err)

	return monitor
}

// The metrics of the execution configuration fetches, which every instance reports into.
const (
	relayTotal    = "vouch_relay_execution_config_total"
	relayDuration = "vouch_relay_execution_config_duration_seconds"
)

// TestMetricsSharedByInstances shows that the relay and builderconfig instances report into the one set of relay
// metrics, and that there is no set for builderconfig.
func TestMetricsSharedByInstances(t *testing.T) {
	ctx := context.Background()
	monitor := newPrometheusMonitor(t)
	recorder := &recordingScheduler{}
	succeeded := watchCounter(t, relayTotal, "succeeded")
	failed := watchCounter(t, relayTotal, "failed")
	timer := watchTimer(t, relayDuration)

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
	require.InDelta(t, 1, succeeded.increase(t), 0)
	require.InDelta(t, 1, failed.increase(t), 0)
	require.EqualValues(t, 2, timer.increase(t))

	// A later fetch of either instance counts into the same metrics.
	recorder.job(t, "Fetch builderconfig execution configuration").job(ctx)
	require.InDelta(t, 1, succeeded.increase(t), 0)
	require.InDelta(t, 2, failed.increase(t), 0)
	require.EqualValues(t, 3, timer.increase(t))

	// A builderconfig fetch that succeeds counts as a success too.
	builderMajordomo.respond(configURL, feeRecipient1)
	recorder.job(t, "Fetch builderconfig execution configuration").job(ctx)
	require.InDelta(t, 2, succeeded.increase(t), 0)
	require.InDelta(t, 2, failed.increase(t), 0)
	require.EqualValues(t, 4, timer.increase(t))

	families, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, family := range families {
		require.False(t, strings.HasPrefix(family.GetName(), "vouch_builderconfig_execution_config"),
			"unexpected metric %s", family.GetName())
	}
}

// TestMetricsRegistrationFailure shows that an instance does not start if its metrics clash with metrics that are
// already registered.  The default registry of this process already holds the real metrics, so the clash is set up
// in a process of its own.
func TestMetricsRegistrationFailure(t *testing.T) {
	const clashEnv = "VOUCH_EXECUTIONCONFIG_METRICS_CLASH"
	if os.Getenv(clashEnv) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestMetricsRegistrationFailure$")
		cmd.Env = append(os.Environ(), clashEnv+"=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, string(output))

		return
	}

	require.NoError(t, prometheus.Register(prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: relayTotal,
		Help: "A clashing metric",
	}, []string{"result"})))
	params := newGoodParams()
	params.monitor = newPrometheusMonitor(t)
	_, err := standard.New(context.Background(), params.options()...)
	require.ErrorContains(t, err, "failed to register metrics")
}

// TestMetricsNullMonitor shows that an instance without prometheus metrics records nothing, although other
// instances report into metrics that exist.
func TestMetricsNullMonitor(t *testing.T) {
	ctx := context.Background()

	// An instance with prometheus metrics creates them, so that the instance without could count into them.
	prometheusParams := newGoodParams()
	prometheusParams.monitor = newPrometheusMonitor(t)
	_, err := standard.New(ctx, prometheusParams.options()...)
	require.NoError(t, err)

	succeeded := watchCounter(t, relayTotal, "succeeded")
	failed := watchCounter(t, relayTotal, "failed")
	timer := watchTimer(t, relayDuration)

	majordomoSvc := newRecordingMajordomo()
	majordomoSvc.respond(configURL, feeRecipient1)
	params := newGoodParams()
	params.majordomo = majordomoSvc
	params.configURL = configURL
	_, err = standard.New(ctx, params.options()...)
	require.NoError(t, err)

	require.Equal(t, 1, majordomoSvc.requests(configURL))
	require.InDelta(t, 0, succeeded.increase(t), 0)
	require.InDelta(t, 0, failed.increase(t), 0)
	require.EqualValues(t, 0, timer.increase(t))
}

// TestMetricsFailedAccounts shows that a fetch that cannot obtain the validating accounts counts as failed, for the
// builderconfig instance as for the relay one.
func TestMetricsFailedAccounts(t *testing.T) {
	ctx := context.Background()
	monitor := newPrometheusMonitor(t)
	failed := watchCounter(t, relayTotal, "failed")
	succeeded := watchCounter(t, relayTotal, "succeeded")
	accounts := newSwitchableAccounts()
	accounts.setFailing(true)
	params := newGoodParams()
	params.name = "builderconfig"
	params.monitor = monitor
	params.accounts = accounts
	_, err := standard.New(ctx, params.options()...)
	require.NoError(t, err)

	require.InDelta(t, 1, failed.increase(t), 0)
	require.InDelta(t, 0, succeeded.increase(t), 0)
}

// TestMetricsBuckets shows the buckets of the duration metric that the builderconfig instance reports into, as
// documented: increments of 0.1 seconds up to 4 seconds.
func TestMetricsBuckets(t *testing.T) {
	params := newGoodParams()
	params.name = "builderconfig"
	params.monitor = newPrometheusMonitor(t)
	_, err := standard.New(context.Background(), params.options()...)
	require.NoError(t, err)

	families, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	var bounds []float64
	for _, family := range families {
		if family.GetName() != relayDuration {
			continue
		}
		for _, bucket := range family.GetMetric()[0].GetHistogram().GetBucket() {
			bounds = append(bounds, bucket.GetUpperBound())
		}
	}

	expected := make([]float64, 40)
	for i := range expected {
		expected[i] = float64(i+1) / 10
	}
	require.Len(t, bounds, len(expected))
	require.InDeltaSlice(t, expected, bounds, 1e-9)
}
