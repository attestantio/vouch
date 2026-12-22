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
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"
)

const (
	testTotal    = "vouch_relay_execution_config_total"
	testDuration = "vouch_relay_execution_config_duration_seconds"
)

// gatherFamily returns the family of the registry with the given name, or nil if there is none.
func gatherFamily(t *testing.T, registry *prometheus.Registry, name string) *dto.MetricFamily {
	t.Helper()
	families, err := registry.Gather()
	require.NoError(t, err)
	for _, family := range families {
		if family.GetName() == name {
			return family
		}
	}

	return nil
}

// resultValue returns the value of the "result" labelled counter in the registry, or -1 if there is none.
func resultValue(t *testing.T, registry *prometheus.Registry, result string) float64 {
	t.Helper()
	family := gatherFamily(t, registry, testTotal)
	if family == nil {
		return -1
	}
	for _, metric := range family.GetMetric() {
		for _, label := range metric.GetLabel() {
			if label.GetName() == "result" && label.GetValue() == result {
				return metric.GetCounter().GetValue()
			}
		}
	}

	return -1
}

// TestRegisterFetchMetricsStartsAtZero shows that both results are present, at zero, before any fetch.
func TestRegisterFetchMetricsStartsAtZero(t *testing.T) {
	registry := prometheus.NewRegistry()

	metrics, err := registerFetchMetrics(registry)
	require.NoError(t, err)
	require.NotNil(t, metrics)

	require.InDelta(t, 0, resultValue(t, registry, "succeeded"), 0)
	require.InDelta(t, 0, resultValue(t, registry, "failed"), 0)
	timer := gatherFamily(t, registry, testDuration)
	require.NotNil(t, timer)
	require.EqualValues(t, 0, timer.GetMetric()[0].GetHistogram().GetSampleCount())
}

// TestRegisterFetchMetricsShared shows that a second registration shares the collectors of the first, rather than
// failing to register.
func TestRegisterFetchMetricsShared(t *testing.T) {
	registry := prometheus.NewRegistry()

	first, err := registerFetchMetrics(registry)
	require.NoError(t, err)
	second, err := registerFetchMetrics(registry)
	require.NoError(t, err)

	first.observe(time.Second, true)
	second.observe(time.Second, false)
	second.observe(time.Second, false)

	require.InDelta(t, 1, resultValue(t, registry, "succeeded"), 0)
	require.InDelta(t, 2, resultValue(t, registry, "failed"), 0)
	timer := gatherFamily(t, registry, testDuration)
	require.NotNil(t, timer)
	require.EqualValues(t, 3, timer.GetMetric()[0].GetHistogram().GetSampleCount())
}

// TestRegisterFetchMetricsClash shows that metrics fail to register when others of the same name are registered
// with a different description.
func TestRegisterFetchMetricsClash(t *testing.T) {
	// The description that the metrics register with, so that each case breaks one thing of it.
	scratch := prometheus.NewRegistry()
	_, err := registerFetchMetrics(scratch)
	require.NoError(t, err)
	counterHelp := gatherFamily(t, scratch, testTotal).GetHelp()
	timerHelp := gatherFamily(t, scratch, testDuration).GetHelp()

	tests := []struct {
		name      string
		collector prometheus.Collector
	}{
		{
			name: "CounterHelp",
			collector: prometheus.NewCounterVec(prometheus.CounterOpts{
				Namespace: "vouch",
				Subsystem: "relay_execution_config",
				Name:      "total",
				Help:      "Not the help of the execution configuration service",
			}, []string{"result"}),
		},
		{
			name: "CounterLabels",
			collector: prometheus.NewCounterVec(prometheus.CounterOpts{
				Namespace: "vouch",
				Subsystem: "relay_execution_config",
				Name:      "total",
				Help:      counterHelp,
			}, []string{"other"}),
		},
		{
			name: "TimerHelp",
			collector: prometheus.NewHistogram(prometheus.HistogramOpts{
				Namespace: "vouch",
				Subsystem: "relay_execution_config",
				Name:      "duration_seconds",
				Help:      "Not the help of the execution configuration service",
			}),
		},
		{
			name: "TimerLabels",
			collector: prometheus.NewHistogramVec(prometheus.HistogramOpts{
				Namespace: "vouch",
				Subsystem: "relay_execution_config",
				Name:      "duration_seconds",
				Help:      timerHelp,
			}, []string{"other"}),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			registry := prometheus.NewRegistry()
			require.NoError(t, registry.Register(test.collector))

			metrics, err := registerFetchMetrics(registry)
			require.ErrorContains(t, err, "a previously registered descriptor")
			require.Nil(t, metrics)
		})
	}
}
