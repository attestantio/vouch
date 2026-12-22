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

// labelled returns the metric of the family whose labels are the given ones, or nil if there is none.
func labelled(family *dto.MetricFamily, labels map[string]string) *dto.Metric {
	if family == nil {
		return nil
	}
	for _, metric := range family.GetMetric() {
		matched := 0
		for _, label := range metric.GetLabel() {
			if value, exists := labels[label.GetName()]; exists && value == label.GetValue() {
				matched++
			}
		}
		if matched == len(labels) && len(metric.GetLabel()) == len(labels) {
			return metric
		}
	}

	return nil
}

// resultValue returns the value of the counter of the config and result in the registry, or -1 if there is none.
func resultValue(t *testing.T, registry *prometheus.Registry, config string, result string) float64 {
	t.Helper()
	metric := labelled(gatherFamily(t, registry, testTotal), map[string]string{"config": config, "result": result})
	if metric == nil {
		return -1
	}

	return metric.GetCounter().GetValue()
}

// sampleCount returns the number of observations of the config in the registry, or -1 if there is none.
func sampleCount(t *testing.T, registry *prometheus.Registry, config string) int64 {
	t.Helper()
	metric := labelled(gatherFamily(t, registry, testDuration), map[string]string{"config": config})
	if metric == nil {
		return -1
	}

	return int64(metric.GetHistogram().GetSampleCount())
}

// TestRegisterFetchMetricsStartsAtZero shows that both results of the config, and its timer, are present at zero before
// any fetch.
func TestRegisterFetchMetricsStartsAtZero(t *testing.T) {
	registry := prometheus.NewRegistry()

	metrics, err := registerFetchMetrics(registry, "builderconfig")
	require.NoError(t, err)
	require.NotNil(t, metrics)

	require.InDelta(t, 0, resultValue(t, registry, "builderconfig", "succeeded"), 0)
	require.InDelta(t, 0, resultValue(t, registry, "builderconfig", "failed"), 0)
	require.EqualValues(t, 0, sampleCount(t, registry, "builderconfig"))
}

// TestRegisterFetchMetricsShared shows that a second registration shares the collectors of the first, rather than
// failing to register, and counts under its own config.
func TestRegisterFetchMetricsShared(t *testing.T) {
	registry := prometheus.NewRegistry()

	relay, err := registerFetchMetrics(registry, "blockrelay")
	require.NoError(t, err)
	builder, err := registerFetchMetrics(registry, "builderconfig")
	require.NoError(t, err)

	relay.observe(time.Second, true)
	builder.observe(time.Second, false)
	builder.observe(time.Second, false)

	require.InDelta(t, 1, resultValue(t, registry, "blockrelay", "succeeded"), 0)
	require.InDelta(t, 0, resultValue(t, registry, "blockrelay", "failed"), 0)
	require.EqualValues(t, 1, sampleCount(t, registry, "blockrelay"))
	require.InDelta(t, 0, resultValue(t, registry, "builderconfig", "succeeded"), 0)
	require.InDelta(t, 2, resultValue(t, registry, "builderconfig", "failed"), 0)
	require.EqualValues(t, 2, sampleCount(t, registry, "builderconfig"))
}

// TestRegisterFetchMetricsClash shows that metrics fail to register when others of the same name are registered
// with a different description, such as the metrics without the config label.
func TestRegisterFetchMetricsClash(t *testing.T) {
	// The description that the metrics register with, so that each case breaks one thing of it.
	scratch := prometheus.NewRegistry()
	_, err := registerFetchMetrics(scratch, "blockrelay")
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
			}, []string{"config", "result"}),
		},
		{
			name: "CounterLabels",
			collector: prometheus.NewCounterVec(prometheus.CounterOpts{
				Namespace: "vouch",
				Subsystem: "relay_execution_config",
				Name:      "total",
				Help:      counterHelp,
			}, []string{"result"}),
		},
		{
			name: "TimerHelp",
			collector: prometheus.NewHistogramVec(prometheus.HistogramOpts{
				Namespace: "vouch",
				Subsystem: "relay_execution_config",
				Name:      "duration_seconds",
				Help:      "Not the help of the execution configuration service",
			}, []string{"config"}),
		},
		{
			name: "TimerLabels",
			collector: prometheus.NewHistogram(prometheus.HistogramOpts{
				Namespace: "vouch",
				Subsystem: "relay_execution_config",
				Name:      "duration_seconds",
				Help:      timerHelp,
			}),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			registry := prometheus.NewRegistry()
			require.NoError(t, registry.Register(test.collector))

			metrics, err := registerFetchMetrics(registry, "blockrelay")
			require.ErrorContains(t, err, "a previously registered descriptor")
			require.Nil(t, metrics)
		})
	}
}
