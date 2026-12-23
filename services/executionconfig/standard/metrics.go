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

	"github.com/attestantio/vouch/services/metrics"
	"github.com/pkg/errors"
	"github.com/prometheus/client_golang/prometheus"
)

// fetchMetrics holds the metrics of an instance's execution configuration fetches.  Every instance reports into the
// same metrics, under the relay execution configuration subsystem, so that a consumer reads one metric before and
// after the Gloas fork.  The config label, the name of the instance, tells the instances apart.
type fetchMetrics struct {
	counter *prometheus.CounterVec
	timer   prometheus.Observer
}

// newFetchMetrics creates and registers the metrics, or takes the ones that another instance registered, for the
// named instance.  It returns nil if the monitor does not present prometheus metrics.
func newFetchMetrics(monitor metrics.Service, name string) (*fetchMetrics, error) {
	if monitor.Presenter() != "prometheus" {
		return nil, nil
	}

	return registerFetchMetrics(prometheus.DefaultRegisterer, name)
}

// registerFetchMetrics registers the metrics with the registerer, for the given config, which is blockrelay or
// builderconfig as WithName requires.  The metrics that are already registered with it are shared, as long as they
// are described in the same way.
func registerFetchMetrics(registerer prometheus.Registerer, config string) (*fetchMetrics, error) {
	const subsystem = "relay_execution_config"
	counter := prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "vouch",
		Subsystem: subsystem,
		Name:      "total",
		Help:      "The number of execution configuration operations",
	}, []string{"config", "result"})
	if err := registerer.Register(counter); err != nil {
		// A second instance shares the first one's collector.
		var alreadyRegisteredError prometheus.AlreadyRegisteredError
		if !errors.As(err, &alreadyRegisteredError) {
			return nil, err
		}
		counter = alreadyRegisteredError.ExistingCollector.(*prometheus.CounterVec)
	}
	counter.WithLabelValues(config, "succeeded").Add(0)
	counter.WithLabelValues(config, "failed").Add(0)

	timer := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "vouch",
		Subsystem: subsystem,
		Name:      "duration_seconds",
		Help:      "The time vouch spends in the execution config operation.",
		Buckets: []float64{
			0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0,
			1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8, 1.9, 2.0,
			2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 3.0,
			3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 3.9, 4.0,
		},
	}, []string{"config"})
	if err := registerer.Register(timer); err != nil {
		var alreadyRegisteredError prometheus.AlreadyRegisteredError
		if !errors.As(err, &alreadyRegisteredError) {
			return nil, err
		}
		timer = alreadyRegisteredError.ExistingCollector.(*prometheus.HistogramVec)
	}

	return &fetchMetrics{
		counter: counter.MustCurryWith(prometheus.Labels{"config": config}),
		timer:   timer.WithLabelValues(config),
	}, nil
}

// Record an execution configuration operation.  Nothing is recorded without metrics.
func (m *fetchMetrics) observe(duration time.Duration, succeeded bool) {
	if m == nil {
		return
	}

	m.timer.Observe(duration.Seconds())
	if succeeded {
		m.counter.WithLabelValues("succeeded").Add(1)
	} else {
		m.counter.WithLabelValues("failed").Add(1)
	}
}
