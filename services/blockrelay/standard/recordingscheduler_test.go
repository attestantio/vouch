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
	"sync"
	"time"

	"github.com/attestantio/vouch/services/scheduler"
)

// recordingScheduler keeps the periodic jobs it is given, by name, so that a test can run them on demand.
type recordingScheduler struct {
	// err is returned instead of scheduling a periodic job, if it is set.
	err     error
	mutex   sync.Mutex
	jobs    map[string]scheduler.JobFunc
	classes map[string]string
}

func newRecordingScheduler() *recordingScheduler {
	return &recordingScheduler{jobs: make(map[string]scheduler.JobFunc), classes: make(map[string]string)}
}

// class returns the class of the periodic job with the given name, or an empty string if there is none.
func (s *recordingScheduler) class(name string) string {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	return s.classes[name]
}

// job returns the periodic job with the given name, or nil if there is none.
func (s *recordingScheduler) job(name string) scheduler.JobFunc {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	return s.jobs[name]
}

func (*recordingScheduler) ScheduleJob(context.Context, string, string, time.Time, scheduler.JobFunc) error {
	return nil
}

func (s *recordingScheduler) SchedulePeriodicJob(_ context.Context, class string, name string, _ scheduler.RuntimeFunc, job scheduler.JobFunc) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.err != nil {
		return s.err
	}
	if _, exists := s.jobs[name]; exists {
		return scheduler.ErrJobAlreadyExists
	}
	s.jobs[name] = job
	s.classes[name] = class

	return nil
}

func (*recordingScheduler) CancelJob(context.Context, string) error   { return nil }
func (*recordingScheduler) CancelJobIfExists(context.Context, string) {}
func (*recordingScheduler) CancelJobs(context.Context, string)        {}
func (*recordingScheduler) RunJob(context.Context, string) error      { return nil }
func (*recordingScheduler) JobExists(context.Context, string) bool    { return false }
func (*recordingScheduler) RunJobIfExists(context.Context, string)    {}
func (*recordingScheduler) ListJobs(context.Context) []string         { return nil }
