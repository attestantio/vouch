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

package util_test

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/vouch/util"
	"github.com/stretchr/testify/require"
)

func TestRouteMissingStatus(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		status int
	}{
		{name: "Nil"},
		{name: "NotAPIError", err: errors.New("connection refused")},
		{name: "NotFound", err: &api.Error{StatusCode: http.StatusNotFound}, status: http.StatusNotFound},
		{name: "MethodNotAllowed", err: &api.Error{StatusCode: http.StatusMethodNotAllowed}, status: http.StatusMethodNotAllowed},
		{name: "NotImplemented", err: &api.Error{StatusCode: http.StatusNotImplemented}, status: http.StatusNotImplemented},
		{name: "Wrapped", err: fmt.Errorf("failed to request builders: %w", &api.Error{StatusCode: http.StatusNotFound}), status: http.StatusNotFound},
		{name: "BadRequest", err: &api.Error{StatusCode: http.StatusBadRequest}},
		{name: "InternalServerError", err: &api.Error{StatusCode: http.StatusInternalServerError}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.status, util.RouteMissingStatus(test.err))
		})
	}
}
