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

package v2_test

import (
	"encoding/json"
	"fmt"
	"math"
	neturl "net/url"
	"strings"
	"testing"

	v2 "github.com/attestantio/vouch/services/blockrelay/v2"
	"github.com/stretchr/testify/require"
)

func TestEPBSBuilderConfigValidation(t *testing.T) {
	validPubkey := "0x" + strings.Repeat("11", 48)
	validBuilder := func(overrides string) string {
		return fmt.Sprintf(`{"url":"https://builder.example","auth_data":"0xdeadbeef","builder_pubkeys":[%q],"max_execution_payment":"0","min_bid":"1","builder_boost_factor":100%s}`, validPubkey, overrides)
	}
	config := func(builder string) []byte {
		return fmt.Appendf(nil, `{"version":2,"epbs_builder_config":{"builders":[%s]}}`, builder)
	}

	tests := []struct {
		name  string
		input []byte
		err   string
	}{
		{name: "URLMissing", input: config(validBuilder(`,"url":""`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder URL is missing"},
		{name: "URLInvalidScheme", input: config(validBuilder(`,"url":"ftp://builder.example"`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder URL is invalid"},
		{name: "URLWithoutHost", input: config(validBuilder(`,"url":"https:///bid"`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder URL is invalid"},
		{name: "URLTooLong", input: config(validBuilder(fmt.Sprintf(`,"url":"https://%s.example"`, strings.Repeat("a", 2041)))), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder URL exceeds 2048 bytes"},
		{name: "AuthMissing", input: config(validBuilder(`,"auth_data":""`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder authorization data is missing"},
		{name: "AuthWithoutPrefix", input: config(validBuilder(`,"auth_data":"deadbeef"`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder authorization data is missing 0x prefix"},
		{name: "AuthInvalidHex", input: config(validBuilder(`,"auth_data":"0xsecret"`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder authorization data is invalid hex"},
		{name: "AuthEmpty", input: config(validBuilder(`,"auth_data":"0x"`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder authorization data is empty"},
		{name: "AuthTooLong", input: config(validBuilder(fmt.Sprintf(`,"auth_data":"0x%s"`, strings.Repeat("11", 4097)))), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder authorization data exceeds 4096 bytes"},
		{name: "PubkeysMissing", input: config(validBuilder(`,"builder_pubkeys":null`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder public key allowlist is missing"},
		{name: "PubkeyWithoutPrefix", input: config(validBuilder(`,"builder_pubkeys":["11"]`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder public key 0 is missing 0x prefix"},
		{name: "PubkeyInvalidHex", input: config(validBuilder(`,"builder_pubkeys":["0xzz"]`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder public key 0 is invalid hex"},
		{name: "PubkeyWrongLength", input: config(validBuilder(`,"builder_pubkeys":["0x11"]`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder public key 0 has incorrect length"},
		{name: "PaymentMissing", input: config(validBuilder(`,"max_execution_payment":""`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder max execution payment is missing"},
		{name: "PaymentInvalid", input: config(validBuilder(`,"max_execution_payment":"-1"`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder max execution payment is invalid"},
		{name: "MinimumEmpty", input: config(validBuilder(`,"min_bid":""`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder minimum bid is invalid"},
		{name: "MinimumInvalid", input: config(validBuilder(`,"min_bid":"1.1"`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder minimum bid is invalid"},
		{name: "MinimumNull", input: config(validBuilder(`,"min_bid":null`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder minimum bid must be a decimal string"},
		{name: "BoostNull", input: config(validBuilder(`,"builder_boost_factor":null`)), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder boost factor must be an unsigned integer"},
		{name: "BuildersNull", input: []byte(`{"version":2,"epbs_builder_config":{"builders":null}}`), err: "invalid JSON: ePBS direct builders must be an array"},
		{name: "NullBuilder", input: config("null"), err: "invalid JSON: direct builder 0 is null"},
		{name: "SecondBuilderUnknownField", input: config(validBuilder("") + "," + validBuilder(`,"url":"https://second.example","authData":"0x01"`)), err: "invalid JSON: invalid ePBS builder config: builders[1]: direct builder has an unknown field"},
		{name: "OverwrittenListStillChecked", input: []byte(fmt.Sprintf(`{"version":2,"epbs_builder_config":{"builders":[%s],"BUILDERS":[]}}`, validBuilder(`,"authData":"0x01"`))), err: "invalid JSON: invalid ePBS builder config: builders[0]: direct builder has an unknown field"},
		{name: "DuplicateBuilder", input: config(validBuilder("") + "," + validBuilder("")), err: "invalid JSON: direct builder 1 duplicates an earlier URL and authorization"},
		{name: "RootMinimumNull", input: []byte(`{"version":2,"epbs_builder_config":{"min_bid":null}}`), err: "invalid JSON: ePBS minimum bid must be a decimal string"},
		{name: "RootMinimumEmpty", input: []byte(`{"version":2,"epbs_builder_config":{"min_bid":""}}`), err: "invalid JSON: ePBS minimum bid is invalid"},
		{name: "RootBoostNull", input: []byte(`{"version":2,"epbs_builder_config":{"builder_boost_factor":null}}`), err: "invalid JSON: ePBS builder boost factor must be an unsigned integer"},
		{name: "RootMinimumInvalid", input: []byte(`{"version":2,"epbs_builder_config":{"min_bid":"18446744073709551616"}}`), err: "invalid JSON: ePBS minimum bid is invalid"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var parsed v2.ExecutionConfig
			err := json.Unmarshal(test.input, &parsed)
			require.EqualError(t, err, test.err)
			require.NotContains(t, err.Error(), "deadbeef")
			require.NotContains(t, err.Error(), "secret")
		})
	}

	t.Run("ProtocolBoundaries", func(t *testing.T) {
		pubkeys := make([]string, 64)
		for i := range pubkeys {
			pubkeys[i] = fmt.Sprintf("%q", validPubkey)
		}
		builder := fmt.Sprintf(`{"url":"https://builder.example/%s","auth_data":"0x%s","builder_pubkeys":[%s],"max_execution_payment":"%d","min_bid":"%d","builder_boost_factor":%d}`,
			strings.Repeat("a", 2024), strings.Repeat("11", 4096), strings.Join(pubkeys, ","), uint64(math.MaxUint64), uint64(math.MaxUint64), uint64(math.MaxUint64))
		var parsed v2.ExecutionConfig
		require.NoError(t, json.Unmarshal(config(builder), &parsed))
	})

	t.Run("OptionalBidFields", func(t *testing.T) {
		builder := fmt.Sprintf(`{"url":"https://builder.example","auth_data":"0xdeadbeef","builder_pubkeys":[%q],"max_execution_payment":"0"}`, validPubkey)
		var parsed v2.ExecutionConfig
		require.NoError(t, json.Unmarshal(config(builder), &parsed))
	})

	t.Run("EmptyPubkeyAllowlist", func(t *testing.T) {
		var parsed v2.ExecutionConfig
		require.NoError(t, json.Unmarshal(config(validBuilder(`,"builder_pubkeys":[]`)), &parsed))
	})

	t.Run("TooManyBuilders", func(t *testing.T) {
		builders := make([]string, 65)
		for i := range builders {
			builders[i] = validBuilder("")
		}
		input := fmt.Appendf(nil, `{"version":2,"epbs_builder_config":{"builders":[%s]}}`, strings.Join(builders, ","))
		var parsed v2.ExecutionConfig
		err := json.Unmarshal(input, &parsed)
		require.EqualError(t, err, "invalid JSON: ePBS builder config has more than 64 direct builders")
		require.NotContains(t, err.Error(), "deadbeef")
	})

	t.Run("NonArrayBuilders", func(t *testing.T) {
		// The messages come from encoding/json, so they are matched in part.  None may echo a value.
		for name, test := range map[string]struct {
			input string
			err   string
		}{
			"Number":        {input: `{"version":2,"epbs_builder_config":{"builders":1}}`, err: "invalid ePBS builder config: json: cannot unmarshal number"},
			"String":        {input: `{"version":2,"epbs_builder_config":{"builders":"secret"}}`, err: "invalid ePBS builder config: json: cannot unmarshal string"},
			"Object":        {input: `{"version":2,"epbs_builder_config":{"builders":{"url":"secret"}}}`, err: "invalid ePBS builder config: json: cannot unmarshal object"},
			"NumberEntry":   {input: `{"version":2,"epbs_builder_config":{"builders":[1]}}`, err: "invalid ePBS builder config: builders[0]: invalid direct builder: json: cannot unmarshal number"},
			"StringEntry":   {input: `{"version":2,"epbs_builder_config":{"builders":["secret"]}}`, err: "invalid ePBS builder config: builders[0]: invalid direct builder: json: cannot unmarshal string"},
			"ProposerLevel": {input: `{"version":2,"proposers":[{"proposer":"x","epbs_builder_config":{"builders":"secret"}}]}`, err: "invalid ePBS builder config: json: cannot unmarshal string"},
		} {
			t.Run(name, func(t *testing.T) {
				var parsed v2.ExecutionConfig
				err := json.Unmarshal([]byte(test.input), &parsed)
				require.ErrorContains(t, err, test.err)
				require.NotContains(t, err.Error(), "secret")
			})
		}
	})

	t.Run("TooManyPubkeys", func(t *testing.T) {
		pubkeys := make([]string, 65)
		for i := range pubkeys {
			pubkeys[i] = fmt.Sprintf("%q", validPubkey)
		}
		var parsed v2.ExecutionConfig
		err := json.Unmarshal(config(validBuilder(fmt.Sprintf(`,"builder_pubkeys":[%s]`, strings.Join(pubkeys, ",")))), &parsed)
		require.EqualError(t, err, "invalid JSON: invalid ePBS builder config: builders[0]: direct builder public key allowlist has more than 64 entries")
		require.NotContains(t, err.Error(), "deadbeef")
	})
}

func TestEPBSBuilderDefaultAuthData(t *testing.T) {
	validPubkey := "0x" + strings.Repeat("11", 48)
	// fieldPrefix is an optional `"key":value,` prefix for the remaining fields.
	builder := func(url string, fieldPrefix string) []byte {
		return fmt.Appendf(nil, `{"url":%q,%s"builder_pubkeys":[%q],"max_execution_payment":"0"}`, url, fieldPrefix, validPubkey)
	}

	tests := []struct {
		name     string
		url      string
		authData string
		err      string
	}{
		{name: "TrailingSlash", url: "https://builder.example.com/", authData: "builder.example.com"},
		{name: "CasePortPathQuery", url: "HTTPS://Builder.Example.com:443/bids?x=1", authData: "builder.example.com"},
		{name: "Port", url: "https://builder.example.com:8080", authData: "builder.example.com"},
		{name: "Userinfo", url: "https://user:pw@builder.example.com/", authData: "builder.example.com"},
		{name: "Fragment", url: "https://builder.example.com/#frag", authData: "builder.example.com"},
		{name: "IPv4", url: "https://10.0.0.5:18550/eth/v1/builder", authData: "10.0.0.5"},
		{name: "IPv6", url: "https://[0:0:0:0:0:0:0:1]:8443/", authData: "[::1]"},
		{name: "IPv6Upper", url: "https://[2001:DB8:0:0:1:0:0:1]/", authData: "[2001:db8::1:0:0:1]"},
		{name: "IPv4MappedIPv6", url: "https://[::ffff:192.0.2.1]/", authData: "[::ffff:c000:201]"},
		{name: "Tilde", url: "https://Builder~Lab.example/", authData: "builder~lab.example"},
		{name: "IDNPunycode", url: "https://XN--Bcher-kva.example/", authData: "xn--bcher-kva.example"},
		{name: "IDNUnicode", url: "https://bücher.example/", err: "direct builder URL hostname is not plain ASCII; use its punycode form or set auth_data"},
		{name: "IDNPercentEncoded", url: "https://b%C3%BCcher.example/", err: "direct builder URL hostname is not plain ASCII; use its punycode form or set auth_data"},
		{name: "IDNLowersToASCII", url: "https://\u212Aey.example/", err: "direct builder URL hostname is not plain ASCII; use its punycode form or set auth_data"},
		{name: "LoneHighByte", url: "https://a%80b.example/", err: "direct builder URL hostname is not plain ASCII; use its punycode form or set auth_data"},
		{name: "PercentEncoded", url: "https://a%25b.example/", err: "direct builder URL hostname is percent-encoded; set auth_data"},
		{name: "PercentEncodedASCII", url: "https://%62uilder.example/", err: "direct builder URL is invalid"},
		{name: "UnmatchedBracket", url: "https://builder.example]/", err: "direct builder URL is invalid"},
		// Go's URL parser already rejects a malformed IPv6 literal, so these do not get as far as the
		// netip.ParseAddr check of defaultEPBSAuthData.  They pin that a malformed literal is never defaulted.
		{name: "IPv6TooShort", url: "https://[1:2:3]/", err: "direct builder URL is invalid"},
		{name: "IPv6TwoCompressions", url: "https://[1::2::3]/", err: "direct builder URL is invalid"},
		{name: "IPv6NotHex", url: "https://[g::1]/", err: "direct builder URL is invalid"},
		{name: "NoHostname", url: "https://:8080/", err: "direct builder URL is invalid"},
		{name: "IPv6Zone", url: "https://[fe80::1%25eth0]/", err: "direct builder URL hostname is an IPv6 address with a zone; set auth_data"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var parsed v2.EPBSBuilder
			err := json.Unmarshal(builder(test.url, ""), &parsed)
			if test.err != "" {
				require.EqualError(t, err, test.err)

				return
			}
			require.NoError(t, err)
			require.Equal(t, []byte(test.authData), parsed.AuthData)
		})
	}

	for _, test := range []struct {
		name     string
		field    string
		authData []byte
		err      string
	}{
		{name: "ExplicitWins", field: `"auth_data":"0xdeadbeef"`, authData: []byte{0xde, 0xad, 0xbe, 0xef}},
		{name: "ExplicitCaseVariantKeyWins", field: `"AUTH_DATA":"0xdeadbeef"`, authData: []byte{0xde, 0xad, 0xbe, 0xef}},
		{name: "NullRejected", field: `"auth_data":null`, err: "direct builder authorization data is missing"},
		{name: "CaseVariantNullRejected", field: `"AUTH_DATA":null`, err: "direct builder authorization data is missing"},
		{name: "CaseVariantEmptyRejected", field: `"Auth_Data":""`, err: "direct builder authorization data is missing"},
		{name: "SecondSpellingRejected", field: `"auth_data":"0xdeadbeef","AUTH_DATA":null`, err: "direct builder has more than one auth_data field"},
		{name: "RepeatedKeyEndingInNullRejected", field: `"auth_data":"0xdeadbeef","auth_data":null`, err: "direct builder authorization data is missing"},
		{name: "MisspeltKeyRejected", field: `"auth-data":"0xdeadbeef"`, err: "direct builder has an unknown field"},
		{name: "CamelCaseKeyRejected", field: `"authData":"0xdeadbeef"`, err: "direct builder has an unknown field"},
		{name: "OtherUnknownKeyRejected", field: `"min_bids":"1"`, err: "direct builder has an unknown field"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var parsed v2.EPBSBuilder
			// An explicit value must win even where no default exists, so its cases use a zoned IPv6 host.
			// A rejected case uses a host that does have a default, so that if its guard were missing the
			// entry would load and sign the hostname.
			url := "https://[fe80::1%25eth0]/"
			if test.err != "" {
				url = "https://builder.example.com/"
			}
			err := json.Unmarshal(builder(url, test.field+","), &parsed)
			if test.err != "" {
				require.EqualError(t, err, test.err)

				return
			}
			require.NoError(t, err)
			require.Equal(t, test.authData, parsed.AuthData)
		})
	}

	// With the legacy colon handling of net/url, a host such as builder.example:bad passes URL validation, and
	// netip.ParseAddr is what rejects it.  The setting is process-wide, so this subtest must not run in parallel.
	t.Run("LegacyColonHostIsInvalid", func(t *testing.T) {
		t.Setenv("GODEBUG", "urlstrictcolons=0")
		const rawURL = "https://builder.example:bad:443/"
		// The parser must accept the URL and leave a colon in the host, or the check under test is not reached.
		parsedURL, err := neturl.ParseRequestURI(rawURL)
		require.NoError(t, err)
		require.Equal(t, "builder.example:bad", parsedURL.Hostname())

		var entry v2.EPBSBuilder
		require.EqualError(t, json.Unmarshal(builder(rawURL, ""), &entry), "direct builder URL is invalid")
	})

	t.Run("OutputRedacted", func(t *testing.T) {
		var parsed v2.EPBSBuilder
		require.NoError(t, json.Unmarshal(builder("https://builder.example.com/", ""), &parsed))
		output, err := json.Marshal(&parsed)
		require.NoError(t, err)
		require.Contains(t, string(output), `"auth_data":"redacted"`)
	})
}
