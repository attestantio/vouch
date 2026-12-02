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

package v2

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/pkg/errors"
)

const (
	maxEPBSBuilders        = 64
	maxEPBSBuilderURLBytes = 2048
	maxEPBSAuthDataBytes   = 4096
	maxEPBSBuilderPubkeys  = 64
)

// EPBSBuilderConfig contains the optional ePBS policy at one configuration level.
type EPBSBuilderConfig struct {
	MinBid             *phase0.Gwei
	BuilderBoostFactor *uint64
	Builders           *[]*EPBSBuilder
}

// EPBSBuilder contains the configuration for one direct builder.
type EPBSBuilder struct {
	URL                 string
	AuthData            []byte
	BuilderPubkeys      []phase0.BLSPubKey
	MaxExecutionPayment phase0.Gwei
	// MinBid and BuilderBoostFactor are optional; nil inherits the proposer's resolved value.
	MinBid             *phase0.Gwei
	BuilderBoostFactor *uint64
}

type epbsBuilderConfigJSON struct {
	MinBid             *string       `json:"min_bid,omitempty"`
	BuilderBoostFactor *uint64       `json:"builder_boost_factor,omitempty"`
	Builders           *epbsBuilders `json:"builders,omitempty"`
}

// epbsBuilders is a direct-builder list whose decoding errors name the failing entry.
type epbsBuilders []*EPBSBuilder

// UnmarshalJSON implements json.Unmarshaler.
func (b *epbsBuilders) UnmarshalJSON(input []byte) error {
	var raw []json.RawMessage
	if err := json.Unmarshal(input, &raw); err != nil {
		return err
	}
	builders := make(epbsBuilders, len(raw))
	for i := range raw {
		// A null entry stays nil for the caller to report.
		if err := json.Unmarshal(raw[i], &builders[i]); err != nil {
			return errors.Wrapf(err, "builders[%d]", i)
		}
	}
	*b = builders

	return nil
}

// epbsBuilderFields are the keys of epbsBuilderJSON.
var epbsBuilderFields = []string{"url", "auth_data", "builder_pubkeys", "max_execution_payment", "min_bid", "builder_boost_factor"}

type epbsBuilderJSON struct {
	URL                 string    `json:"url"`
	AuthData            string    `json:"auth_data"`
	BuilderPubkeys      *[]string `json:"builder_pubkeys"`
	MaxExecutionPayment string    `json:"max_execution_payment"`
	MinBid              *string   `json:"min_bid,omitempty"`
	BuilderBoostFactor  *uint64   `json:"builder_boost_factor,omitempty"`
}

// MarshalJSON implements json.Marshaler.
func (c *EPBSBuilderConfig) MarshalJSON() ([]byte, error) {
	var minBid *string
	if c.MinBid != nil {
		value := fmt.Sprintf("%d", *c.MinBid)
		minBid = &value
	}

	return json.Marshal(&epbsBuilderConfigJSON{
		MinBid:             minBid,
		BuilderBoostFactor: c.BuilderBoostFactor,
		Builders:           (*epbsBuilders)(c.Builders),
	})
}

// UnmarshalJSON implements json.Unmarshaler.
func (c *EPBSBuilderConfig) UnmarshalJSON(input []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(input, &fields); err != nil {
		return errors.Wrap(err, "invalid ePBS builder config")
	}
	if isNullField(fields, "builders") {
		return errors.New("ePBS direct builders must be an array")
	}
	if isNullField(fields, "min_bid") {
		return errors.New("ePBS minimum bid must be a decimal string")
	}
	if isNullField(fields, "builder_boost_factor") {
		return errors.New("ePBS builder boost factor must be an unsigned integer")
	}

	var data epbsBuilderConfigJSON
	if err := json.Unmarshal(input, &data); err != nil {
		return errors.Wrap(err, "invalid ePBS builder config")
	}
	minBid, err := parseOptionalGwei(data.MinBid, "ePBS minimum bid")
	if err != nil {
		return err
	}
	c.MinBid = minBid
	if data.Builders != nil {
		if len(*data.Builders) > maxEPBSBuilders {
			return errors.New("ePBS builder config has more than 64 direct builders")
		}
		seen := make(map[string]struct{}, len(*data.Builders))
		for i, builder := range *data.Builders {
			if builder == nil {
				return fmt.Errorf("direct builder %d is null", i)
			}
			key := builder.URL + "\x00" + string(builder.AuthData)
			if _, exists := seen[key]; exists {
				return fmt.Errorf("direct builder %d duplicates an earlier URL and authorization", i)
			}
			seen[key] = struct{}{}
		}
	}
	c.BuilderBoostFactor = data.BuilderBoostFactor
	c.Builders = (*[]*EPBSBuilder)(data.Builders)

	return nil
}

// MarshalJSON implements json.Marshaler without exposing authorization data.
func (b *EPBSBuilder) MarshalJSON() ([]byte, error) {
	pubkeys := make([]string, len(b.BuilderPubkeys))
	for i := range b.BuilderPubkeys {
		pubkeys[i] = fmt.Sprintf("%#x", b.BuilderPubkeys[i])
	}
	var minBid *string
	if b.MinBid != nil {
		value := fmt.Sprintf("%d", *b.MinBid)
		minBid = &value
	}

	return json.Marshal(&epbsBuilderJSON{
		URL:                 b.URL,
		AuthData:            "redacted",
		BuilderPubkeys:      &pubkeys,
		MaxExecutionPayment: fmt.Sprintf("%d", b.MaxExecutionPayment),
		MinBid:              minBid,
		BuilderBoostFactor:  b.BuilderBoostFactor,
	})
}

// UnmarshalJSON implements json.Unmarshaler.
func (b *EPBSBuilder) UnmarshalJSON(input []byte) error {
	var data epbsBuilderJSON
	if err := json.Unmarshal(input, &data); err != nil {
		return errors.Wrap(err, "invalid direct builder")
	}
	// Omitted bid fields inherit; an explicit null is rejected, as at the root and proposer levels.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(input, &fields); err != nil {
		return errors.Wrap(err, "invalid direct builder")
	}
	// JSON keys match case-insensitively.  An unknown key is rejected, so a misspelt auth_data
	// cannot fall back to the default.  The error omits the key, which could be a swapped secret.
	authDataKey := ""
	for key := range fields {
		if !slices.ContainsFunc(epbsBuilderFields, func(name string) bool { return strings.EqualFold(key, name) }) {
			return errors.New("direct builder has an unknown field")
		}
		if strings.EqualFold(key, "auth_data") {
			// A second spelling could hide an explicit null, which does not overwrite a string.
			if authDataKey != "" {
				return errors.New("direct builder has more than one auth_data field")
			}
			authDataKey = key
		}
	}
	if isNullField(fields, "min_bid") {
		return errors.New("direct builder minimum bid must be a decimal string")
	}
	if isNullField(fields, "builder_boost_factor") {
		return errors.New("direct builder boost factor must be an unsigned integer")
	}

	builderURL, err := validateEPBSBuilderURL(data.URL)
	if err != nil {
		return err
	}
	var authData []byte
	switch {
	case authDataKey == "":
		authData, err = defaultEPBSAuthData(builderURL)
	case isNullField(fields, authDataKey):
		// A repeated key ending in null keeps the earlier string in data, so treat null as empty.
		authData, err = parseEPBSAuthData("")
	default:
		authData, err = parseEPBSAuthData(data.AuthData)
	}
	if err != nil {
		return err
	}
	pubkeys, err := parseEPBSBuilderPubkeys(data.BuilderPubkeys)
	if err != nil {
		return err
	}
	maxExecutionPayment, err := parseRequiredGwei(data.MaxExecutionPayment, "direct builder max execution payment")
	if err != nil {
		return err
	}
	minBid, err := parseOptionalGwei(data.MinBid, "direct builder minimum bid")
	if err != nil {
		return err
	}

	b.URL = data.URL
	b.AuthData = authData
	b.BuilderPubkeys = pubkeys
	b.MaxExecutionPayment = maxExecutionPayment
	b.MinBid = minBid
	b.BuilderBoostFactor = data.BuilderBoostFactor

	return nil
}

func validateEPBSBuilderURL(input string) (*url.URL, error) {
	if input == "" {
		return nil, errors.New("direct builder URL is missing")
	}
	if len([]byte(input)) > maxEPBSBuilderURLBytes {
		return nil, errors.New("direct builder URL exceeds 2048 bytes")
	}
	parsed, err := url.ParseRequestURI(input)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, errors.New("direct builder URL is invalid")
	}

	return parsed, nil
}

func parseEPBSAuthData(input string) ([]byte, error) {
	if input == "" {
		return nil, errors.New("direct builder authorization data is missing")
	}
	if !strings.HasPrefix(input, "0x") {
		return nil, errors.New("direct builder authorization data is missing 0x prefix")
	}
	data, err := hex.DecodeString(strings.TrimPrefix(input, "0x"))
	if err != nil {
		return nil, errors.New("direct builder authorization data is invalid hex")
	}
	if len(data) == 0 {
		return nil, errors.New("direct builder authorization data is empty")
	}
	if len(data) > maxEPBSAuthDataBytes {
		return nil, errors.New("direct builder authorization data exceeds 4096 bytes")
	}

	return data, nil
}

// defaultEPBSAuthData derives authorization data from the builder URL, per the builder-specs
// Gloas "Default auth data" rule: the lowercased ASCII hostname, with IPv6 literals compressed
// in brackets using hexadecimal groups only.
func defaultEPBSAuthData(parsed *url.URL) ([]byte, error) {
	host := parsed.Hostname()
	if host == "" {
		return nil, errors.New("direct builder URL is invalid")
	}
	if !strings.Contains(host, ":") {
		// Check before lowercasing, which maps some non-ASCII runes to ASCII.
		for i := range len(host) {
			if host[i] >= utf8.RuneSelf {
				return nil, errors.New("direct builder URL hostname is not plain ASCII; use its punycode form or set auth_data")
			}
		}
		// Go decodes a percent-encoded host, leaving a '%' from %25; the spec's reference keeps the escapes.
		if strings.Contains(host, "%") {
			return nil, errors.New("direct builder URL hostname is percent-encoded; set auth_data")
		}
		// Go accepts a stray bracket in a host name; the spec's reference rejects the URL.
		if strings.ContainsAny(host, "[]") {
			return nil, errors.New("direct builder URL is invalid")
		}

		return []byte(strings.ToLower(host)), nil
	}

	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil, errors.New("direct builder URL is invalid")
	}
	if addr.Zone() != "" {
		return nil, errors.New("direct builder URL hostname is an IPv6 address with a zone; set auth_data")
	}
	if addr.Is4In6() {
		// The netip package writes IPv4-mapped addresses in mixed notation, which the spec forbids.
		b := addr.As16()
		return fmt.Appendf(nil, "[::ffff:%x:%x]", uint16(b[12])<<8|uint16(b[13]), uint16(b[14])<<8|uint16(b[15])), nil
	}

	return []byte("[" + addr.String() + "]"), nil
}

func parseEPBSBuilderPubkeys(input *[]string) ([]phase0.BLSPubKey, error) {
	if input == nil {
		return nil, errors.New("direct builder public key allowlist is missing")
	}
	if len(*input) > maxEPBSBuilderPubkeys {
		return nil, errors.New("direct builder public key allowlist has more than 64 entries")
	}

	res := make([]phase0.BLSPubKey, len(*input))
	for i, inputPubkey := range *input {
		if !strings.HasPrefix(inputPubkey, "0x") {
			return nil, fmt.Errorf("direct builder public key %d is missing 0x prefix", i)
		}
		decoded, err := hex.DecodeString(strings.TrimPrefix(inputPubkey, "0x"))
		if err != nil {
			return nil, fmt.Errorf("direct builder public key %d is invalid hex", i)
		}
		if len(decoded) != phase0.PublicKeyLength {
			return nil, fmt.Errorf("direct builder public key %d has incorrect length", i)
		}
		copy(res[i][:], decoded)
	}

	return res, nil
}

func parseRequiredGwei(input string, field string) (phase0.Gwei, error) {
	if input == "" {
		return 0, fmt.Errorf("%s is missing", field)
	}

	return parseGwei(input, field)
}

// parseOptionalGwei parses an optional decimal Gwei string; nil means the field was omitted.
func parseOptionalGwei(input *string, field string) (*phase0.Gwei, error) {
	if input == nil {
		return nil, nil
	}
	value, err := parseGwei(*input, field)
	if err != nil {
		return nil, err
	}

	return &value, nil
}

func parseGwei(input string, field string) (phase0.Gwei, error) {
	value, err := strconv.ParseUint(input, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s is invalid", field)
	}

	return phase0.Gwei(value), nil
}
