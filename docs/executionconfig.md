# Execution configuration

N.B. This documentation is for version 2 of the execution configuration file.  Version 1 files are [still supported](./execlayer.md), however version 1 is deprecated and support for it will be removed in a future update.

The goals of the execution configuration file are:

- clarity: it should be as clear as possible as to which values a particular proposer will use
- flexibility: it should be possible to provide configurations that meet all requirements
- expandability: it should be possible to expand the configuration file with additional options in future with minimal changes to the structure
- compactness: it should be as small as possible without losing clarity or flexibility

The system is designed to allow for sensible specification of default values, along with overrides where necessary.  For a given proposer, its configuration will be obtained from the following locations:

1. proposer-specific values in the execution configuration
2. default values in the execution configuration
3. fallback values in Vouch configuration

## Fallback values
Configuration of fallback values is part of the Vouch configuration.  Until the Gloas fork they are provided under the `blockrelay` key, and from the Gloas fork under the `builderconfig` key, which is described [below](#from-gloas-the-builderconfig-key).  The minimal configuration is as follows:

```yaml
blockrelay:
  fallback-fee-recipient: '0x0123…cdef'
```

This will use the provided address `0x0123…cdef` as the fee recipient for all beacon block proposals.  Block proposals requested from beacon nodes will use their local execution client to obtain execution payloads.  From Gloas the same address is the fee recipient unless `builderconfig` has its own.

It is also possible to specify a fallback gas limit:

```yaml
blockrelay:
  fallback-fee-recipient: '0x0123…cdef'
  fallback-gas-limit: 60000000
```

Although in general it is better to leave this value out, as Vouch has its own fallback value configured (`60000000`) and changing this could affect the execution network.  The gas limit is part of each validator registration, so changing it, or the default changing in a new release of Vouch, makes Vouch sign every registration again once.

While the block relay runs, Vouch refuses to start if `blockrelay.fallback-gas-limit` is not a non-negative integer. A value such as `-1`, `"90%"` or `0.01` is an error rather than `0`, and the error names the key and the value.

`blockrelay.fallback-fee-recipient` must be an address of 20 bytes that is not zero, and is required unless Vouch starts at or after the Gloas fork epoch, as the block relay does not run then.  The error for a value that is missing or invalid names the key.

### From Gloas: the `builderconfig` key

From Gloas onwards the execution configuration comes from the `builderconfig` key rather than from `blockrelay`.  It has the keys of `blockrelay` that remain useful, along with the ePBS fallback values:

```yaml
builderconfig:
  fallback-fee-recipient: '0x0123…cdef'
  fallback-gas-limit: 200000000
  fallback-min-bid: 10000000
  fallback-builder-boost-factor: 90
  config:
    url: 'https://www.example.com/gloas-config.json'
    client-cert: 'file:///home/vouch/certs/my-client.crt'
    client-key: 'file:///home/vouch/certs/my-client.key'
    ca-cert: 'file:///home/vouch/certs/ca.crt'
  timeout: '5s'
  log-results: true
```

Every key is optional, as long as the chain schedules Gloas and a fallback fee recipient is available from here or from `blockrelay`:

- `fallback-fee-recipient` is the fee recipient for validators that the execution configuration does not cover. It is used for the proposal preparations that Vouch sends to the beacon nodes, and for the proposer preferences that it publishes, so it also covers the proposals that the local execution client builds. If it is not set, the value of `blockrelay.fallback-fee-recipient` is used.
- `fallback-gas-limit` is the gas limit for validators that the execution configuration does not cover. It defaults to `200000000`. It never takes the value of `blockrelay.fallback-gas-limit`, as a gas limit that suits the chain before the fork does not suit it after.
- `fallback-min-bid` is the minimum P2P bid, in Gwei. It defaults to `0`.
- `fallback-builder-boost-factor` is the boost factor percentage. It defaults to `100`. An explicit `0` is honoured.
- `config.url`, `config.client-cert`, `config.client-key` and `config.ca-cert` say where to fetch the execution configuration for Gloas from, in the way that the same keys under `blockrelay` do for the configuration before it. They are taken as a block: if none of them is set, all four come from `blockrelay.config`, so a Vouch that has only `blockrelay` reads the same configuration on both sides of the fork; if any of them is set, all four come from `builderconfig.config`, and those not set there are empty. A fetch never mixes a URL or certificate of one section with those of the other, so a `builderconfig.config.url` that needs a client certificate needs `client-cert`, `client-key` and, if used, `ca-cert` under `builderconfig.config` too, even when they are the same as those of `blockrelay`. A separate URL is for when one configuration cannot serve both sides of the fork: a server that always returns a top-level `gas_limit` that suits the relays, for example, would also set the gas limit for Gloas.
- `timeout` is one deadline for all the requests of a fetch of the execution configuration, counted from the first of them. The first fetch that Vouch makes, and waits for at startup, has it too. It has no default: when it is not set a fetch has no deadline, as the fetch of the `blockrelay` configuration never has, and it takes neither a value from `blockrelay` nor the top-level `timeout`. A `timeout:` with nothing after it in YAML, or a `null` in YAML or JSON, counts as not set, as does an empty environment variable. When it is set it must be a positive duration with a unit, such as `5s` or `1m`. Vouch refuses to start if it is a number without a unit such as `5`, anything else that is not a duration such as `5sec`, `5 s` or an empty string (`timeout: ''`), `0`, or a negative duration, with an error that names `builderconfig.timeout` and the value. A request that is still waiting at the deadline fails like any other, and is logged as having timed out: the first fetch then leaves only the fallback values, and a later one keeps the configuration that was fetched before. The deadline is that of the context of each request, so it bounds a request only where majordomo, the library that makes the requests, honours the context. In majordomo v1.1.2 it does for requests to an `http://` or `https://` location, except the read of the client certificate, which majordomo makes without the context, and for `gsm://` reads. It does not for `asm://` or `file://` reads, whether of the configuration, the client certificate, the key or the CA certificate. So `timeout` does not always limit how long Vouch waits at startup, or how long a refresh takes. A read that majordomo does not bound, such as an `http://` or `https://` client certificate, an `asm://` secret or a `file://` path on a stalled file system, and the lookup of the validating accounts that comes before the first request, which the deadline does not cover either, can hold the first fetch, and Vouch with it, or a refresh, for as long as they take. (A client key cannot be read from an `http://` or `https://` location at all: majordomo refuses the read.)
- `log-results` takes the value of `blockrelay.log-results` if it is not set. It currently has no effect, as the beacon node runs the Gloas auction and Vouch has no results to log.

Some of these keys are read in ways that are worth knowing:

- The client certificate and key are a pair. If only one of `builderconfig.config.client-cert` and `builderconfig.config.client-key` is set Vouch refuses to start, with an error that names both keys. Vouch also refuses to start if `builderconfig.config` sets a certificate, key or CA certificate but no `url`, as these would otherwise give no URL to fetch rather than that of `blockrelay`. Vouch reads a CA certificate only when it also reads a client certificate, which it does only for an `http://` or `https://` configuration URL, so without a client certificate and key a `ca-cert` has no effect, here or under `blockrelay.config`.
- A key that is set to an empty value has a value, and does not take the one from `blockrelay`. `builderconfig.config.url: ''` means that there is no URL and only the fallback values apply, even if `blockrelay.config.url` is set; it needs no other `config` key, and a certificate or key set with it is not used. A `url:` with nothing after it in YAML is null, which counts as not set. An environment variable that is empty counts as not set, so this needs the configuration file.
- Environment variables work as they do for the other keys, for example `VOUCH_BUILDERCONFIG_CONFIG_URL`, and the module log level is `builderconfig.log-level`.
- Vouch refuses to start if `fallback-gas-limit`, `fallback-min-bid` or `fallback-builder-boost-factor` is not a non-negative integer. A value such as `-1`, `"90%"` or `0.01` is an error rather than `0`. These numbers, `timeout` and the `config` keys are checked whether or not the chain schedules Gloas.
- `fallback-fee-recipient` must be an address of 20 bytes that is not zero, and is required when the chain schedules Gloas. An error for it names the key that the value came from: `builderconfig.fallback-fee-recipient`, or `blockrelay.fallback-fee-recipient` when it was inherited.
- The settings are read once at startup.

These values apply whenever the execution configuration does not supply its own: with no configuration URL, when no configuration has loaded because the fetch failed (a later failed fetch keeps the last loaded configuration), and with a version 2 configuration that omits the fields. A version 1 configuration supplies its own fee recipient, which it requires, and its own gas limit when it has one, so the gas limit fallback applies to it only for an entry that leaves the gas limit out or sets it to `"0"`. It has no ePBS policy, so the minimum bid and the boost factor always come from the fallbacks. See [Gloas ePBS builder configuration](#gloas-epbs-builder-configuration) for the full precedence.

### What applies when

| When | What Vouch does |
| --- | --- |
| Before the fork | `blockrelay` supplies the execution configuration for relay auctions, validator registrations and proposal preparations. |
| From the last slot before the fork | Proposal preparations are made from `builderconfig`. Vouch makes one extra preparation, halfway through that slot, for the purpose. |
| From the fork | `builderconfig` supplies the execution configuration for proposer preferences, builder preferences, the ePBS builder configuration and proposal preparations. `blockrelay` no longer fetches its configuration, and no validator registration is signed or submitted, including those that beacon nodes forward to Vouch. |
| Vouch starts at or after the fork | The block relay does not start: Vouch does not listen on `blockrelay.listen-address`, submit registrations or fetch the relay configuration. `builderconfig` serves everything. |
| The chain does not schedule Gloas | `blockrelay` serves everything, and `builderconfig` is not fetched. |

When the chain schedules Gloas, Vouch fetches the `builderconfig` execution configuration from the start, alongside the `blockrelay` one, so that it is ready before the fork. Vouch waits for the first fetch before it goes on. `builderconfig.timeout`, if it is set, gives the requests of that fetch a deadline, but does not always limit the wait: the `timeout` key above says what it does not bound.

Vouch learns whether the chain schedules Gloas, and from which epoch, once, as it starts. One that started before its beacon nodes scheduled the fork treats the chain as one that does not schedule it: it does not fetch the `builderconfig` execution configuration, does not make the extra preparation before the fork, and does not stop the block relay at the fork, which goes on fetching its execution configuration and submitting validator registrations. Restart Vouch before the fork, once all of its beacon nodes agree on the schedule: the services of Vouch, the block relay and the controller among them, each read the fork epoch from the beacon nodes as they start, so a restart while the nodes disagree can leave them with different epochs.

Vouch keeps sending proposal preparations after the fork, as some beacon nodes still take the fee recipient of a self-build Gloas proposal from them. A beacon node that has dropped the route answers `410 Gone`, which Vouch logs at debug level and does not count as a failure; the other nodes are still sent the preparations.

`builderconfig` takes its fallback fee recipient from `blockrelay` when it is not set, and the URL of the execution configuration that holds the fee recipients of individual validators when it sets no `config` key, so a validator keeps the same fee recipient across the fork unless you configure a different one for it. A restart close to the fork does not guarantee that. The fetch of the `builderconfig` execution configuration is independent of the `blockrelay` one, so if the first `builderconfig` fetch fails or times out while the `blockrelay` fetch succeeds, a validator gets the `builderconfig` fallback fee recipient, where the relay had the one that the execution configuration gave it, until a later `builderconfig` fetch succeeds. If you configure a different one, a block that the validator proposes in the first Gloas slot with a payload that the local execution client builds may pay its execution fees to the `blockrelay` fee recipient, because the beacon node can prepare that payload before Vouch sends the `builderconfig` preparation halfway through the last slot before the fork. To avoid this, give the validator its different `builderconfig` fee recipient only after the first Gloas slot. `builderconfig.fallback-fee-recipient` is read once, when Vouch starts, so changing it means restarting Vouch after the first Gloas slot. A fee recipient that the fetched execution configuration gives the validator applies from the next refresh of the configuration, which Vouch makes once an epoch, to the proposal preparations that Vouch sends, and the proposer preferences that it signs, after it, so changing the configuration after the first Gloas slot needs no restart. Proposer preferences that Vouch has already signed for the same proposal and dependent root are not replaced, so a proposal whose preferences are signed keeps the fee recipient that they carry.

A Vouch that is running when the fork passes keeps the block relay's listener open until it restarts. It accepts validator registrations from beacon nodes, and drops them.

`builderconfig` and `blockrelay.builder-configs` have similar names but control different things:

| Key | Applies to | What it does |
| --- | --- | --- |
| `builderconfig` | Gloas onwards | Where to fetch the execution configuration from, and the fallback fee recipient, gas limit, P2P minimum bid and boost factor, for the proposer preferences, builder preferences and ePBS auction that run from Gloas, and for self-build proposals. |
| `blockrelay.builder-configs` | Before Gloas only | Per-builder `factor`, `offset` and `category`, keyed by builder public key, that Vouch applies when scoring relay bids in its own auction. It has no effect from Gloas onwards. |

Neither key reads the other. `beaconblockproposer.builder-boost-factor` is also unrelated: it applies only to pre-Gloas proposals, is not used from Gloas onwards, and is not a fallback for `builderconfig.fallback-builder-boost-factor`.

## Specifying an execution configuration
For more advanced configurations an execution configuration file is required.  Access to the configuration file is usually through a simple URL, for example:

```yaml
blockrelay:
  fallback-fee-recipient: '0x0123…cdef'
  config:
    url: 'file:///home/vouch/config.json'
```

(Note that the `fallback-fee-recipient` value is still present, and is required for Vouch to operate in the situation that the configuration file is inaccessible or unreadable.)

The URL can be any valid [Majordomo](https://github.com/wealdtech/go-majordomo) URL.  Of special note is the [HTTP confidant](https://github.com/wealdtech/go-majordomo/blob/master/confidants/http/service.go#L32), for which Vouch provides additional features.  Notably, the call is made as a POST request with its body containing the public keys of the validators for which Vouch is currently validating, for example:

```json
[
  "0x1111…1111",
  "0x2222…2222"
]
```

Also, additional configuration parameters can be provided to secure the connection using HTTPS.  A full example of such a configuration is:

```yaml
blockrelay:
  fallback-fee-recipient: '0x0123…cdef'
  config:
    url: 'https://www.example.com/config.json'
    client-cert: 'file:///home/vouch/certs/my-client.crt'
    client-key: 'file:///home/vouch/certs/my-client.key'
    ca-cert: 'file:///home/vouch/certs/ca.crt'
```

The combination of the list of public keys and certificate-level authentication allows for servers to provide dynamic execution configuration information if required.

## Structure of the execution configuration file
The simplest configuration is as follows:

```json
{
  "version": 2
}
```

This contains no useful data,and as such Vouch will use the pre-configured fallback fee recipient for all blocks.  If the fee recipient is to be supplied in the configuration it can be done so as follows:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef"
}
```

It is also possible to add the gas limit here:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef",
  "gas_limit": "60000000"
}
```

## Gloas ePBS builder configuration

From Gloas onwards the beacon node runs the auction between its local build, P2P bids, and any direct builders configured by Vouch. Version 2 execution configuration accepts an optional `epbs_builder_config` at the root and in proposer entries:

```json
{
  "version": 2,
  "epbs_builder_config": {
    "min_bid": "10000000",
    "builder_boost_factor": 100,
    "builders": [
      {
        "url": "https://builder.example",
        "auth_data": "0x…",
        "builder_pubkeys": [],
        "max_execution_payment": "0",
        "min_bid": "10000000",
        "builder_boost_factor": 100
      }
    ]
  }
}
```

The top-level `min_bid` is the minimum P2P bid, in Gwei. It is a decimal integer string. `min_value` does not affect ePBS: from Gloas onwards it applies only to pre-Gloas relays. When a loaded configuration has a root or proposer `min_value` with no ePBS `min_bid` covering it, Vouch logs a warning. It warns once, and again only if a later configuration clears the condition and then restores it. A proposer `min_value` is covered only by that proposer's own `min_bid`; the root `min_bid` does not carry a proposer-specific floor. The warning names `epbs_builder_config.min_bid` as the replacement.

`builder_boost_factor` is an unsigned 64-bit percentage applied by the beacon node. Its ePBS default is `100`. The legacy `beaconblockproposer.builder-boost-factor` (default `91`) has no effect on Gloas proposals and is not a fallback. A value of `0` prefers the local build but still permits a P2P fallback when the local build is unviable. A value of `100` selects the highest-value viable bid. Vouch does not apply the factor again after the beacon node returns its auction result.

Each direct-builder entry requires `url`, `builder_pubkeys` and `max_execution_payment`. `auth_data`, `min_bid` and `builder_boost_factor` are optional; an omitted `min_bid` or `builder_boost_factor` inherits the P2P value resolved for the proposer being served. An explicit `null` is invalid, as it is for the root and proposer fields. Any other key is rejected, so a misspelt `auth_data` fails to load instead of falling back to the default. The execution configuration is one document that every validator it covers shares, so one rejected entry rejects all of it, with the fee recipients, gas limits and relays of every validator, not only the builder. Earlier releases ignored an unknown key in a direct-builder entry, so a configuration that carries one stops loading when Vouch is upgraded. A failed refresh keeps the last loaded configuration, and a first fetch that fails leaves only the fallback values, as described [above](#fallback-values). `--proposer-config-check` shows the resolved values, including the inherited ones. The execution configuration itself is not rewritten: an omitted field stays omitted.

- `url` is an absolute HTTP or HTTPS URL, at most 2048 bytes.
- `auth_data` is non-empty, `0x`-prefixed opaque hex agreed with the builder, at most 4096 decoded bytes. Vouch binds it to the proposal slot and signs it through the validator signer. It is emitted only in that authenticated request and in the builder preferences Vouch submits for the same slot. The logs, metrics, errors, configuration dumps, and `--proposer-config-check` output that Vouch generates never include its value, hash, or length. Error text that a beacon node returns, which Vouch can log, and the beacon node client's trace and debug logs can contain it. Configuration output shows `"redacted"` instead.

  When `auth_data` is omitted, Vouch uses the builder-specs default: the ASCII bytes of the hostname of `url`, lowercased, without scheme, userinfo, port, path, query or fragment. An IPv6 literal is written in its compressed form inside brackets, using hexadecimal groups only. For example `https://Builder.Example.com:8080/bids` gives `builder.example.com`, and `https://[::ffff:192.0.2.1]/` gives `[::ffff:c000:201]`. An internationalized hostname must be written in its punycode form. A hostname Vouch cannot turn into a default, such as one with a `%25` escape, or an IPv6 address with a zone, needs an explicit `auth_data`. A defaulted value is not secret, as it is already visible in `url`. Set `auth_data` when the builder agreed a different value, for example when one host serves several builders. A configuration served to several Vouch instances should keep an explicit `auth_data` until every instance runs a release with this default, because an earlier release rejects the whole configuration when it is missing.
- `builder_pubkeys` contains at most 64 BLS public keys. An empty list accepts a bid signed by any builder key returned by that endpoint.
- `max_execution_payment` and `min_bid` are decimal Gwei integer strings in the unsigned 64-bit range.
- The beacon node values a bid from an entry at its `value` plus `min(execution_payment, max_execution_payment)`, and rejects it if that is below the entry's `min_bid`. So `min_bid` may exceed `max_execution_payment`, including when it is inherited: the bid's `value` must cover the difference.
- `builder_boost_factor` is an unsigned 64-bit integer with the same weighting semantics as the top-level factor.

A builder list contains at most 64 entries. Entries sharing both URL and authorization are invalid.

If Vouch cannot sign the authorization for a proposal, it logs a warning and requests that block without direct builders. Local and P2P bids remain eligible.

In the epoch before a proposal, Vouch signs the authorization for each direct builder and submits builder preferences, carrying the entry's `max_execution_payment`, through the beacon nodes it uses for proposals. Each beacon node forwards them to the builder, so one node accepting an entry is enough. The proposal reuses these authorizations; it signs again only entries whose URL or `auth_data` changed. Vouch retries an entry that reached no builder at most once per slot until the proposal slot, and logs a warning naming the builder host the first time it fails. A submission cut off at the proposal slot logs its unreached builders at debug instead, and does not count as that first failure. A failed submission never stops the proposal. Vouch makes no submission for a proposer with no direct builders.

With multiple Vouch instances, every instance submits builder preferences for every proposal, so an instance that takes over a proposal already has its authorizations signed. Give every instance the same execution configuration: a builder keeps the last preferences it receives, so instances with different `max_execution_payment` values leave the builder with whichever arrived last.

Each field resolves independently, and the first value present wins:

| Field | 1 | 2 | 3 | 4 |
| --- | --- | --- | --- | --- |
| Fee recipient | first matching proposer `fee_recipient` | root `fee_recipient` | `builderconfig.fallback-fee-recipient` | |
| Gas limit | first matching proposer `gas_limit` | root `gas_limit` | `builderconfig.fallback-gas-limit` | `200000000` |
| P2P `min_bid` | first matching proposer `epbs_builder_config.min_bid` | root `epbs_builder_config.min_bid` | `builderconfig.fallback-min-bid` | `0` |
| P2P `builder_boost_factor` | first matching proposer `epbs_builder_config.builder_boost_factor` | root `epbs_builder_config.builder_boost_factor` | `builderconfig.fallback-builder-boost-factor` | `100` |
| Entry `min_bid` | the entry's `min_bid` | resolved P2P `min_bid` for this proposer | | |
| Entry `builder_boost_factor` | the entry's `builder_boost_factor` | resolved P2P `builder_boost_factor` for this proposer | | |

With no configuration URL or no configuration loaded yet, only columns 3 and 4 apply. A version 1 configuration is the exception for the fee recipient and the gas limit: it supplies those of the validator's entry in `proposer_config`, or else of `default_config`, so the gas limit takes columns 3 and 4 only when that entry leaves it out or sets it to `"0"`. It has no ePBS policy, so for the P2P `min_bid` and `builder_boost_factor` only columns 3 and 4 apply. The configuration is the one that `builderconfig.config.url` names, which is `blockrelay.config.url` if `builderconfig` sets no `config` key.

An omitted proposer `builders` field inherits the root list, an explicit empty list disables direct builders for that proposer, and a non-empty proposer list replaces the root list as a whole. An entry inherited from the root list takes the resolved values of the proposer it serves, not the root's values. Builder entries are never merged by URL or public key.

An empty direct-builder list does not disable P2P bids. The Beacon API has no switch that absolutely disables P2P bidding.

So far, all pre-Gloas execution block building will be local. If use of MEV relays is required to obtain pre-Gloas blocks this can be added as follows:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef",
  "gas_limit": "60000000",
  "relays": {
    "https://relay1.com/": {},
    "https://relay2.com/": {}
  }
}
```

The above configuration will contract two MEV relays at `relay1.com` and `relay2.com` when proposing blocks.

Relays often come with public keys in their URLs, for example `https://0xac6e…37ae@relay1.com/`.  These can be supplied in the configuration as follows:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef",
  "gas_limit": "60000000",
  "relays": {
    "https://relay1.com/": {
      "public_key": "0xac6e…37ae"
    },
    "https://relay2.com/": {
      "public_key": "0x8b5d…6b8f"
    }
  }
}
```

When a public key is supplied with a relay it allows Vouch to confirm that the bid received from the relay has been signed by that relay.  If Vouch detects an incorrect signature it suggests that either the relay is malfunctioning or the data sent between the relay and Vouch has been intercepted and altered.  As such, Vouch rejects information received from MEV relays with incorrect signatures.

It is possible to specify a minimum value of blocks that are accepted from relays as follows:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef",
  "gas_limit": "60000000",
  "min_value": "0.1",
  "relays": {
    "https://relay1.com/": {
      "public_key": "0xac6e…37ae"
    },
    "https://relay2.com/": {
      "public_key": "0x8b5d…6b8f"
    }
  }
}
```

With the value specified in Ether.  The value can be overridden for specific relays by including it in the relay's configuration:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef",
  "gas_limit": "60000000",
  "min_value": "0.1",
  "relays": {
    "https://relay1.com/": {
      "public_key": "0xac6e…37ae",
      "min_value": "0.2"
    },
    "https://relay2.com/": {
      "public_key": "0x8b5d…6b8f"
    }
  }
}
```

Note that if there is no minimum value specified it is assumed to be 0 _i.e._ any bid from the relay will be considered.

The fee recipient and gas limit can also be overridden for specific relays:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef",
  "gas_limit": "60000000",
  "min_value": "0.1",
  "relays": {
    "https://relay1.com/": {
      "public_key": "0xac6e…37ae",
      "min_value": "0.2"
    },
    "https://relay2.com/": {
      "public_key": "0x8b5d…6b8f",
      "fee_recipient": "0xfedc…3210",
      "gas_limit": "100000000"
    }
  }
}
```

So far, the configurations will apply to all of Vouch's validators when they propose blocks.  It is possible to provide overrides for proposing validators by listing them under the proposer section, for example:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef",
  "gas_limit": "60000000",
  "min_value": "0.1",
  "relays": {
    "https://relay1.com/": {
      "public_key": "0xac6e…37ae",
      "min_value": "0.2"
    },
    "https://relay2.com/": {
      "public_key": "0x8b5d…6b8f",
      "fee_recipient": "0xfedc…3210",
      "gas_limit": "100000000"
    }
  },
  "proposers": [
    {
      "proposer": "0x8021…8bbe",
      "fee_recipient": "0x1111…1111"
    },
    {
      "proposer": "0x8c27…0821",
      "min_value": "0.4"
    }
  ]
}
```

In this case the validator whose public key is `0x8021…8bbe` will use its own fee recipient address, but take the rest of its configuration from the defaults.  Similarly, the validator whose public key is `0x8c27…0821` will use a minimum value of 0.4Ξ for all relays.  It is also possible to override relay-specific information, for example:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef",
  "gas_limit": "60000000",
  "min_value": "0.1",
  "relays": {
    "https://relay1.com/": {
      "public_key": "0xac6e…37ae",
      "min_value": "0.2"
    },
    "https://relay2.com/": {
      "public_key": "0x8b5d…6b8f",
      "fee_recipient": "0xfedc…3210",
      "gas_limit": "100000000"
    }
  },
  "proposers": [
    {
      "proposer": "0x8021…8bbe",
      "relays": {
        "https://relay1.com/": {
          "min_value": "0.5"
        }
      }
    }
  ]
}
```

In this case the validator whose public key is `0x8021…8bbe` will use a minimum value of 0.5Ξ for relay 1, and not use relay 2 at all.

It is also possible to add and remove relays for a particular proposer, for example:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef",
  "gas_limit": "60000000",
  "min_value": "0.1",
  "relays": {
    "https://relay1.com/": {
      "public_key": "0xac6e…37ae",
      "min_value": "0.2"
    },
    "https://relay2.com/": {
      "public_key": "0x8b5d…6b8f",
      "fee_recipient": "0xfedc…3210",
      "gas_limit": "100000000"
    }
  },
  "proposers": [
    {
      "proposer": "0x8021…8bbe",
      "relays": {
        "https://relay2.com/": {
          "disabled": true
        },
        "https://relay3.com/": {}
      }
    }
  ]
}
```

In this case the validator whose public key is `0x8021…8bbe` will use relays 1 and 3, and not relay 2.

It is possible for a proposer to use their own unique relay configuration, for example:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef",
  "gas_limit": "60000000",
  "min_value": "0.1",
  "relays": {
    "https://relay1.com/": {
      "public_key": "0xac6e…37ae",
      "min_value": "0.2"
    },
    "https://relay2.com/": {
      "public_key": "0x8b5d…6b8f",
      "fee_recipient": "0xfedc…3210",
      "gas_limit": "100000000"
    }
  },
  "proposers": [
    {
      "proposer": "0x8021…8bbe",
      "reset_relays": true,
      "relays": {
        "https://relay3.com/": {},
        "https://relay4.com/": {}
      }
    }
  ]
}
```

In this case the use of `reset_relays` means that the relays for the proposer are only relay 3 and relay 4.

And finally: it is possible to use account specifiers rather than public keys to define proposer-specific configuration.  The advantage of account specifiers is that they can cover multiple validators with a single proposer entry, for example:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef",
  "gas_limit": "60000000",
  "min_value": "0.1",
  "relays": {
    "https://relay1.com/": {
      "public_key": "0xac6e…37ae",
      "min_value": "0.2"
    },
    "https://relay2.com/": {
      "public_key": "0x8b5d…6b8f",
      "fee_recipient": "0xfedc…3210",
      "gas_limit": "100000000"
    }
  },
  "proposers": [
    {
      "proposer": "^Wallet 1/.*$",
      "fee_recipient": "0x1111…1111"
    },
    {
      "proposer": "^Wallet 2/Account [123]$",
      "min_value": "0.4"
    },
    {
      "proposer": "^Wallet 2/Account 4$",
      "reset_relays": true
    }
  ]
}
```

In the above configuration, any account in "Wallet 1" will receive a different fee recipient as per the first proposer rule, accounts "Wallet 2/Account 1", "Wallet 2/Account 2" and "Wallet 2/Account 3" will receive a different minimum value as per the second proposer rule, and account "Wallet 2/Account 4" will not use MEV relays as per the third proposer rule.

An important note about account specifiers as proposers is that they are regular expressions.  This brings a lot of power to users, however care should be taken that the regular expression matches the validators you think it should match (see below for details on testing).  The rules above are specified with implicit start and end anchors (^ and $, respectively) however if these are not supplied they are added by Vouch to reduce the risk of error.

## Processing and precedence

As mentioned above, the order of selection of configuration is as follows:

1. proposer-specific values in the execution configuration
2. default values in the execution configuration
3. fallback values in Vouch configuration

The process that Vouch undertakes to select the configuration is:

1. start with the fallback values
2. overwrite fallback values with default values
3. overwrite fallback and default values with proposer values

However, it is important to understand that the selection of proposer values stops at the first match.  To give a simple example:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef",
  "proposers": [
    {
      "proposer": "Wallet 1/.*",
      "fee_recipient": "0x1111…1111"
    },
    {
      "proposer": "Wallet 1/Account 2",
      "fee_recipient": "0x2222…2222"
    }
  ]
}
```

This configuration will return `0x1111…1111` as the fee recipient for account "Wallet 1/Account 2".  This is because the account matches the first proposer entry, and once the first matching proposer entry is used no further processing takes place.  Note that this is also relevant for public key proposers, where the same public key could be specified multiple times.  This is also relevant for configurations that use both public keys and accounts, as it is possible for the same validator to be specified in these different ways.

In general, the answer is to ensure that the most specific rules are provided first, and the more general ones later.  For example:

```json
{
  "version": 2,
  "fee_recipient": "0x0123…cdef",
  "proposers": [
    {
      "proposer": "Wallet 1/Account 2",
      "fee_recipient": "0x2222…2222"
    },
    {
      "proposer": "Wallet 1/.*",
      "fee_recipient": "0x1111…1111"
    }
  ]
}
```

This configuration will return `0x2222…2222` as the fee recipient for account "Wallet 1/Account 2", and `0x1111…1111` for all other accounts in "Wallet 1".

## Testing
Proposing blocks is a relatively rare event, and as such it is useful for users to be able to understand the execution configuration of a specific proposer before it proposes.  Vouch provides a specific command that can be run to obtain the fully specified proposer configuration for a given public key:

```sh
vouch --proposer-config-check 0x8021…8bbe | jq .
{
  "blockrelay": {
    "fee_recipient": "0x000102030405060708090a0b0c0d0e0f10111213",
    "gas_limit": "60000000",
    "epbs_builder_config": {
      "min_bid": "0",
      "builder_boost_factor": 100,
      "builders": []
    },
    "relays": [
      {
        "address": "https://relay2.com/",
        "public_key": "0xa1d1ad0714035353258038e964ae9675dc0252ee22cea896825c01458e1807bfad2f9969338798548d9858a571f7425c",
        "fee_recipient": "0x131211100f0e0d0c0b0a09080706050403020100",
        "gas_limit": "100000000",
        "min_value": "0.1"
      }
    ]
  },
  "builderconfig": {
    "fee_recipient": "0x000102030405060708090a0b0c0d0e0f10111213",
    "gas_limit": "200000000",
    "epbs_builder_config": {
      "min_bid": "0",
      "builder_boost_factor": 100,
      "builders": [
        {
          "url": "https://builder.example",
          "auth_data": "redacted",
          "builder_pubkeys": [],
          "max_execution_payment": "0",
          "min_bid": "0",
          "builder_boost_factor": 100
        }
      ]
    },
    "relays": []
  }
}
```

The output has one key for each source of execution configuration that Vouch uses, each with the proposer configuration that the source gives for the validator:

- `blockrelay` is the configuration that applies before Gloas. It is left out if Vouch would start at or after the Gloas fork epoch, as it does not use the block relay then.
- `builderconfig` is the configuration that applies from Gloas. It is left out if the chain does not schedule Gloas. Its `relays` have no effect, as relays are not used from Gloas.

Earlier versions printed the proposer configuration of the block relay on its own, so what was at the top level is now under `blockrelay`, for example `jq .blockrelay`. The `gas_limit` of each configuration, which is a decimal string as in the execution configuration file, is also new. The command reads the same settings as Vouch does when it starts, and refuses to run if they are invalid.

The `epbs_builder_config` block is always present, including on pre-Gloas networks and with a version 1 configuration. It shows the Gloas ePBS policy that would be sent for this proposer, with every fallback and inherited value filled in. A direct builder's `min_bid` and `builder_boost_factor` appear even when the configuration omits them. Only the `builderconfig` values are those that Vouch uses for Gloas.

(Note that in the above example the output is piped to `jq` to provide formatted output.  This step is unnecessary, and everything at and after the `|` character can be removed from the command if desired, or if `jq` is not installed on the server running Vouch.)

This command should be run as the same user and in the same environment as the active Vouch process itself to ensure that the correct configuration information is used.  Note that this command can be run at the same time that a running Vouch instance is operating without interrupting it.

# Transitioning from version 1 to version 2
Version 2 is designed to provide higher flexibility and clarity than version 1.  Key differences are;
- the default configuration is at the top level of the configuration rather than in a separate `default_config` object
- per-relay configuration allows values such as the fee recipient and gas limit to be set, and provids new values such as minimum acceptable bid value
- proposer overrides are supplied as a list, to make precedence rules clear
- proposer overrides can be set at the wallet and account level

In terms of migrating from version 1 to version 2, it is recommended that a new configuration is created to understand and take advantage of the features that are now available.  However, if a quick migration to version 2 is required the following steps should suffice:
- move values in the `default_config` object to the top level of the configuration
- move the `relays` from the `builder` object to the top level of the configuration
- change each relay entry from being a simple string to an object whose `address` field is the previously mentioned string value
- change the `proposer_config` key to `proposers`
- change the `proposer_config` from an map to a list of objects, moving the existing keys to be the value of the `proposer` key in the subobjects
- update relays in proposer entries the same way as was carried out for the default configuration
- ensure that there is a `"version":2` key at the top level of the configuration
