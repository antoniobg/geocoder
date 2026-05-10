# Security Review — geocoder gem (v1.2.7)

**Date:** 2026-05-10  
**Scan type:** At-rest codebase review (scheduled)  
**Findings:** 1 HIGH, 2 MEDIUM

---

## Finding 1: SQL Injection via `within_bounding_box` scope

| Field | Value |
|-------|-------|
| **Severity** | HIGH |
| **Location** | `lib/geocoder/sql.rb:46-55` |
| **Verified** | Yes |

### Description

The `Geocoder::Sql.within_bounding_box` method directly interpolates its `sw_lat`, `sw_lng`, `ne_lat`, and `ne_lng` parameters into raw SQL strings without any type coercion or parameterization. Unlike the other SQL-generating methods in the same file (`full_distance`, `approx_distance`, `full_bearing`, `approx_bearing`) which all call `.to_f` on user-supplied latitude/longitude values, `within_bounding_box` performs no sanitization.

The ActiveRecord `within_bounding_box` scope (in `lib/geocoder/stores/active_record.rb:58-68`) passes values from `bounds.flatten` directly to this method, then feeds the resulting raw SQL string into ActiveRecord's `where()` clause.

### Impact

An attacker who can control bounding box parameters passed to the `within_bounding_box` scope can inject arbitrary SQL into the application's database queries. This enables:
- Unauthorized data extraction (reading sensitive tables)
- Authentication bypass
- Data modification or deletion
- In databases supporting stacked queries, potential remote code execution

### Attack Path

1. A Rails application integrates the Geocoder gem and exposes a search/filter feature that accepts bounding box coordinates from HTTP request parameters.
2. The application passes these user-supplied values to `Model.within_bounding_box([[params[:sw_lat], params[:sw_lng]], [params[:ne_lat], params[:ne_lng]]])`.
3. The scope calls `bounds.flatten` which preserves the original string types without any numeric coercion.
4. `Geocoder::Sql.within_bounding_box` interpolates the strings directly into SQL: `"#{lat_attr} BETWEEN #{sw_lat} AND #{ne_lat} AND ..."`.
5. The attacker sends `ne_lat=999 OR 1=1 --` which produces: `table.latitude BETWEEN 0 AND 999 OR 1=1 -- AND table.longitude BETWEEN ...`
6. This bypasses all bounding-box filtering. More sophisticated payloads (UNION SELECT, subqueries) enable data exfiltration.

### Evidence

- `lib/geocoder/sql.rb:47` — `sw_lat` and `ne_lat` interpolated without `.to_f`
- `lib/geocoder/sql.rb:50-51,53` — `sw_lng` and `ne_lng` interpolated without `.to_f`
- `lib/geocoder/sql.rb:18-20` — contrast with `full_distance` which uses `latitude.to_f`
- `lib/geocoder/stores/active_record.rb:59-64` — scope passes flattened bounds directly to SQL generator

### Remediation

Apply `.to_f` to all interpolated values in `within_bounding_box`, consistent with the pattern used in all other methods in the same module:

```ruby
def within_bounding_box(sw_lat, sw_lng, ne_lat, ne_lng, lat_attr, lon_attr)
  spans = "#{lat_attr} BETWEEN #{sw_lat.to_f} AND #{ne_lat.to_f} AND "
  if sw_lng.to_f > ne_lng.to_f
    spans + "#{lon_attr} BETWEEN #{sw_lng.to_f} AND 180 OR " +
    "#{lon_attr} BETWEEN -180 AND #{ne_lng.to_f}"
  else
    spans + "#{lon_attr} BETWEEN #{sw_lng.to_f} AND #{ne_lng.to_f}"
  end
end
```

---

## Finding 2: IP Address Spoofing via Unvalidated Proxy Headers

| Field | Value |
|-------|-------|
| **Severity** | MEDIUM |
| **Location** | `lib/geocoder/request.rb:4-19` |
| **Verified** | Yes |

### Description

The `Geocoder::Request#location` method unconditionally trusts the `HTTP_X_REAL_IP` header and the first value from `HTTP_X_FORWARDED_FOR` to determine the client's IP address for geolocation. If the Rack application is not deployed behind a trusted reverse proxy that sanitizes these headers, any HTTP client can forge their apparent IP address.

### Impact

- Bypass geolocation-based access controls (e.g., region-locking content)
- Evade IP-based rate limiting that relies on geocoded location
- Manipulate location-dependent business logic (pricing, content delivery, compliance checks)

### Attack Path

1. A Rails/Rack application uses `request.location` (provided by this gem) for geolocation-based decisions.
2. The application is accessible without a proxy that strips/overwrites `X-Real-IP` and `X-Forwarded-For` headers.
3. An attacker sends a request with `X-Real-IP: 8.8.8.8` (or any target IP).
4. `Geocoder::Request#location` uses this spoofed IP for geolocation lookup.
5. The application makes security decisions based on the attacker-controlled location.

### Evidence

- `lib/geocoder/request.rb:6` — `env['HTTP_X_REAL_IP']` trusted without validation
- `lib/geocoder/request.rb:7-8` — `HTTP_X_FORWARDED_FOR` first element trusted without validation

### Remediation

- Document that the gem requires deployment behind a trusted proxy that controls these headers.
- Consider adding configuration for trusted proxy IPs, similar to Rails' `config.action_dispatch.trusted_proxies`.
- Default to `self.ip` (Rack's built-in IP detection which has some proxy awareness) rather than raw header values.

---

## Finding 3: Weak OAuth Nonce Using Non-Cryptographic PRNG

| Field | Value |
|-------|-------|
| **Severity** | MEDIUM |
| **Location** | `lib/oauth_util.rb:37-39` |
| **Verified** | Yes |

### Description

The `OauthUtil#nonce` method generates OAuth 1.0 nonces using Ruby's `rand(256)` which uses a non-cryptographically-secure pseudo-random number generator (Mersenne Twister). OAuth nonces are meant to prevent replay attacks; if an attacker can predict the nonce sequence, they can pre-compute valid OAuth signatures or replay requests.

### Impact

- If an attacker can observe a few nonces, they may predict future values and craft replay attacks against the OAuth-authenticated geocoding service (Yahoo BOSS).
- The Mersenne Twister state can be fully recovered from 624 consecutive 32-bit outputs, enabling prediction of all future nonces.

### Attack Path

1. An application uses the Yahoo BOSS geocoding lookup, which uses `OauthUtil` for request signing.
2. An attacker intercepts or observes multiple geocoding requests (feasible since `use_https` defaults to `false`).
3. The attacker recovers the PRNG state from observed nonces.
4. The attacker predicts future nonces and, combined with the known timestamp, can forge valid OAuth signatures if they also possess or derive the signing key.

### Evidence

- `lib/oauth_util.rb:38` — `Array.new(5) { rand(256) }.pack('C*').unpack('H*').first`
- `lib/geocoder/configuration.rb:93` — `use_https` defaults to `false`, enabling network observation

### Remediation

Replace `rand` with `SecureRandom`:

```ruby
def nonce
  SecureRandom.hex(5)
end
```

---

## JSON Summary

```json
{
  "findings": [
    {
      "severity": "high",
      "location": "lib/geocoder/sql.rb:46-55",
      "description": "SQL Injection via `within_bounding_box` — bounding box parameters are interpolated directly into raw SQL strings without `.to_f` coercion or parameterization, unlike all other SQL-generating methods in the same file.",
      "impact": "Arbitrary SQL execution enabling data exfiltration, authentication bypass, or data destruction in any Rails application that passes user-controllable values to the `within_bounding_box` scope.",
      "verified": true,
      "attack_path": "1. App exposes bounding-box search accepting HTTP params. 2. Params passed to `Model.within_bounding_box(bounds)`. 3. `bounds.flatten` preserves string types. 4. `Geocoder::Sql.within_bounding_box` interpolates strings into SQL without sanitization. 5. Attacker injects `ne_lat=999 OR 1=1 --` to bypass filters or uses UNION SELECT for data extraction.",
      "evidence": ["lib/geocoder/sql.rb:47", "lib/geocoder/sql.rb:50-51", "lib/geocoder/sql.rb:53", "lib/geocoder/stores/active_record.rb:59-64"],
      "remediation": "Call `.to_f` on all four coordinate parameters before string interpolation, matching the pattern used by `full_distance`, `approx_distance`, `full_bearing`, and `approx_bearing` in the same module.",
      "poc_video_notes": "PoC video not feasible — this is a library vulnerability that requires a consuming Rails application with a database to demonstrate. The code path is verified through static analysis of the call chain from scope to SQL generation."
    },
    {
      "severity": "medium",
      "location": "lib/geocoder/request.rb:4-19",
      "description": "IP spoofing via unconditionally trusted `X-Real-IP` and `X-Forwarded-For` headers allows any client to control the IP used for geolocation.",
      "impact": "Bypass geolocation-based access controls, evade IP-based rate limiting, manipulate location-dependent business logic in consuming applications.",
      "verified": true,
      "attack_path": "1. App uses `request.location` for geo-based decisions. 2. App is reachable without a proxy sanitizing headers. 3. Attacker sends `X-Real-IP: <target-ip>`. 4. Gem uses spoofed IP for geolocation. 5. Security decisions are based on attacker-controlled location.",
      "evidence": ["lib/geocoder/request.rb:6", "lib/geocoder/request.rb:7-8"],
      "remediation": "Add configurable trusted-proxy list; default to Rack's built-in `self.ip` rather than raw header values; document deployment requirements.",
      "poc_video_notes": "PoC video not feasible — requires a running Rack application to demonstrate header injection."
    },
    {
      "severity": "medium",
      "location": "lib/oauth_util.rb:37-39",
      "description": "OAuth nonce generated with non-cryptographic `rand()` (Mersenne Twister) is predictable, weakening replay-attack protection for OAuth 1.0 signed requests.",
      "impact": "Attacker who can observe nonces (aided by default plaintext HTTP) may predict future values, enabling OAuth signature forgery or replay attacks against Yahoo BOSS geocoding service.",
      "verified": true,
      "attack_path": "1. App uses Yahoo BOSS lookup with OAuth. 2. Requests sent over HTTP (default). 3. Attacker observes nonces from network traffic. 4. Recovers Mersenne Twister state from ~624 outputs. 5. Predicts future nonces to forge/replay requests.",
      "evidence": ["lib/oauth_util.rb:38", "lib/geocoder/configuration.rb:93"],
      "remediation": "Replace `Array.new(5) { rand(256) }.pack('C*').unpack('H*').first` with `SecureRandom.hex(5)`.",
      "poc_video_notes": "PoC video not feasible — exploit requires observing enough nonces over time and mathematical recovery of PRNG state."
    }
  ]
}
```
