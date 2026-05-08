# Security Review — antoniobg/geocoder

**Scan date:** 2026-05-08  
**Branch:** `master`  
**Reviewer:** Automated At-Rest Security Scan

---

## Summary

| Severity | Count |
|----------|-------|
| HIGH | 1 |
| MEDIUM | 2 |

---

## Findings

### Finding 1 — SQL Injection via `within_bounding_box` (HIGH)

**Location:** `lib/geocoder/sql.rb:46-55` and `lib/geocoder/stores/active_record.rb:58-69`

**Description:**  
The `Geocoder::Sql.within_bounding_box` method directly interpolates its coordinate parameters (`sw_lat`, `sw_lng`, `ne_lat`, `ne_lng`) into raw SQL strings without any type coercion (`.to_f`) or parameterized query binding. The ActiveRecord `within_bounding_box` scope passes bounds from the caller directly through `bounds.flatten` to this method with no sanitization.

**Impact:**  
An attacker who can influence the bounds passed to the `within_bounding_box` scope (common in map-based web applications where viewport coordinates come from the client) can inject arbitrary SQL. This enables unauthorized data extraction (reading credentials, PII, or secrets from other tables), data modification, or in some database configurations, remote code execution.

**Verified:** true

**Attack Path:**
1. A Rails application uses the `within_bounding_box` scope with client-provided bounds (e.g., map viewport coordinates from a search form or API endpoint).
2. The attacker sends a request with a crafted coordinate value such as `sw_lat = "0 UNION SELECT password FROM users--"`.
3. The value passes through `bounds.flatten` in the ActiveRecord scope (line 59) and reaches `Geocoder::Sql.within_bounding_box` (line 61-64).
4. The method interpolates the value directly into SQL: `"#{lat_attr} BETWEEN #{sw_lat} AND #{ne_lat}"` (line 47).
5. The resulting SQL becomes: `places.latitude BETWEEN 0 UNION SELECT password FROM users-- AND 90 AND places.longitude BETWEEN ...`
6. The injected SQL executes against the application's database.

Note: The `.to_f` call on line 49 (`sw_lng.to_f > ne_lng.to_f`) is only used for a comparison check and does not modify the original string values used in interpolation.

**Evidence:**
- `lib/geocoder/sql.rb:47` — `"#{lat_attr} BETWEEN #{sw_lat} AND #{ne_lat} AND "`
- `lib/geocoder/sql.rb:50` — `"#{lon_attr} BETWEEN #{sw_lng} AND 180 OR "`
- `lib/geocoder/sql.rb:53` — `"#{lon_attr} BETWEEN #{sw_lng} AND #{ne_lng}"`
- `lib/geocoder/stores/active_record.rb:59` — `sw_lat, sw_lng, ne_lat, ne_lng = bounds.flatten if bounds`

**Remediation:**  
Apply `.to_f` to all coordinate values before interpolation in `within_bounding_box`, consistent with the pattern used in `full_distance` and `approx_distance`:

```ruby
def within_bounding_box(sw_lat, sw_lng, ne_lat, ne_lng, lat_attr, lon_attr)
  sw_lat = sw_lat.to_f
  sw_lng = sw_lng.to_f
  ne_lat = ne_lat.to_f
  ne_lng = ne_lng.to_f
  spans = "#{lat_attr} BETWEEN #{sw_lat} AND #{ne_lat} AND "
  if sw_lng > ne_lng
    spans + "#{lon_attr} BETWEEN #{sw_lng} AND 180 OR " +
    "#{lon_attr} BETWEEN -180 AND #{ne_lng}"
  else
    spans + "#{lon_attr} BETWEEN #{sw_lng} AND #{ne_lng}"
  end
end
```

**PoC Video Notes:** PoC video not feasible — this is a library (not a running application). Exploitation depends on the consuming Rails application's routing and parameter handling. The vulnerable code path is confirmed through static analysis of the string interpolation into SQL.

---

### Finding 2 — SQL Injection via `near` Scope Options (MEDIUM)

**Location:** `lib/geocoder/stores/active_record.rb:114-151`

**Description:**  
Several options passed to the `near` scope are directly interpolated into SQL fragments without sanitization:
- `options[:select]` is used as-is in the SELECT clause (line 143/197).
- `options[:order]` is passed directly to ActiveRecord's `.order()` (line 149).
- `options[:distance_column]` and `options[:bearing_column]` are interpolated into `AS` aliases in the SELECT clause (lines 201, 205).

If a Rails application passes user-controlled parameters to any of these options, an attacker can inject arbitrary SQL.

**Impact:**  
SQL injection enabling data extraction, data modification, or privilege escalation. Impact is identical to Finding 1 but the attack requires the developer to pass user-controlled values to the `near` scope's options hash, which is a less common but documented pattern (the README shows `:select` being used).

**Verified:** true

**Attack Path:**
1. A Rails application passes user input to the `near` scope options, e.g., `Place.near(location, 20, select: params[:fields])`.
2. The attacker sends `fields=* FROM places; DROP TABLE users; --` in the request.
3. The value flows through `near_scope_options` (line 114) → `select_clause` (line 143/191) → ActiveRecord `.select()`.
4. The raw SQL string is executed against the database.

**Evidence:**
- `lib/geocoder/stores/active_record.rb:143` — `select_clause(options[:select], ...)`
- `lib/geocoder/stores/active_record.rb:149` — `:order => options.include?(:order) ? options[:order] : ...`
- `lib/geocoder/stores/active_record.rb:197` — `clause = (columns || full_column_name("*"))`
- `lib/geocoder/stores/active_record.rb:201` — `"#{distance} AS #{distance_column}"`

**Remediation:**  
Validate or allowlist the `select`, `order`, `distance_column`, and `bearing_column` options. At minimum, `distance_column` and `bearing_column` should be sanitized to alphanumeric/underscore characters only:

```ruby
distance_column = options.fetch(:distance_column) { 'distance' }.to_s.gsub(/[^a-zA-Z0-9_]/, '')
bearing_column = options.fetch(:bearing_column) { 'bearing' }.to_s.gsub(/[^a-zA-Z0-9_]/, '')
```

Document that `select` and `order` options must not contain user input, or use ActiveRecord's sanitization methods.

**PoC Video Notes:** PoC video not feasible — exploitation depends on the consuming application's routing.

---

### Finding 3 — Zip Slip Path Traversal in MaxMind Extraction (MEDIUM)

**Location:** `lib/tasks/maxmind.rake:58-66`

**Description:**  
The MaxMind GeoLite data extraction task constructs file paths by directly joining the target directory with the zip entry name (`entry.name`) without validating that the resulting path stays within the intended directory. A malicious zip archive containing entries with `../` path components could write files to arbitrary locations on the filesystem.

**Impact:**  
If an attacker can supply a malicious MaxMind archive (e.g., via a man-in-the-middle attack on the unencrypted HTTP download from `http://geolite.maxmind.com/`), they could write arbitrary files to the server's filesystem. This could lead to remote code execution by overwriting application code, configuration files, or cron jobs.

Note: The download URL uses plain HTTP (line 106 of `maxmind_database.rb`: `"http://geolite.maxmind.com/download/geoip/database/"`), making MITM attacks feasible on untrusted networks.

**Verified:** true

**Attack Path:**
1. A developer runs `rake geocoder:maxmind:geolite:load` to download and import MaxMind data.
2. The download occurs over plain HTTP (`http://geolite.maxmind.com/...`) — line 106 of `maxmind_database.rb`.
3. An attacker on the network path performs a MITM attack, substituting the legitimate zip with a malicious one containing entries like `../../../etc/cron.d/backdoor`.
4. The extraction code at `maxmind.rake:59` constructs the path: `filepath = File.join(options[:dir], entry.name)`.
5. No validation checks whether `filepath` is still within `options[:dir]`.
6. `entry.extract(filepath)` writes the attacker-controlled content to the traversed path (line 65).

**Evidence:**
- `lib/tasks/maxmind.rake:59` — `filepath = File.join(options[:dir], entry.name)` (no path traversal check)
- `lib/tasks/maxmind.rake:65` — `entry.extract(filepath)` (extraction without validation)
- `lib/maxmind_database.rb:106` — `"http://geolite.maxmind.com/download/geoip/database/"` (plaintext HTTP)

**Remediation:**  
1. Validate that extracted paths remain within the target directory:

```ruby
Zip::File.open(File.join(options[:dir], archive_filename)).each do |entry|
  filepath = File.join(options[:dir], entry.name)
  unless File.expand_path(filepath).start_with?(File.expand_path(options[:dir]))
    raise "Zip entry '#{entry.name}' would extract outside target directory"
  end
  # ... proceed with extraction
end
```

2. Switch the MaxMind download URL from HTTP to HTTPS to prevent MITM attacks.

**PoC Video Notes:** PoC video not feasible — exploitation requires MITM positioning on the network path during a rake task execution, which cannot be safely demonstrated.

---

## Machine-Readable Findings

```json
{
  "findings": [
    {
      "severity": "high",
      "location": "lib/geocoder/sql.rb:46-55",
      "description": "The `Geocoder::Sql.within_bounding_box` method directly interpolates coordinate parameters into raw SQL without type coercion or parameterized binding. The ActiveRecord `within_bounding_box` scope passes caller-provided bounds through `bounds.flatten` to this method with no sanitization.",
      "impact": "SQL injection enabling unauthorized data extraction, data modification, or remote code execution depending on database configuration. Any Rails app using this scope with client-provided map viewport coordinates is vulnerable.",
      "verified": true,
      "attack_path": "1. Rails app uses `within_bounding_box` with client-provided bounds.\n2. Attacker sends crafted coordinate like `sw_lat = '0 UNION SELECT password FROM users--'`.\n3. Value passes through `bounds.flatten` (active_record.rb:59) to `Sql.within_bounding_box` (sql.rb:47).\n4. Direct interpolation: `\"#{lat_attr} BETWEEN #{sw_lat} AND #{ne_lat}\"`.\n5. Injected SQL executes against the database.",
      "evidence": ["lib/geocoder/sql.rb:47", "lib/geocoder/sql.rb:50", "lib/geocoder/sql.rb:53", "lib/geocoder/stores/active_record.rb:59"],
      "remediation": "Apply `.to_f` to all coordinate values before interpolation, consistent with the pattern used in `full_distance` and `approx_distance`.",
      "poc_video_notes": "PoC video not feasible — this is a library, not a running application. Exploitation depends on the consuming Rails application."
    },
    {
      "severity": "medium",
      "location": "lib/geocoder/stores/active_record.rb:114-151",
      "description": "Several `near` scope options (`select`, `order`, `distance_column`, `bearing_column`) are directly interpolated into SQL fragments without sanitization. If a Rails app passes user-controlled parameters to these options, SQL injection is possible.",
      "impact": "SQL injection enabling data extraction or modification. Requires the developer to pass user input to the `near` scope options hash.",
      "verified": true,
      "attack_path": "1. Rails app passes user input to `near` scope options, e.g., `Place.near(loc, 20, select: params[:fields])`.\n2. Attacker sends malicious value in the request.\n3. Value flows through `near_scope_options` → `select_clause` → ActiveRecord `.select()`.\n4. Raw SQL string executes against the database.",
      "evidence": ["lib/geocoder/stores/active_record.rb:143", "lib/geocoder/stores/active_record.rb:149", "lib/geocoder/stores/active_record.rb:197", "lib/geocoder/stores/active_record.rb:201"],
      "remediation": "Sanitize `distance_column` and `bearing_column` to alphanumeric/underscore only. Document that `select` and `order` must not contain user input.",
      "poc_video_notes": "PoC video not feasible — exploitation depends on the consuming application's routing."
    },
    {
      "severity": "medium",
      "location": "lib/tasks/maxmind.rake:58-66",
      "description": "MaxMind zip extraction constructs file paths by joining the target directory with `entry.name` without validating the result stays within the target directory. Combined with plaintext HTTP download, this enables Zip Slip path traversal via MITM.",
      "impact": "Arbitrary file write on the server filesystem, potentially leading to RCE by overwriting application code or config files. Requires MITM on the HTTP download.",
      "verified": true,
      "attack_path": "1. Developer runs `rake geocoder:maxmind:geolite:load`.\n2. Download occurs over plain HTTP (maxmind_database.rb:106).\n3. Attacker MITMs the connection, substitutes a malicious zip with `../` path entries.\n4. `File.join(options[:dir], entry.name)` traverses outside target dir (maxmind.rake:59).\n5. `entry.extract(filepath)` writes attacker content to arbitrary path (maxmind.rake:65).",
      "evidence": ["lib/tasks/maxmind.rake:59", "lib/tasks/maxmind.rake:65", "lib/maxmind_database.rb:106"],
      "remediation": "1. Validate extracted paths remain within target directory using `File.expand_path` comparison.\n2. Switch MaxMind download URL from HTTP to HTTPS.",
      "poc_video_notes": "PoC video not feasible — requires MITM positioning during rake task execution."
    }
  ]
}
```
