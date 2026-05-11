# Security Review — geocoder gem

**Repository:** antoniobg/geocoder
**Branch:** cursor/at-rest-security-review-882f
**Date:** 2026-05-11
**Reviewer:** Automated Security Agent

## Summary

| # | Severity | Title |
|---|----------|-------|
| 1 | HIGH | SQL Injection via `within_bounding_box` scope |
| 2 | HIGH | Zip Slip + Plain HTTP Download in MaxMind Data Import |
| 3 | MEDIUM | API Keys Transmitted Over Plain HTTP by Default |

---

## Finding 1: SQL Injection via `within_bounding_box` scope

**Severity:** HIGH
**Location:** `lib/geocoder/sql.rb:46-55`, `lib/geocoder/stores/active_record.rb:58-69`
**Verified:** Yes

### Description

The `within_bounding_box` ActiveRecord scope passes user-supplied bounding box coordinates directly into raw SQL via string interpolation without any parameterization, type casting, or sanitization. When an application passes request parameters (e.g., map viewport bounds) to this scope, an attacker can inject arbitrary SQL.

### Attack Path

1. A Rails application uses `Place.within_bounding_box([[params[:sw_lat], params[:sw_lng]], [params[:ne_lat], params[:ne_lng]]])` to find records within a map viewport.
2. The scope destructures the bounds array and passes the values directly to `Geocoder::Sql.within_bounding_box`.
3. In `sql.rb:47`, the values are interpolated into SQL: `"#{lat_attr} BETWEEN #{sw_lat} AND #{ne_lat} AND "`.
4. An attacker sends `sw_lat=1) UNION SELECT username,password,3,4,5,6 FROM users--` in the request.
5. The resulting SQL breaks out of the `BETWEEN` clause and executes an attacker-controlled query.

### Impact

Full SQL injection — an attacker can extract sensitive data from any table, modify or delete records, and potentially achieve remote code execution depending on database privileges and configuration.

### Evidence

- `lib/geocoder/sql.rb:47` — `spans = "#{lat_attr} BETWEEN #{sw_lat} AND #{ne_lat} AND "`
- `lib/geocoder/stores/active_record.rb:59` — `sw_lat, sw_lng, ne_lat, ne_lng = bounds.flatten`
- No `.to_f`, `sanitize_sql`, parameterized `?`, or any other protection applied to these values.
- The `near` scope is safe because it routes through `Geocoder::Calculations.extract_coordinates` which calls `.to_f`, but `within_bounding_box` bypasses this entirely.

### Remediation

Cast all coordinate values to Float before interpolation in `Geocoder::Sql.within_bounding_box`:

```ruby
def within_bounding_box(sw_lat, sw_lng, ne_lat, ne_lng, lat_attr, lon_attr)
  sw_lat, sw_lng, ne_lat, ne_lng = [sw_lat, sw_lng, ne_lat, ne_lng].map(&:to_f)
  spans = "#{lat_attr} BETWEEN #{sw_lat} AND #{ne_lat} AND "
  if sw_lng > ne_lng
    spans + "#{lon_attr} BETWEEN #{sw_lng} AND 180 OR " +
    "#{lon_attr} BETWEEN -180 AND #{ne_lng}"
  else
    spans + "#{lon_attr} BETWEEN #{sw_lng} AND #{ne_lng}"
  end
end
```

---

## Finding 2: Zip Slip + Plain HTTP Download in MaxMind Data Import

**Severity:** HIGH
**Location:** `lib/tasks/maxmind.rake:58-66`, `lib/maxmind_database.rb:8-21,105-107`
**Verified:** Yes

### Description

The MaxMind GeoLite data import pipeline has two compounding vulnerabilities:

1. **Plain HTTP download** — The GeoLite database archive is downloaded from `http://geolite.maxmind.com/...` over unencrypted HTTP (`lib/maxmind_database.rb:106`), making it susceptible to man-in-the-middle attacks.
2. **Zip Slip** — The extraction code in `maxmind.rake:58-66` joins `entry.name` from the ZIP archive directly into a file path (`File.join(options[:dir], entry.name)`) without validating that the resulting path stays within the target directory. A crafted ZIP entry with a name like `../../config/initializers/backdoor.rb` would write files outside the intended directory.

### Attack Path

1. An operator runs `rake geocoder:maxmind:geolite:load` to import MaxMind data.
2. The task downloads a ZIP archive over plain HTTP from `http://geolite.maxmind.com/download/geoip/database/`.
3. A network-level attacker (MitM, DNS hijack, compromised network) intercepts the HTTP request and substitutes a crafted ZIP file.
4. The crafted ZIP contains entries with path traversal names (e.g., `../../../config/initializers/backdoor.rb`).
5. The extraction code creates directories with `FileUtils.mkdir_p` and writes the malicious file to an arbitrary location on disk.
6. On next Rails boot, the backdoor code executes, giving the attacker remote code execution.

### Impact

Arbitrary file write on the server, leading to remote code execution. The attacker can overwrite application code, configuration files, or cron jobs.

### Evidence

- `lib/maxmind_database.rb:106` — `"http://geolite.maxmind.com/download/geoip/database/"` (plain HTTP)
- `lib/tasks/maxmind.rake:59` — `filepath = File.join(options[:dir], entry.name)` (no path sanitization)
- `lib/tasks/maxmind.rake:63` — `FileUtils.mkdir_p(File.dirname(filepath))` (creates traversal directories)
- `lib/tasks/maxmind.rake:64` — `entry.extract(filepath)` (writes to arbitrary path)

### Remediation

1. Switch to HTTPS for downloads: change `base_url` to `https://geolite.maxmind.com/download/geoip/database/`
2. Sanitize ZIP entry names to prevent path traversal:

```ruby
Zip::File.open(File.join(options[:dir], archive_filename)).each do |entry|
  # Prevent Zip Slip: reject entries that escape the target directory
  filepath = File.expand_path(File.join(options[:dir], entry.name))
  target_dir = File.expand_path(options[:dir])
  unless filepath.start_with?(target_dir + File::SEPARATOR)
    raise "Zip entry '#{entry.name}' attempts path traversal"
  end
  # ... rest of extraction
end
```

---

## Finding 3: API Keys Transmitted Over Plain HTTP by Default

**Severity:** MEDIUM
**Location:** `lib/geocoder/configuration.rb:93`, `lib/geocoder/lookups/base.rb:265-277`
**Verified:** Yes

### Description

The default configuration sets `use_https` to `false`. All geocoding API requests — including those carrying API keys as query parameters — are sent over plain HTTP. API keys for services like Google Maps, Bing, Yandex, etc. are transmitted in cleartext, visible to any network observer.

### Attack Path

1. A developer configures Geocoder with a Google Maps API key: `Geocoder.configure(api_key: "AIza...")`.
2. The developer does not explicitly set `use_https: true` (the docs don't prominently warn about this).
3. Every geocoding request sends the API key as a query parameter over plain HTTP.
4. A network-level attacker (shared WiFi, corporate proxy, ISP) captures the API key from the URL.
5. The attacker uses the stolen API key to make their own requests, incurring costs on the victim's account or accessing restricted API features.

### Impact

API key theft leading to financial abuse (Google Maps API charges per request), quota exhaustion, and potential unauthorized access to premium API features. For services that use the API key for authentication (not just billing), this could enable data access.

### Evidence

- `lib/geocoder/configuration.rb:93` — `@data[:use_https] = false`
- `lib/geocoder/lookups/base.rb:279-281` — `use_ssl?` returns `configuration.use_https` (false by default)
- `lib/geocoder/lookups/base.rb:267` — `URI.parse(query_url(query))` uses the protocol from `use_ssl?`
- Multiple lookups append `api_key` as a query parameter (e.g., `lib/geocoder/lookups/google.rb`)

### Remediation

Change the default to `true`:

```ruby
@data[:use_https] = true  # use HTTPS for lookup requests
```
