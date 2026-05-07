# Security Review — antoniobg/geocoder

**Date:** 2026-05-07  
**Gem Version:** 1.2.7  
**Reviewer:** Automated security scan

## Findings Summary

| # | Severity | Location | Title |
|---|----------|----------|-------|
| 1 | HIGH | `lib/tasks/maxmind.rake:58-66`, `lib/maxmind_database.rb:106` | Zip Slip path traversal + cleartext HTTP download |
| 2 | MEDIUM | `lib/geocoder/request.rb:4-19` | IP address spoofing via X-Forwarded-For / X-Real-IP |
| 3 | MEDIUM | `examples/autoexpire_cache_dalli.rb:13-16` | Unsafe YAML deserialization in example cache adapter |

---

## Finding 1: Zip Slip Path Traversal + Cleartext HTTP Download (HIGH)

**Location:** `lib/tasks/maxmind.rake:58-66` and `lib/maxmind_database.rb:105-107`

**Description:**  
The MaxMind GeoLite data download uses cleartext HTTP (`http://geolite.maxmind.com/...`) with no TLS, integrity checks, or signature verification. The downloaded ZIP archive is then extracted using `File.join(options[:dir], entry.name)` without validating that `entry.name` does not contain path traversal sequences (e.g., `../../`). This is the classic "Zip Slip" vulnerability.

**Impact:**  
A man-in-the-middle attacker on the network path between the server and `geolite.maxmind.com` can substitute a malicious ZIP file. Crafted ZIP entries with `../` in their names will be extracted to arbitrary filesystem locations, potentially overwriting critical files (cron jobs, shell configs, application code) and achieving **remote code execution**.

**Attack Path:**
1. Operator runs `rake geocoder:maxmind:geolite:load` (documented workflow for loading MaxMind data)
2. `Geocoder::MaxmindDatabase.download` fetches the archive over **cleartext HTTP** from `http://geolite.maxmind.com/download/geoip/database/`
3. A network-level attacker (corporate proxy, ISP, rogue WiFi) intercepts the HTTP response and substitutes a malicious ZIP
4. `MaxmindTask.extract!` opens the ZIP and iterates entries
5. `filepath = File.join(options[:dir], entry.name)` — if `entry.name` is `../../../etc/cron.d/backdoor`, the path resolves outside the target directory
6. `FileUtils.mkdir_p(File.dirname(filepath))` creates any needed parent directories
7. `entry.extract(filepath)` writes the malicious file to the traversed path
8. Attacker achieves arbitrary file write → RCE

**Evidence:**
- `lib/maxmind_database.rb:106` — `"http://geolite.maxmind.com/download/geoip/database/"` (cleartext HTTP)
- `lib/tasks/maxmind.rake:59` — `filepath = File.join(options[:dir], entry.name)` (no path validation)
- `lib/tasks/maxmind.rake:63` — `FileUtils.mkdir_p(File.dirname(filepath))` (creates traversed dirs)
- `lib/tasks/maxmind.rake:64` — `entry.extract(filepath)` (writes to traversed path)

**Remediation:**
1. Switch to HTTPS for the download URL
2. Validate that extracted paths resolve within the target directory:

```ruby
def extract!(package, options = {})
  # ...
  target_dir = File.expand_path(options[:dir])
  Zip::File.open(File.join(options[:dir], archive_filename)).each do |entry|
    filepath = File.expand_path(File.join(target_dir, entry.name))
    unless filepath.start_with?(target_dir + File::SEPARATOR)
      raise "Zip entry '#{entry.name}' would extract outside target directory"
    end
    # ... rest of extraction
  end
end
```

3. Verify download integrity with checksums or signatures

---

## Finding 2: IP Address Spoofing via X-Forwarded-For / X-Real-IP (MEDIUM)

**Location:** `lib/geocoder/request.rb:4-19`

**Description:**  
The `Geocoder::Request#location` method, which is mixed into `Rack::Request`, unconditionally trusts the `HTTP_X_REAL_IP` and `HTTP_X_FORWARDED_FOR` headers to determine the client's IP address. There is no trusted proxy validation. Any external client can set these headers to an arbitrary IP, causing the geocoder to look up a spoofed location.

**Impact:**  
Applications using `request.location` for geo-based access control, regional pricing, content gating, fraud detection, or regulatory compliance can be fully bypassed. An attacker can appear to originate from any geographic location by simply setting a request header.

**Attack Path:**
1. Rails/Rack application uses `request.location` for geo-based decisions (e.g., content restrictions, pricing)
2. Attacker sends a request with `X-Real-IP: 203.0.113.42` (an IP in a desired region)
3. `Geocoder::Request#location` (line 6) reads `env['HTTP_X_REAL_IP']` as the detected IP
4. The spoofed IP passes `IpAddress#valid?` (it's a syntactically valid IPv4 address) and is not loopback
5. `Geocoder.search("203.0.113.42")` is called, returning location data for the spoofed IP
6. Application uses the fake location to make access control decisions, which the attacker has now bypassed

**Evidence:**
- `lib/geocoder/request.rb:6` — `env['HTTP_X_REAL_IP']` read without proxy trust validation
- `lib/geocoder/request.rb:7-8` — `env['HTTP_X_FORWARDED_FOR']` read without proxy trust validation
- `lib/geocoder/request.rb:23-24` — Mixed into `Rack::Request` globally

**Remediation:**
Use Rack's built-in `ip` method (which respects `REMOTE_ADDR` and can be configured with trusted proxies) as the default, or document that applications must configure proxy middleware before relying on `request.location`:

```ruby
def location
  @location ||= begin
    real_ip = self.ip  # Use Rack's proxy-aware IP detection
    Geocoder.search(real_ip).first
  end
  @location
end
```

---

## Finding 3: Unsafe YAML Deserialization in Example Cache Adapter (MEDIUM)

**Location:** `examples/autoexpire_cache_dalli.rb:13-16, 44`

**Description:**  
The officially provided Dalli (Memcached) cache example uses `YAML::load` to deserialize cached geocoding results. `YAML.load` in Ruby can instantiate arbitrary objects during deserialization, which is a well-known RCE vector (similar to Java's `ObjectInputStream`). If an attacker can write to the Memcached instance, they can inject a malicious YAML payload.

**Impact:**  
Remote code execution on the application server. Memcached instances are frequently exposed without authentication on internal networks, and shared Memcached is common in PaaS environments (e.g., Heroku with Memcachier, as explicitly referenced in the example code).

**Attack Path:**
1. Application uses the `AutoexpireCacheDalli` example (or a similar pattern) as its geocoder cache
2. Attacker gains write access to the Memcached instance (no auth by default, common in shared/internal environments)
3. Attacker writes a malicious YAML payload to a geocoder cache key (predictable key format: `geocoder:` + URL)
4. Next geocoder lookup for that key retrieves the payload from Memcached
5. `YAML::load(res)` at line 15 deserializes the payload, instantiating arbitrary Ruby objects
6. Attacker achieves remote code execution

**Evidence:**
- `examples/autoexpire_cache_dalli.rb:15` — `YAML::load(res)` on data from Memcached
- `examples/autoexpire_cache_dalli.rb:44` — `YAML::load(the_keys)` on key list from Memcached
- `examples/autoexpire_cache_dalli.rb:62` — Setup recommends unauthenticated Dalli connection

**Remediation:**
Replace `YAML::load` with `YAML.safe_load` (or `JSON.parse` since geocoder results are JSON):

```ruby
def [](url)
  res = @store.get(url)
  res = JSON.parse(res) if res.present?
  res
end

def []=(url, value)
  if value.nil?
    del(url)
  else
    key_cache_add(url) if @store.add(url, JSON.dump(value), @ttl)
  end
  value
end
```
