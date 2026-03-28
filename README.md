# http_headers

Inspect, explain, and generate HTTP headers. Security audit, CORS config, cache control.

## Usage

```bash
# Inspect a URL's headers with security audit
python3 http_headers.py inspect "https://example.com" -v

# Explain what a header does
python3 http_headers.py explain "Content-Security-Policy"

# Generate CORS headers
python3 http_headers.py cors --origin "https://app.example.com"

# Generate security headers
python3 http_headers.py security --strict

# Generate Cache-Control header
python3 http_headers.py cache --maxage 3600 --public --immutable
```

## Zero dependencies. Single file. Python 3.8+.
