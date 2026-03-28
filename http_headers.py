#!/usr/bin/env python3
"""http_headers — Inspect, explain, and generate HTTP headers.

Usage:
    http_headers.py inspect "https://example.com"
    http_headers.py explain "Content-Security-Policy"
    http_headers.py cors --origin "https://app.example.com" --methods "GET,POST"
    http_headers.py security --strict
    http_headers.py cache --maxage 3600 --public
"""

import sys
import json
import argparse
from urllib.request import urlopen, Request
from urllib.error import URLError

HEADER_DOCS = {
    'content-type': 'Media type of the resource (e.g., text/html, application/json)',
    'content-length': 'Size of the response body in bytes',
    'content-encoding': 'Compression algorithm used (gzip, br, deflate)',
    'cache-control': 'Caching directives for browsers and CDNs',
    'etag': 'Unique identifier for a specific version of a resource',
    'last-modified': 'Date the resource was last changed',
    'expires': 'Date after which the response is considered stale',
    'age': 'Time in seconds the response has been in a proxy cache',
    'vary': 'Headers that affect cache key selection',
    'content-security-policy': 'Controls which resources the browser can load (XSS protection)',
    'strict-transport-security': 'Forces HTTPS connections (HSTS)',
    'x-content-type-options': 'Prevents MIME type sniffing (set to nosniff)',
    'x-frame-options': 'Controls whether page can be embedded in iframes',
    'x-xss-protection': 'Legacy XSS filter (deprecated, use CSP instead)',
    'referrer-policy': 'Controls how much referrer info is sent with requests',
    'permissions-policy': 'Controls which browser features the page can use',
    'cross-origin-opener-policy': 'Isolates browsing context from cross-origin documents',
    'cross-origin-embedder-policy': 'Controls cross-origin resource loading',
    'cross-origin-resource-policy': 'Controls who can load this resource',
    'access-control-allow-origin': 'CORS: which origins can access the resource',
    'access-control-allow-methods': 'CORS: allowed HTTP methods',
    'access-control-allow-headers': 'CORS: allowed request headers',
    'access-control-max-age': 'CORS: how long preflight results can be cached',
    'access-control-expose-headers': 'CORS: headers the browser can access',
    'access-control-allow-credentials': 'CORS: whether credentials are allowed',
    'set-cookie': 'Sets a cookie on the client',
    'authorization': 'Credentials for authenticating with the server',
    'www-authenticate': 'Authentication method the server expects',
    'location': 'URL to redirect to (3xx responses)',
    'server': 'Web server software identifier',
    'x-powered-by': 'Framework/technology identifier (security risk if exposed)',
    'x-request-id': 'Unique identifier for request tracing',
    'retry-after': 'How long to wait before retrying (429/503 responses)',
    'transfer-encoding': 'How the message body is transferred (chunked)',
    'connection': 'Whether connection should stay open (keep-alive/close)',
}

SECURITY_HEADERS = [
    'strict-transport-security',
    'content-security-policy',
    'x-content-type-options',
    'x-frame-options',
    'referrer-policy',
    'permissions-policy',
    'cross-origin-opener-policy',
]


def cmd_inspect(args):
    try:
        req = Request(args.url, method='HEAD' if not args.full else 'GET')
        req.add_header('User-Agent', 'http_headers/1.0')
        resp = urlopen(req, timeout=10)
        headers = dict(resp.headers)
        status = resp.status
    except URLError as e:
        print(f'Error: {e}', file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps({'status': status, 'headers': headers}, indent=2))
        return

    print(f'HTTP {status}\n')
    
    # Group headers
    security = {}
    caching = {}
    cors = {}
    other = {}
    
    for k, v in headers.items():
        kl = k.lower()
        if kl in SECURITY_HEADERS or kl.startswith('x-') and 'security' in kl:
            security[k] = v
        elif kl in ('cache-control', 'etag', 'last-modified', 'expires', 'age', 'vary'):
            caching[k] = v
        elif kl.startswith('access-control'):
            cors[k] = v
        else:
            other[k] = v

    def print_group(name, d):
        if d:
            print(f'── {name} ──')
            for k, v in d.items():
                desc = HEADER_DOCS.get(k.lower(), '')
                print(f'  {k}: {v}')
                if desc and args.verbose:
                    print(f'    ↳ {desc}')
            print()

    print_group('Security', security)
    print_group('Caching', caching)
    print_group('CORS', cors)
    print_group('Other', other)

    # Security audit
    missing = [h for h in SECURITY_HEADERS if h not in [k.lower() for k in headers]]
    if missing:
        print('⚠️  Missing security headers:')
        for h in missing:
            print(f'  - {h}: {HEADER_DOCS.get(h, "")}')
    
    risky = [k for k in headers if k.lower() in ('server', 'x-powered-by')]
    if risky:
        print('\n⚠️  Information disclosure:')
        for k in risky:
            print(f'  - {k}: {headers[k]}')


def cmd_explain(args):
    key = args.header.lower().strip()
    if key in HEADER_DOCS:
        print(f'{args.header}: {HEADER_DOCS[key]}')
    else:
        # Fuzzy match
        matches = [(k, v) for k, v in HEADER_DOCS.items() if key in k]
        if matches:
            for k, v in matches:
                print(f'{k}: {v}')
        else:
            print(f'Unknown header: {args.header}')


def cmd_cors(args):
    print('# CORS Headers')
    print(f'Access-Control-Allow-Origin: {args.origin}')
    if args.methods:
        print(f'Access-Control-Allow-Methods: {args.methods}')
    if args.headers:
        print(f'Access-Control-Allow-Headers: {args.headers}')
    if args.credentials:
        print('Access-Control-Allow-Credentials: true')
    if args.max_age:
        print(f'Access-Control-Max-Age: {args.max_age}')
    if args.expose:
        print(f'Access-Control-Expose-Headers: {args.expose}')


def cmd_security(args):
    print('# Security Headers')
    print('Strict-Transport-Security: max-age=31536000; includeSubDomains; preload')
    print("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'")
    print('X-Content-Type-Options: nosniff')
    print('X-Frame-Options: DENY')
    print('Referrer-Policy: strict-origin-when-cross-origin')
    if args.strict:
        print('Permissions-Policy: camera=(), microphone=(), geolocation=()')
        print('Cross-Origin-Opener-Policy: same-origin')
        print('Cross-Origin-Embedder-Policy: require-corp')


def cmd_cache(args):
    parts = []
    if args.public:
        parts.append('public')
    elif args.private:
        parts.append('private')
    if args.maxage is not None:
        parts.append(f'max-age={args.maxage}')
    if args.s_maxage is not None:
        parts.append(f's-maxage={args.s_maxage}')
    if args.no_cache:
        parts.append('no-cache')
    if args.no_store:
        parts.append('no-store')
    if args.immutable:
        parts.append('immutable')
    if args.must_revalidate:
        parts.append('must-revalidate')
    
    print(f'Cache-Control: {", ".join(parts)}')


def main():
    p = argparse.ArgumentParser(description='HTTP header inspector and generator')
    p.add_argument('--json', action='store_true')
    p.add_argument('--verbose', '-v', action='store_true')
    sub = p.add_subparsers(dest='cmd', required=True)

    s = sub.add_parser('inspect', help='Inspect URL headers')
    s.add_argument('url')
    s.add_argument('--full', action='store_true', help='GET instead of HEAD')
    s.set_defaults(func=cmd_inspect)

    s = sub.add_parser('explain', help='Explain a header')
    s.add_argument('header')
    s.set_defaults(func=cmd_explain)

    s = sub.add_parser('cors', help='Generate CORS headers')
    s.add_argument('--origin', default='*')
    s.add_argument('--methods', default='GET, POST, PUT, DELETE, OPTIONS')
    s.add_argument('--headers', default='Content-Type, Authorization')
    s.add_argument('--credentials', action='store_true')
    s.add_argument('--max-age', type=int, default=86400)
    s.add_argument('--expose')
    s.set_defaults(func=cmd_cors)

    s = sub.add_parser('security', help='Generate security headers')
    s.add_argument('--strict', action='store_true')
    s.set_defaults(func=cmd_security)

    s = sub.add_parser('cache', help='Generate Cache-Control header')
    s.add_argument('--maxage', type=int)
    s.add_argument('--s-maxage', type=int)
    s.add_argument('--public', action='store_true')
    s.add_argument('--private', action='store_true')
    s.add_argument('--no-cache', action='store_true')
    s.add_argument('--no-store', action='store_true')
    s.add_argument('--immutable', action='store_true')
    s.add_argument('--must-revalidate', action='store_true')
    s.set_defaults(func=cmd_cache)

    args = p.parse_args()
    args.func(args)


if __name__ == '__main__':
    main()
