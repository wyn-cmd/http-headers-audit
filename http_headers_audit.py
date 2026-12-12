import urllib.request
import sys
import json

# Define required security headers and their expected presence or patterns
SECURITY_HEADERS = {
    'strict-transport-security': {
        'name': 'Strict-Transport-Security (HSTS)',
        'description': 'Enforces secure HTTPS connections and protects against protocol downgrade attacks.',
        'recommended': True
    },
    'content-security-policy': {
        'name': 'Content-Security-Policy (CSP)',
        'description': 'Mitigates cross-site scripting (XSS) and data injection attacks.',
        'recommended': True
    },
    'x-frame-options': {
        'name': 'X-Frame-Options',
        'description': 'Protects against clickjacking by controlling framing permissions.',
        'recommended': True
    },
    'x-content-type-options': {
        'name': 'X-Content-Type-Options',
        'description': 'Prevents MIME-type sniffing by enforcing declared content types.',
        'recommended': True
    }
}

def audit_headers(headers_dict):
    # Normalize header keys to lowercase for uniform comparison
    normalized = {k.lower(): v for k, v in headers_dict.items()}
    results = []
    score = 100
    deduction_per_missing = 25
    
    for key, info in SECURITY_HEADERS.items():
        present = key in normalized
        val = normalized.get(key, '')
        status = 'PASS' if present else 'FAIL'
        if not present:
            score -= deduction_per_missing
            
        results.append({
            'header': info['name'],
            'key': key,
            'present': present,
            'value': val,
            'status': status,
            'description': info['description']
        })
        
    return {
        'score': max(0, score),
        'checks': results
    }

def fetch_and_audit(url):
    # Reject non-string or empty URLs before building a request
    if not isinstance(url, str) or not url.strip():
        return {
            'error': 'URL must be a non-empty string',
            'url': url
        }
    # Restrict requests to HTTP and HTTPS schemes to avoid local file or FTP access
    if not url.lower().startswith(('http://', 'https://')):
        return {
            'error': 'URL must use http:// or https://',
            'url': url
        }
    # Fetch URL headers using urllib with standard user agent
    req = urllib.request.Request(
        url,
        headers={'User-Agent': 'http-headers-audit/1.0'}
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            headers = dict(response.headers.items())
            audit = audit_headers(headers)
            audit['url'] = url
            audit['status_code'] = response.status
            return audit
    except Exception as e:
        return {
            'error': str(e),
            'url': url
        }

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print('Usage: python3 http_headers_audit.py <URL>')
        sys.exit(1)
    target_url = sys.argv[1]
    report = fetch_and_audit(target_url)
    print(json.dumps(report, indent=2))
