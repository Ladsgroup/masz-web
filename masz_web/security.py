"""CSRF protection, security headers and the audit log."""
import hmac
import json
import os
import secrets
import time

import flask

CSRF_FIELD = 'csrf_token'

CONTENT_SECURITY_POLICY = '; '.join([
    "default-src 'none'",
    "style-src 'self'",
    "img-src 'self' data:",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
])


def csrf_token():
    """Per-session token, put in every form as a hidden field."""
    if CSRF_FIELD not in flask.session:
        flask.session[CSRF_FIELD] = secrets.token_urlsafe(32)
    return flask.session[CSRF_FIELD]


def check_csrf():
    expected = flask.session.get(CSRF_FIELD)
    sent = flask.request.form.get(CSRF_FIELD, '')
    if not expected or not hmac.compare_digest(expected, sent):
        flask.abort(400, 'Invalid or expired form. Please reload the page and try again.')


def set_security_headers(response):
    response.headers.setdefault('Content-Security-Policy', CONTENT_SECURITY_POLICY)
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'no-referrer')
    response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    if flask.request.is_secure:
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000')
    # Pages may contain private data: never store them in caches.
    response.headers['Cache-Control'] = 'no-store'
    return response


def audit(event, **fields):
    """Append one JSON line per check to the audit log (path: AUDIT_LOG)."""
    path = flask.current_app.config.get('AUDIT_LOG')
    if not path:
        return
    record = {'time': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'event': event,
              'performer': flask.session.get('username')}
    record.update(fields)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, 'a', encoding='utf-8') as f:
        f.write(json.dumps(record, ensure_ascii=False) + '\n')
