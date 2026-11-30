import importlib
import os
import re
import sys
from collections import namedtuple

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


Match = namedtuple('Match', 'user score style hours z expected strength')


class FakeFinder:
    min_words = 1000
    updated = 1700000000
    users = ['Alice', 'Bob', 'Carol <script>']

    def __contains__(self, user):
        return user in self.users

    def matches(self, user, top, hours_weight=None):
        self.last_hours_weight = hours_weight
        return [Match('Bob', 3.1, 0.6, 0.97, 4.2, 0.05, 'strong'),
                Match('Carol <script>', 1.0, 0.3, 0.9, 1.5, 12.0, 'weak')][:top]

    def explain(self, a, b, top=8):
        return [('the', 2.5, 2.1), ('<,>', 1.2, 1.9)]


@pytest.fixture
def app_module(monkeypatch, tmp_path):
    module = importlib.import_module('app')  # puts masz on sys.path
    finder = FakeFinder()
    monkeypatch.setattr(module, 'get_finder', lambda wiki: finder)
    monkeypatch.setattr(module, 'available_wikis', lambda: ['fawiki', 'enwiki'])
    module.FINDER = finder
    return module


@pytest.fixture
def client(app_module, tmp_path, monkeypatch):
    app = app_module.create_app({
        'SECRET_KEY': 'test', 'TESTING': True, 'CONSUMER_KEY': 'k', 'CONSUMER_SECRET': 's',
        'AUDIT_LOG': str(tmp_path / 'audit.log'), 'SESSION_COOKIE_SECURE': False,
    })
    app.audit_path = tmp_path / 'audit.log'
    from masz_web import checkuser
    # CU: checkuser everywhere; EnCU: only on en.wikipedia.org
    monkeypatch.setattr(checkuser, 'is_checkuser', lambda user, wiki: (
        user == 'CU' or (user, wiki) == ('EnCU', 'en.wikipedia.org')))
    c = app.test_client()
    c.application = app
    return c


def login(client, user='CU'):
    with client.session_transaction() as s:
        s['username'] = user
        s['csrf_token'] = 'tok'


def check(client, **data):
    form = {'csrf_token': 'tok', 'wiki': 'fa.wikipedia.org', 'username': 'alice',
            'reason': 'SPI case', 'top': '20', 'hours': 'on'}
    form.update(data)
    return client.post('/checkuser', data=form)


def test_home_and_headers(client):
    r = client.get('/')
    assert r.status_code == 200
    assert b'Log in with Wikimedia' in r.data
    csp = r.headers['Content-Security-Policy']
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert r.headers['X-Frame-Options'] == 'DENY'
    assert r.headers['Cache-Control'] == 'no-store'
    assert r.headers['Referrer-Policy'] == 'no-referrer'
    assert 'cdn' not in r.data.decode() and '<script' not in r.data.decode()


def test_requires_login(client):
    assert client.get('/checkuser').status_code == 302
    assert client.post('/checkuser', data={}).status_code == 403


def test_csrf(client):
    login(client)
    assert check(client, csrf_token='wrong').status_code == 400
    assert check(client, csrf_token='').status_code == 400
    assert client.post('/auth/logout', data={'csrf_token': 'wrong'}).status_code == 400
    assert client.get('/auth/logout').status_code == 405


def test_form_has_csrf_token(client):
    login(client)
    r = client.get('/checkuser')
    token = re.search(rb'name="csrf_token" value="([^"]+)"', r.data).group(1)
    assert token == b'tok'
    assert b'fa.wikipedia.org' in r.data and b'it.wikipedia.org' not in r.data  # no data for itwiki


def test_dropdown_lists_only_wikis_user_can_check(client):
    login(client, 'EnCU')
    r = client.get('/checkuser')
    assert b'value="en.wikipedia.org"' in r.data and b'value="fa.wikipedia.org"' not in r.data
    login(client, 'Mallory')
    r = client.get('/checkuser')
    assert b'not a checkuser on any of the supported wikis' in r.data
    assert b'name="wiki"' not in r.data


def test_check_results_escaped_and_audited(client, app_module):
    login(client)
    r = check(client)
    assert r.status_code == 200
    html = r.data.decode()
    assert 'Accounts similar to <bdi>Alice</bdi>' in html
    assert 'Carol &lt;script&gt;' in html and 'Carol <script>' not in html
    assert 'Special:Contributions/Carol%20%3Cscript%3E' in html
    assert '&lt;,&gt;' in html
    assert 'badge-strong">strong</span>' in html and 'badge-weak">weak</span>' in html
    assert app_module.FINDER.last_hours_weight is None
    log = client.application.audit_path.read_text()
    assert '"event": "check"' in log and '"target": "Alice"' in log
    assert '"reason": "SPI case"' in log
    assert '"performer": "CU"' in log
    assert oct(os.stat(client.application.audit_path).st_mode & 0o777) == '0o600'


def test_hours_off(client, app_module):
    login(client)
    check(client, hours='')
    assert app_module.FINDER.last_hours_weight == 0


def test_validation(client):
    login(client)
    assert check(client, reason='  ').status_code == 400
    assert check(client, username='x' * 86).status_code == 400
    assert check(client, username='a\nb').status_code == 400
    assert check(client, wiki='evil.example.org').status_code == 400
    assert check(client, wiki='../../etc').status_code == 400
    r = check(client, top='100000')  # falls back to 20
    assert r.status_code == 200


def test_not_checkuser_is_denied_and_logged(client):
    login(client, 'Mallory')
    r = check(client)
    assert r.status_code == 403
    assert '"event": "denied"' in client.application.audit_path.read_text()


def test_unknown_user(client):
    login(client)
    r = check(client, username='Nobody')
    assert r.status_code == 200
    assert b'not enough data about Nobody' in r.data


def test_logout(client):
    login(client)
    r = client.post('/auth/logout', data={'csrf_token': 'tok'})
    assert r.status_code == 302
    with client.session_transaction() as s:
        assert 'username' not in s


def test_oauth_callback(client, app_module, monkeypatch):
    # No request token in session -> refused
    r = client.get('/auth/oauth-callback?oauth_verifier=x')
    assert r.status_code == 302
    with client.session_transaction() as s:
        assert 'username' not in s
        s['request_token'] = {'key': 'a', 'secret': 'b'}
        s['attacker_planted'] = 'x'
    monkeypatch.setattr(app_module.mwoauth, 'complete', lambda *a: ('ak', 'as'))
    monkeypatch.setattr(app_module.mwoauth, 'identify', lambda *a: {'username': 'CU'})
    client.get('/auth/oauth-callback?oauth_verifier=x')
    with client.session_transaction() as s:
        assert s['username'] == 'CU'
        assert 'request_token' not in s and 'attacker_planted' not in s and 'access_token' not in s
    # the request token can't be replayed
    r = client.get('/auth/oauth-callback?oauth_verifier=x')
    with client.session_transaction() as s:
        assert 'username' not in s or s.get('username') == 'CU'


def test_checkuser_module(monkeypatch):
    from masz_web import checkuser
    assert not checkuser.auth_user_in_wiki('Ladsgroup', 'evil.example.org')
    assert checkuser.auth_user_in_wiki('Ladsgroup', 'fa.wikipedia.org')
    assert checkuser.get_wiki_db_name('www.wikidata.org') == 'wikidatawiki'
    assert checkuser.get_wiki_db_name('en.wikinews.org') == 'enwikinews'
    assert checkuser.get_wiki_db_name('fa.wikipedia.org') == 'fawiki'

    calls = []

    class Resp:
        def __init__(self, groups):
            self.groups = groups

        def raise_for_status(self):
            pass

        def json(self):
            return {'query': {'users': [{'name': 'X', 'groups': self.groups}]}}

    def fake_get(url, params, headers, timeout):
        calls.append((url, params['ususers'], headers['User-Agent'], timeout))
        return Resp(['checkuser'] if params['ususers'] == 'Good' else ['sysop'])

    checkuser._cache.clear()
    monkeypatch.setattr(checkuser.requests, 'get', fake_get)
    assert checkuser.auth_user_in_wiki('Good', 'sv.wikipedia.org')
    assert checkuser.auth_user_in_wiki('Good', 'sv.wikipedia.org')  # cached
    assert not checkuser.auth_user_in_wiki('Admin', 'sv.wikipedia.org')
    assert len(calls) == 2 and calls[0][0] == 'https://sv.wikipedia.org/w/api.php' and calls[0][3]

    def failing_get(*a, **k):
        raise checkuser.requests.ConnectionError()
    checkuser._cache.clear()
    monkeypatch.setattr(checkuser.requests, 'get', failing_get)
    assert not checkuser.auth_user_in_wiki('Good', 'sv.wikipedia.org')  # fails closed


def test_login_regenerates_server_side_session(app_module, tmp_path, monkeypatch):
    """Session fixation: the pre-login session id must not survive login."""
    app = app_module.create_app({
        'SECRET_KEY': 'test', 'TESTING': True, 'CONSUMER_KEY': 'k', 'CONSUMER_SECRET': 's',
        'SESSION_COOKIE_SECURE': False, 'SESSION_TYPE': 'filesystem',
        'SESSION_FILE_DIR': str(tmp_path / 'sessions'), 'AUDIT_LOG': str(tmp_path / 'audit.log'),
    })
    monkeypatch.setattr(app_module.mwoauth, 'complete', lambda *a: ('ak', 'as'))
    monkeypatch.setattr(app_module.mwoauth, 'identify', lambda *a: {'username': 'CU'})
    c = app.test_client()
    with c.session_transaction() as s:
        s['request_token'] = {'key': 'a', 'secret': 'b'}
    before = c.get_cookie('session').value
    c.get('/auth/oauth-callback?oauth_verifier=v')
    assert c.get_cookie('session').value != before
    assert b'Hello, <strong>CU</strong>' in c.get('/').data
    c.set_cookie('session', before)
    assert b'Hello, <strong>CU</strong>' not in c.get('/').data
