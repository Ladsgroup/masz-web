# masz-web

Web interface of [masz](https://github.com/Ladsgroup/masz) for checkusers:
given an account, it ranks the accounts whose writing style in signed
discussions is most similar. See https://www.mediawiki.org/wiki/User:Ladsgroup/masz

## Installing

```
git submodule update --init          # the masz code lives in ./masz
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

The statistics are built by masz (`masz/dump_reader.py` and
`find_socks.py WIKI USER --rebuild`, run monthly by `masz/updater.sh`),
possibly on another machine. The web app only needs the resulting
`model_{wiki}.npz` files in `masz/data/` (copy them with `rsync -a`), and
picks up replaced files without a restart. The wiki dropdown lists only the
wikis that are in `allowed_wikis` (`masz_web/checkuser.py`), have a model,
and where the user is a checkuser.

## Configuration

`config.yaml` (not in git):

```yaml
SECRET_KEY: <long random string>        # python3 -c "import secrets; print(secrets.token_hex(32))"
CONSUMER_KEY: <OAuth consumer key>
CONSUMER_SECRET: <OAuth consumer secret>
# optional
OAUTH_MWURI: https://meta.wikimedia.org/w/index.php
AUDIT_LOG: /data/project/masz/audit.log # default: ./audit.log
SESSION_TYPE: filesystem               # server-side sessions (Flask-Session); default: signed cookie
SESSION_FILE_DIR: /data/project/masz/flask_session
```

## Running

```
flask --app app run --debug             # development, http://127.0.0.1:5000
```

In production the app is served by a WSGI server (`app:app`). It expects
HTTPS: session cookies are `Secure`.

## Security

* Login with Wikimedia OAuth; only the verified username is kept in the
  session (the access token is discarded), the session is cleared and
  regenerated at login and the OAuth request token is single-use.
* Every check verifies that the user is in the `checkuser` group of the
  chosen wiki (cached for 5 minutes, fails closed); `GODS` may check every
  supported wiki. The wiki must be in the allow-list for everybody.
* Each check needs a reason; checks, denied attempts and logins are appended
  to the audit log (JSON lines, file mode 0600).
* All forms (including logout) carry a CSRF token; usernames are looked up
  with POST so they don't end up in URLs, logs or browser history.
* Strict Content-Security-Policy (no scripts at all, no third-party
  resources), `frame-ancestors 'none'`, `no-referrer`, `Cache-Control:
  no-store`, `HttpOnly`/`Secure`/`SameSite=Lax` cookies.

## Tests

```
pip install pytest
pytest tests
```
