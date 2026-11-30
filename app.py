import os
import re
import sys
import time
from functools import wraps

import flask
import mwoauth
import yaml

from masz_web.checkuser import allowed_wikis, auth_user_in_wiki, get_wiki_db_name, wikis_for_user
from masz_web.security import audit, check_csrf, csrf_token, set_security_headers

__dir__ = os.path.dirname(os.path.abspath(__file__))

# The masz code is a git submodule (or MASZ_PATH); its modules use top-level imports.
MASZ_PATH = os.environ.get('MASZ_PATH', os.path.join(__dir__, 'masz'))
if MASZ_PATH not in sys.path:
    sys.path.insert(0, MASZ_PATH)

from find_socks_web import available_wikis, get_finder, normalize_user  # noqa: E402

MAX_USERNAME = 85  # MediaWiki's limit
MAX_REASON = 500
RESULT_SIZES = (10, 20, 50)
CONTROL_CHARS_RE = re.compile(r'[\x00-\x1f\x7f]')


def create_app(config=None):
    app = flask.Flask(__name__)
    app.config.update(
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
        PERMANENT_SESSION_LIFETIME=12 * 3600,
        AUDIT_LOG=os.path.join(__dir__, 'audit.log'),
        OAUTH_MWURI='https://meta.wikimedia.org/w/index.php',
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    config_path = os.path.join(__dir__, 'config.yaml')
    if config is None and os.path.exists(config_path):
        with open(config_path) as f:
            config = yaml.safe_load(f)
    app.config.update(config or {})
    if app.config.get('SESSION_TYPE'):
        from flask_session import Session
        Session(app)

    app.jinja_env.globals['csrf_token'] = csrf_token
    app.after_request(set_security_headers)
    register_routes(app)
    return app


def authenticated(f):
    @wraps(f)
    def wrapped_f(*args, **kwargs):
        if 'username' not in flask.session:
            if flask.request.method == 'GET':
                flask.flash('Please log in first.')
                return flask.redirect(flask.url_for('index'))
            flask.abort(403)
        return f(*args, **kwargs)
    return wrapped_f


def wiki_choices():
    """Supported wikis that have statistics."""
    have_data = set(available_wikis())
    return [w for w in allowed_wikis if get_wiki_db_name(w) in have_data]


def user_wiki_choices():
    """Supported wikis the logged-in user may check (for the dropdown)."""
    return wikis_for_user(flask.session['username'], wiki_choices())


def regenerate_session(app):
    """New session id after login (prevents session fixation) when the
    server-side session backend supports it; cookie sessions are re-signed."""
    regenerate = getattr(app.session_interface, 'regenerate', None)
    if regenerate:
        regenerate(flask.session)


def register_routes(app):
    @app.route('/')
    def index():
        return flask.render_template('home.html', username=flask.session.get('username'))

    @app.route('/auth/login')
    def login():
        """Initiate an OAuth login: get a request token and send the user to
        the wiki to authorize it."""
        consumer_token = mwoauth.ConsumerToken(
            app.config['CONSUMER_KEY'], app.config['CONSUMER_SECRET'])
        try:
            redirect, request_token = mwoauth.initiate(app.config['OAUTH_MWURI'], consumer_token)
        except Exception:
            app.logger.exception('mwoauth.initiate failed')
            flask.flash('Could not reach the login server, please try again.')
            return flask.redirect(flask.url_for('index'))
        flask.session['request_token'] = dict(zip(request_token._fields, request_token))
        return flask.redirect(redirect)

    @app.route('/auth/oauth-callback')
    def oauth_callback():
        """OAuth handshake callback."""
        request_token = flask.session.pop('request_token', None)  # single use
        if request_token is None:
            flask.flash('Login failed. Are cookies disabled?')
            return flask.redirect(flask.url_for('index'))
        consumer_token = mwoauth.ConsumerToken(
            app.config['CONSUMER_KEY'], app.config['CONSUMER_SECRET'])
        try:
            access_token = mwoauth.complete(
                app.config['OAUTH_MWURI'], consumer_token,
                mwoauth.RequestToken(**request_token), flask.request.query_string)
            identity = mwoauth.identify(app.config['OAUTH_MWURI'], consumer_token, access_token)
        except Exception:
            app.logger.exception('OAuth authentication failed')
            flask.flash('Login failed.')
            return flask.redirect(flask.url_for('index'))
        # Only the verified username is kept; the access token isn't needed.
        flask.session.clear()
        flask.session.permanent = True
        flask.session['username'] = identity['username']
        regenerate_session(app)  # after setting data: Flask-Session skips empty sessions
        audit('login')
        return flask.redirect(flask.url_for('index'))

    @app.route('/auth/logout', methods=['POST'])
    def logout():
        check_csrf()
        flask.session.clear()
        return flask.redirect(flask.url_for('index'))

    @app.route('/checkuser', methods=['GET'])
    @authenticated
    def checkuser():
        return flask.render_template('checkuser.html', wikis=user_wiki_choices(),
                                     result_sizes=RESULT_SIZES, form={})

    @app.route('/checkuser', methods=['POST'])
    @authenticated
    def checkuser_post():
        check_csrf()
        form = flask.request.form
        wiki = form.get('wiki', '').strip()
        user = form.get('username', '').strip()
        reason = ' '.join(form.get('reason', '').split())
        hours = form.get('hours') == 'on'
        try:
            top = int(form.get('top', 20))
        except ValueError:
            top = 20
        top = top if top in RESULT_SIZES else 20

        errors = []
        if wiki not in wiki_choices():
            errors.append('Choose a wiki from the list.')
        if not user or len(user) > MAX_USERNAME or CONTROL_CHARS_RE.search(user):
            errors.append('Enter a valid username.')
        if not reason:
            errors.append('A reason is required (it is kept in the audit log).')
        elif len(reason) > MAX_REASON:
            errors.append('The reason is too long (max %d characters).' % MAX_REASON)
        if errors:
            for e in errors:
                flask.flash(e)
            return flask.render_template('checkuser.html', wikis=user_wiki_choices(),
                                         result_sizes=RESULT_SIZES, form=form), 400

        if not auth_user_in_wiki(flask.session['username'], wiki):
            audit('denied', wiki=wiki, target=user)
            flask.abort(403, 'You need to be a checkuser on %s to use this tool there.' % wiki)

        target = normalize_user(user)
        audit('check', wiki=wiki, target=target, reason=reason, top=top, hours=hours)
        try:
            finder = get_finder(get_wiki_db_name(wiki))
        except FileNotFoundError:
            flask.abort(404, 'There are no statistics for %s yet.' % wiki)
        updated = time.strftime('%Y-%m-%d', time.gmtime(finder.updated))
        if target not in finder:
            return flask.render_template(
                'checkuser_done.html', wiki=wiki, user=target, rows=[], updated=updated,
                n_users=len(finder.users), min_words=finder.min_words, hours=hours,
                error='There is not enough data about %s on %s (or the account does '
                      'not exist). Check the spelling.' % (target, wiki))
        rows = []
        for m in finder.matches(target, top, hours_weight=None if hours else 0):
            rows.append({
                'user': m.user, 'score': m.score, 'z': m.z, 'style': m.style, 'hours': m.hours,
                'expected': m.expected, 'strength': m.strength,
                'shared': finder.explain(target, m.user, top=8),
            })
        return flask.render_template(
            'checkuser_done.html', wiki=wiki, user=target, rows=rows, hours=hours,
            n_users=len(finder.users), min_words=finder.min_words, error=None, updated=updated)

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    @app.errorhandler(500)
    def error(e):
        code = getattr(e, 'code', 500)
        description = getattr(e, 'description', None) if code != 500 else None
        return flask.render_template('error.html', code=code, name=getattr(e, 'name', 'Error'),
                                     description=description), code


app = create_app()


def main():
    # Local development only; production runs under uwsgi/gunicorn.
    app.config['SESSION_COOKIE_SECURE'] = False
    app.run(host='127.0.0.1', port=5000)


if __name__ == '__main__':
    main()
