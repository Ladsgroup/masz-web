"""Who may check which wiki."""
import time
from concurrent.futures import ThreadPoolExecutor

import requests

# Users allowed to run checks on every supported wiki (tool maintainers).
GODS = ['Ladsgroup']

allowed_wikis = sorted([
    'en.wikipedia.org',
    'fa.wikipedia.org',
    'id.wikipedia.org',
    'sv.wikipedia.org',
    'it.wikipedia.org',
    'cs.wikipedia.org',
    'es.wikipedia.org',
    'simple.wikipedia.org',
    'en.wikinews.org',
    'pt.wikipedia.org',
    'www.wikidata.org',
])

special_wikis = {
    'www.wikidata.org': 'wikidatawiki',
}

USER_AGENT = 'masz-web (https://github.com/Ladsgroup/masz-web)'
API_TIMEOUT = 10
# Group membership is re-checked at most this often per (user, wiki), so a
# removed checkuser loses access within minutes.
CACHE_SECONDS = 300
_cache = {}


def is_checkuser(username, wiki):
    """Is ``username`` in the checkuser group on ``wiki``? Fails closed."""
    key = (username, wiki)
    hit = _cache.get(key)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    try:
        response = requests.get(
            'https://%s/w/api.php' % wiki,
            params={
                'action': 'query',
                'list': 'users',
                'ususers': username,
                'usprop': 'groups',
                'format': 'json',
                'formatversion': '2',
            },
            headers={'User-Agent': USER_AGENT},
            timeout=API_TIMEOUT,
        )
        response.raise_for_status()
        users = response.json().get('query', {}).get('users') or []
    except (requests.RequestException, ValueError):
        return False  # don't cache failures
    allowed = bool(users) and 'checkuser' in users[0].get('groups', [])
    _cache[key] = (time.monotonic() + CACHE_SECONDS, allowed)
    return allowed


def auth_user_in_wiki(username, wiki):
    # The allow-list is checked for everybody: the wiki name ends up in API
    # URLs and file names.
    if wiki not in allowed_wikis:
        return False
    if username in GODS:
        return True
    return is_checkuser(username, wiki)


def wikis_for_user(username, wikis):
    """The subset of ``wikis`` that ``username`` may check, in order. The
    lookups run in parallel and fill the cache used by ``auth_user_in_wiki``."""
    wikis = list(wikis)
    if not wikis:
        return []
    with ThreadPoolExecutor(max_workers=min(len(wikis), 8)) as pool:
        allowed = list(pool.map(lambda w: auth_user_in_wiki(username, w), wikis))
    return [w for w, ok in zip(wikis, allowed) if ok]


def get_wiki_db_name(url):
    if url in special_wikis:
        return special_wikis[url]
    if url.endswith('.wikipedia.org'):
        return url.split('.')[0].replace('-', '_') + 'wiki'
    return url.split('.')[0].replace('-', '_') + url.split('.')[1]
