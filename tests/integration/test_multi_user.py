"""Integration tests for multi-user authentication and data isolation.

Tests cover:
- Single-user mode backward compatibility (MULTI_USER_MODE=false)
- Multi-user registration/login/logout
- Password hashing and validation
- Admin-only operations (create/delete users, list users)
- User data isolation (one user cannot access another's podcasts)
- IDOR protection (integer ID enumeration)
- Unauthenticated access blocked in multi-user mode
- Session invalidation on logout
- Password enumeration resistance (same error for bad user/bad password)
"""
import json
import os
import pytest
from tests.app_bootstrap import bootstrap

_test_data_dir = bootstrap(
    'multi_user_test_',
    secret_key='multi-user-test-secret',
    passphrase='multi-user-test-passphrase',
)

import database


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def mu_app():
    """Flask app with MULTI_USER_MODE enabled."""
    from main_app import app
    db = database.Database()
    # Clear users between tests
    conn = db.get_connection()
    conn.execute("DELETE FROM users")
    conn.execute("DELETE FROM podcasts")
    conn.commit()
    database.Database._instance = None

    original = os.environ.get('MULTI_USER_MODE')
    os.environ['MULTI_USER_MODE'] = 'true'
    app.config['MULTI_USER_MODE'] = True
    app.config['TESTING'] = True
    yield app
    app.config['MULTI_USER_MODE'] = False
    if original is not None:
        os.environ['MULTI_USER_MODE'] = original
    else:
        os.environ.pop('MULTI_USER_MODE', None)
    database.Database._instance = None


@pytest.fixture
def mu_client(mu_app):
    with mu_app.test_client() as c:
        yield c


@pytest.fixture
def su_client():
    """Single-user mode client — MULTI_USER_MODE=false (default)."""
    from main_app import app
    db = database.Database()
    db.set_setting('app_password', '')
    app.config['TESTING'] = True
    app.config['MULTI_USER_MODE'] = False
    with app.test_client() as c:
        yield c


def _fresh_db():
    """Get a fresh Database instance pointing at the test data dir."""
    database.Database._instance = None
    return database.Database()


def _get_csrf_token(client):
    client.get('/api/v1/auth/status')
    cookie = client.get_cookie('minuspod_csrf')
    assert cookie is not None, "CSRF cookie not set"
    return cookie.value


def _register_admin(client, username='admin', password='AdminPass123!'):
    token = _get_csrf_token(client)
    return client.post(
        '/api/v1/auth/register',
        data=json.dumps({'username': username, 'password': password}),
        content_type='application/json',
        headers={'X-CSRF-Token': token},
    )


def _login(client, username, password):
    token = _get_csrf_token(client)
    return client.post(
        '/api/v1/auth/login',
        data=json.dumps({'username': username, 'password': password}),
        content_type='application/json',
        headers={'X-CSRF-Token': token},
    )


def _logout(client):
    token = _get_csrf_token(client)
    return client.post(
        '/api/v1/auth/logout',
        content_type='application/json',
        headers={'X-CSRF-Token': token},
    )


# ---------------------------------------------------------------------------
# Single-user mode backward compatibility
# ---------------------------------------------------------------------------

class TestSingleUserBackwardCompat:
    """Single-user mode must behave exactly as before."""

    def test_auth_status_no_password(self, su_client):
        """No password → authenticated=True in single-user mode."""
        r = su_client.get('/api/v1/auth/status')
        assert r.status_code == 200
        body = r.get_json()
        assert body['authenticated'] is True
        assert body['multiUserMode'] is False
        assert body['setupRequired'] is False

    def test_auth_status_single_user_fields(self, su_client):
        """Status endpoint returns expected keys in single-user mode."""
        r = su_client.get('/api/v1/auth/status')
        body = r.get_json()
        assert 'multiUserMode' in body
        assert 'passwordSet' in body
        assert 'authenticated' in body

    def test_register_not_available_in_single_user_mode(self, su_client):
        token = _get_csrf_token(su_client)
        r = su_client.post(
            '/api/v1/auth/register',
            data=json.dumps({'username': 'admin', 'password': 'AdminPass123!'}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 404

    def test_user_list_not_available_in_single_user_mode(self, su_client):
        r = su_client.get('/api/v1/auth/users')
        # Either 404 (mode disabled) or 401 (not authenticated in single-user mode with password set)
        assert r.status_code in (404, 401, 403)


# ---------------------------------------------------------------------------
# Multi-user registration
# ---------------------------------------------------------------------------

class TestMultiUserRegistration:
    def test_register_first_admin(self, mu_client):
        r = _register_admin(mu_client)
        assert r.status_code == 201
        body = r.get_json()
        assert body['authenticated'] is True
        assert body['role'] == 'admin'
        assert body['username'] == 'admin'

    def test_status_shows_setup_required_when_no_users(self, mu_client):
        r = mu_client.get('/api/v1/auth/status')
        body = r.get_json()
        assert body['multiUserMode'] is True
        assert body['setupRequired'] is True

    def test_register_blocked_after_first_user(self, mu_client):
        _register_admin(mu_client)
        # Subsequent registration attempt should fail
        token = _get_csrf_token(mu_client)
        r = mu_client.post(
            '/api/v1/auth/register',
            data=json.dumps({'username': 'second', 'password': 'SecondPass123!'}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 409

    def test_register_validates_username_length(self, mu_client):
        token = _get_csrf_token(mu_client)
        r = mu_client.post(
            '/api/v1/auth/register',
            data=json.dumps({'username': 'ab', 'password': 'AdminPass123!'}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 400

    def test_register_validates_password_length(self, mu_client):
        token = _get_csrf_token(mu_client)
        r = mu_client.post(
            '/api/v1/auth/register',
            data=json.dumps({'username': 'admin', 'password': 'short'}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 400


# ---------------------------------------------------------------------------
# Multi-user login
# ---------------------------------------------------------------------------

class TestMultiUserLogin:
    def test_login_with_correct_credentials(self, mu_client):
        _register_admin(mu_client, 'admin', 'AdminPass123!')
        # New session
        r = _login(mu_client, 'admin', 'AdminPass123!')
        assert r.status_code == 200
        body = r.get_json()
        assert body['authenticated'] is True
        assert body['username'] == 'admin'
        assert body['role'] == 'admin'

    def test_login_with_wrong_password(self, mu_client):
        _register_admin(mu_client, 'admin', 'AdminPass123!')
        r = _login(mu_client, 'admin', 'WrongPass999!')
        assert r.status_code == 401

    def test_login_with_nonexistent_user(self, mu_client):
        _register_admin(mu_client, 'admin', 'AdminPass123!')
        r = _login(mu_client, 'nobody', 'AdminPass123!')
        assert r.status_code == 401

    def test_login_error_same_for_bad_user_and_bad_password(self, mu_client):
        """Password enumeration resistance: same error message for both cases."""
        _register_admin(mu_client, 'admin', 'AdminPass123!')
        r1 = _login(mu_client, 'nobody', 'AdminPass123!')
        r2 = _login(mu_client, 'admin', 'WrongPass999!')
        assert r1.status_code == r2.status_code == 401
        # Error messages should be identical to prevent username enumeration
        assert r1.get_json().get('error') == r2.get_json().get('error')

    def test_login_case_insensitive_username(self, mu_client):
        _register_admin(mu_client, 'admin', 'AdminPass123!')
        r = _login(mu_client, 'ADMIN', 'AdminPass123!')
        assert r.status_code == 200
        assert r.get_json()['authenticated'] is True

    def test_unauthenticated_access_blocked(self, mu_client):
        _register_admin(mu_client)
        # Logout first to test unauthenticated access
        _logout(mu_client)
        r = mu_client.get('/api/v1/feeds')
        assert r.status_code == 401

    def test_logout_clears_session(self, mu_client):
        _register_admin(mu_client, 'admin', 'AdminPass123!')
        _login(mu_client, 'admin', 'AdminPass123!')
        # Verify authenticated
        status = mu_client.get('/api/v1/auth/status').get_json()
        assert status['authenticated'] is True
        # Logout
        _logout(mu_client)
        status = mu_client.get('/api/v1/auth/status').get_json()
        assert status['authenticated'] is False

    def test_after_logout_api_returns_401(self, mu_client):
        _register_admin(mu_client, 'admin', 'AdminPass123!')
        _login(mu_client, 'admin', 'AdminPass123!')
        _logout(mu_client)
        r = mu_client.get('/api/v1/feeds')
        assert r.status_code == 401

    def test_multi_user_login_requires_username(self, mu_client):
        _register_admin(mu_client, 'admin', 'AdminPass123!')
        token = _get_csrf_token(mu_client)
        # POST with only password (single-user style) should fail in multi-user mode
        r = mu_client.post(
            '/api/v1/auth/login',
            data=json.dumps({'password': 'AdminPass123!'}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 400


# ---------------------------------------------------------------------------
# User management (admin-only operations)
# ---------------------------------------------------------------------------

class TestUserManagement:
    def _setup_admin(self, client):
        _register_admin(client, 'admin', 'AdminPass123!')

    def test_admin_can_list_users(self, mu_client):
        self._setup_admin(mu_client)
        _login(mu_client, 'admin', 'AdminPass123!')
        r = mu_client.get('/api/v1/auth/users')
        assert r.status_code == 200
        body = r.get_json()
        assert 'users' in body
        assert len(body['users']) == 1
        assert body['users'][0]['username'] == 'admin'

    def test_user_list_does_not_include_password_hash(self, mu_client):
        self._setup_admin(mu_client)
        _login(mu_client, 'admin', 'AdminPass123!')
        r = mu_client.get('/api/v1/auth/users')
        users = r.get_json()['users']
        for user in users:
            assert 'password_hash' not in user

    def test_admin_can_create_user(self, mu_client):
        self._setup_admin(mu_client)
        _login(mu_client, 'admin', 'AdminPass123!')
        token = _get_csrf_token(mu_client)
        r = mu_client.post(
            '/api/v1/auth/users',
            data=json.dumps({'username': 'alice', 'password': 'AlicePass123!'}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 201
        body = r.get_json()
        assert body['user']['username'] == 'alice'
        assert body['user']['role'] == 'user'

    def test_admin_can_delete_user(self, mu_client):
        self._setup_admin(mu_client)
        _login(mu_client, 'admin', 'AdminPass123!')
        token = _get_csrf_token(mu_client)
        # Create a user first
        mu_client.post(
            '/api/v1/auth/users',
            data=json.dumps({'username': 'alice', 'password': 'AlicePass123!'}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        token = _get_csrf_token(mu_client)
        # Get the user list to find alice's id
        users = mu_client.get('/api/v1/auth/users').get_json()['users']
        alice = next(u for u in users if u['username'] == 'alice')
        r = mu_client.delete(
            f'/api/v1/auth/users/{alice["id"]}',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 200

    def test_admin_cannot_delete_own_account(self, mu_client):
        self._setup_admin(mu_client)
        _login(mu_client, 'admin', 'AdminPass123!')
        users = mu_client.get('/api/v1/auth/users').get_json()['users']
        admin = users[0]
        token = _get_csrf_token(mu_client)
        r = mu_client.delete(
            f'/api/v1/auth/users/{admin["id"]}',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 400

    def test_unauthenticated_cannot_list_users(self, mu_client):
        self._setup_admin(mu_client)
        _logout(mu_client)  # Clear session
        r = mu_client.get('/api/v1/auth/users')
        assert r.status_code == 401

    def test_non_admin_cannot_list_users(self, mu_client):
        self._setup_admin(mu_client)
        _login(mu_client, 'admin', 'AdminPass123!')
        token = _get_csrf_token(mu_client)
        mu_client.post(
            '/api/v1/auth/users',
            data=json.dumps({'username': 'alice', 'password': 'AlicePass123!'}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        _logout(mu_client)
        _login(mu_client, 'alice', 'AlicePass123!')
        r = mu_client.get('/api/v1/auth/users')
        assert r.status_code == 403

    def test_non_admin_cannot_create_user(self, mu_client):
        self._setup_admin(mu_client)
        _login(mu_client, 'admin', 'AdminPass123!')
        token = _get_csrf_token(mu_client)
        mu_client.post(
            '/api/v1/auth/users',
            data=json.dumps({'username': 'alice', 'password': 'AlicePass123!'}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        _logout(mu_client)
        _login(mu_client, 'alice', 'AlicePass123!')
        token = _get_csrf_token(mu_client)
        r = mu_client.post(
            '/api/v1/auth/users',
            data=json.dumps({'username': 'bob', 'password': 'BobPass1234!'}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 403

    def test_delete_nonexistent_user_returns_404(self, mu_client):
        self._setup_admin(mu_client)
        _login(mu_client, 'admin', 'AdminPass123!')
        token = _get_csrf_token(mu_client)
        r = mu_client.delete(
            '/api/v1/auth/users/9999',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 404


# ---------------------------------------------------------------------------
# Password management
# ---------------------------------------------------------------------------

class TestPasswordManagement:
    def test_user_can_change_own_password(self, mu_client):
        _register_admin(mu_client, 'admin', 'AdminPass123!')
        _login(mu_client, 'admin', 'AdminPass123!')
        users = mu_client.get('/api/v1/auth/users').get_json()['users']
        admin_id = users[0]['id']
        token = _get_csrf_token(mu_client)
        r = mu_client.put(
            f'/api/v1/auth/users/{admin_id}/password',
            data=json.dumps({
                'currentPassword': 'AdminPass123!',
                'newPassword': 'NewAdminPass456!',
            }),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 200

    def test_wrong_current_password_rejected(self, mu_client):
        _register_admin(mu_client, 'admin', 'AdminPass123!')
        _login(mu_client, 'admin', 'AdminPass123!')
        users = mu_client.get('/api/v1/auth/users').get_json()['users']
        admin_id = users[0]['id']
        token = _get_csrf_token(mu_client)
        r = mu_client.put(
            f'/api/v1/auth/users/{admin_id}/password',
            data=json.dumps({
                'currentPassword': 'WrongPass999!',
                'newPassword': 'NewAdminPass456!',
            }),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 401

    def test_short_new_password_rejected(self, mu_client):
        _register_admin(mu_client, 'admin', 'AdminPass123!')
        _login(mu_client, 'admin', 'AdminPass123!')
        users = mu_client.get('/api/v1/auth/users').get_json()['users']
        admin_id = users[0]['id']
        token = _get_csrf_token(mu_client)
        r = mu_client.put(
            f'/api/v1/auth/users/{admin_id}/password',
            data=json.dumps({
                'currentPassword': 'AdminPass123!',
                'newPassword': 'short',
            }),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 400

    def test_user_cannot_change_another_users_password(self, mu_client):
        _register_admin(mu_client, 'admin', 'AdminPass123!')
        _login(mu_client, 'admin', 'AdminPass123!')
        token = _get_csrf_token(mu_client)
        mu_client.post(
            '/api/v1/auth/users',
            data=json.dumps({'username': 'alice', 'password': 'AlicePass123!'}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        users = mu_client.get('/api/v1/auth/users').get_json()['users']
        alice = next(u for u in users if u['username'] == 'alice')
        _logout(mu_client)
        _login(mu_client, 'alice', 'AlicePass123!')
        token = _get_csrf_token(mu_client)
        # Try to change admin's password (IDOR attempt)
        admin = next(u for u in users if u['username'] == 'admin')
        r = mu_client.put(
            f'/api/v1/auth/users/{admin["id"]}/password',
            data=json.dumps({'newPassword': 'HackerPass123!'}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        assert r.status_code == 403


# ---------------------------------------------------------------------------
# User data isolation (podcast scoping)
# ---------------------------------------------------------------------------

class TestUserDataIsolation:
    def _add_feed(self, client, source_url):
        token = _get_csrf_token(client)
        return client.post(
            '/api/v1/feeds',
            data=json.dumps({'sourceUrl': source_url}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )

    def test_users_see_only_their_own_feeds(self, mu_client, mu_app):
        # Create two users
        _register_admin(mu_client, 'admin', 'AdminPass123!')
        _login(mu_client, 'admin', 'AdminPass123!')
        token = _get_csrf_token(mu_client)
        mu_client.post(
            '/api/v1/auth/users',
            data=json.dumps({'username': 'alice', 'password': 'AlicePass123!'}),
            content_type='application/json',
            headers={'X-CSRF-Token': token},
        )
        _logout(mu_client)

        # Alice adds a feed
        _login(mu_client, 'alice', 'AlicePass123!')
        self._add_feed(mu_client, 'https://alice-example.com/feed.xml')
        alices_feeds = mu_client.get('/api/v1/feeds').get_json()
        _logout(mu_client)

        # Admin adds a different feed
        _login(mu_client, 'admin', 'AdminPass123!')
        self._add_feed(mu_client, 'https://admin-example.com/feed.xml')
        admins_feeds = mu_client.get('/api/v1/feeds').get_json()

        # Each user sees only their own feed
        alice_sources = {f.get('sourceUrl') or f.get('source_url') for f in alices_feeds.get('feeds', alices_feeds if isinstance(alices_feeds, list) else [])}
        admin_sources = {f.get('sourceUrl') or f.get('source_url') for f in admins_feeds.get('feeds', admins_feeds if isinstance(admins_feeds, list) else [])}

        assert 'https://alice-example.com/feed.xml' not in admin_sources
        assert 'https://admin-example.com/feed.xml' not in alice_sources


# ---------------------------------------------------------------------------
# UsersMixin unit tests
# ---------------------------------------------------------------------------

class TestUsersMixin:
    """Unit tests for database.users.UsersMixin methods."""

    @pytest.fixture
    def db(self, tmp_path):
        database.Database._instance = None
        db = database.Database(data_dir=str(tmp_path))
        yield db
        database.Database._instance = None

    def test_create_user_returns_id(self, db):
        user_id = db.create_user('alice', 'AlicePass123!')
        assert isinstance(user_id, int)
        assert user_id > 0

    def test_create_duplicate_username_returns_none(self, db):
        db.create_user('alice', 'AlicePass123!')
        result = db.create_user('alice', 'AnotherPass456!')
        assert result is None

    def test_create_user_case_insensitive_duplicate(self, db):
        db.create_user('Alice', 'AlicePass123!')
        result = db.create_user('ALICE', 'AnotherPass456!')
        assert result is None

    def test_password_hashed_not_stored_plaintext(self, db):
        db.create_user('alice', 'AlicePass123!')
        row = db.get_user_by_username('alice')
        assert row['password_hash'] != 'AlicePass123!'
        assert row['password_hash'].startswith('scrypt:')

    def test_authenticate_user_correct_password(self, db):
        db.create_user('alice', 'AlicePass123!')
        user = db.authenticate_user('alice', 'AlicePass123!')
        assert user is not None
        assert user['username'] == 'alice'
        assert 'password_hash' not in user

    def test_authenticate_user_wrong_password(self, db):
        db.create_user('alice', 'AlicePass123!')
        user = db.authenticate_user('alice', 'WrongPass999!')
        assert user is None

    def test_authenticate_nonexistent_user(self, db):
        user = db.authenticate_user('nobody', 'AnyPass123!')
        assert user is None

    def test_authenticate_case_insensitive(self, db):
        db.create_user('alice', 'AlicePass123!')
        user = db.authenticate_user('ALICE', 'AlicePass123!')
        assert user is not None

    def test_get_user_by_id(self, db):
        uid = db.create_user('alice', 'AlicePass123!', role='admin')
        user = db.get_user_by_id(uid)
        assert user['username'] == 'alice'
        assert user['role'] == 'admin'
        assert 'password_hash' not in user

    def test_get_user_by_id_not_found(self, db):
        assert db.get_user_by_id(9999) is None

    def test_list_users(self, db):
        db.create_user('alice', 'AlicePass123!')
        db.create_user('bob', 'BobPass1234!')
        users = db.list_users()
        assert len(users) == 2
        usernames = {u['username'] for u in users}
        assert 'alice' in usernames
        assert 'bob' in usernames

    def test_count_users(self, db):
        assert db.count_users() == 0
        db.create_user('alice', 'AlicePass123!')
        assert db.count_users() == 1

    def test_count_admin_users(self, db):
        db.create_user('alice', 'AlicePass123!', role='user')
        db.create_user('bob', 'BobPass1234!', role='admin')
        assert db.count_admin_users() == 1

    def test_delete_user(self, db):
        uid = db.create_user('alice', 'AlicePass123!')
        assert db.delete_user(uid) is True
        assert db.get_user_by_id(uid) is None

    def test_delete_nonexistent_user(self, db):
        assert db.delete_user(9999) is False

    def test_change_password(self, db):
        uid = db.create_user('alice', 'AlicePass123!')
        db.change_user_password(uid, 'NewPass9876!')
        user = db.authenticate_user('alice', 'NewPass9876!')
        assert user is not None
        # Old password no longer works
        old = db.authenticate_user('alice', 'AlicePass123!')
        assert old is None

    def test_short_password_rejected(self, db):
        with pytest.raises(ValueError, match='Password must be'):
            db.create_user('alice', 'short')

    def test_short_username_rejected(self, db):
        with pytest.raises(ValueError, match='Username must be'):
            db.create_user('ab', 'AlicePass123!')

    def test_invalid_role_rejected(self, db):
        with pytest.raises(ValueError, match='Role must be'):
            db.create_user('alice', 'AlicePass123!', role='superuser')

    def test_update_user_role(self, db):
        uid = db.create_user('alice', 'AlicePass123!', role='user')
        db.update_user(uid, role='admin')
        user = db.get_user_by_id(uid)
        assert user['role'] == 'admin'

    def test_update_user_invalid_role(self, db):
        uid = db.create_user('alice', 'AlicePass123!')
        with pytest.raises(ValueError):
            db.update_user(uid, role='superuser')


# ---------------------------------------------------------------------------
# Migration / backward compat: fresh DB gets users table
# ---------------------------------------------------------------------------

class TestMigration:
    def test_fresh_db_has_users_table(self, tmp_path):
        database.Database._instance = None
        db = database.Database(data_dir=str(tmp_path))
        conn = db.get_connection()
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='users'"
        ).fetchone()
        assert row is not None, "users table not created in fresh database"
        database.Database._instance = None

    def test_fresh_db_podcasts_has_user_id_column(self, tmp_path):
        database.Database._instance = None
        db = database.Database(data_dir=str(tmp_path))
        conn = db.get_connection()
        cols = conn.execute("PRAGMA table_info(podcasts)").fetchall()
        col_names = [c[1] for c in cols]
        assert 'user_id' in col_names, "user_id column missing from podcasts table"
        database.Database._instance = None

    def test_existing_podcasts_have_null_user_id(self, tmp_path):
        """Existing podcasts get user_id=NULL (not assigned to any user) on migration."""
        database.Database._instance = None
        db = database.Database(data_dir=str(tmp_path))
        conn = db.get_connection()
        # Insert a podcast without user_id
        conn.execute(
            "INSERT INTO podcasts (slug, source_url) VALUES ('test', 'https://example.com')"
        )
        conn.commit()
        row = conn.execute("SELECT user_id FROM podcasts WHERE slug='test'").fetchone()
        assert row[0] is None, "Existing podcast should have user_id=NULL"
        database.Database._instance = None
