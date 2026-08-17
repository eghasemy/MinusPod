"""Authentication routes: /auth/* endpoints."""
import logging
import os

from flask import current_app, request, session
from werkzeug.security import generate_password_hash, check_password_hash

from utils.session_defaults import base_url_is_https
from utils.validation import is_public_ip_for_lockout

from api import (
    api, limiter, log_request, json_response, error_response,
    get_database,
)

logger = logging.getLogger('podcast.api')


def _session_cookie_will_be_dropped(secure_cookie, request_is_secure, base_url):
    """True when a just-set session cookie won't survive in the browser: it is
    marked Secure but the request arrived over plain HTTP, so the browser
    discards it and the next request looks logged out. Suppressed when BASE_URL
    is https, which means TLS is terminated upstream and the request only looks
    insecure because the proxy hop count is unset (warned about separately)."""
    if not secure_cookie or request_is_secure:
        return False
    return not base_url_is_https(base_url)


def _warn_if_session_cookie_unstorable():
    """Log how to fix the silent login-bounce loop a Secure cookie causes over
    plain HTTP. Called right after authenticating so the warning lands next to
    the successful-login line in the operator's logs."""
    if _session_cookie_will_be_dropped(
        current_app.config.get('SESSION_COOKIE_SECURE', True),
        request.is_secure,
        os.environ.get('BASE_URL', ''),
    ):
        logger.warning(
            "Login authenticated over plain HTTP while SESSION_COOKIE_SECURE is "
            "enabled; the browser will discard the session cookie and bounce the "
            "user back to the login screen. Set SESSION_COOKIE_SECURE=false to "
            "serve over plain HTTP, or put the UI behind HTTPS."
        )


# ========== Authentication Endpoints ==========

@api.route('/auth/status', methods=['GET'])
@log_request
def auth_status():
    """Check authentication status.

    Returns whether password is set and if current session is authenticated.
    This endpoint is always accessible (no auth required).
    """
    db = get_database()
    multi_user = current_app.config.get('MULTI_USER_MODE', False)

    if multi_user:
        user_id = session.get('user_id')
        user_info = db.get_user_by_id(user_id) if user_id else None
        authenticated = bool(user_info and session.get('authenticated', False))
        return json_response({
            'multiUserMode': True,
            'passwordSet': True,
            'authenticated': authenticated,
            'username': user_info['username'] if user_info else None,
            'role': user_info['role'] if user_info else None,
            'userId': user_id,
            'setupRequired': db.count_users() == 0,
        })

    password_hash = db.get_setting('app_password')
    password_set = password_hash is not None and password_hash != ''
    authenticated = True if not password_set else session.get('authenticated', False)

    return json_response({
        'multiUserMode': False,
        'passwordSet': password_set,
        'authenticated': authenticated,
        'username': None,
        'role': None,
        'userId': None,
        'setupRequired': False,
    })


@api.route('/auth/login', methods=['POST'])
@limiter.limit("3 per minute")
@limiter.limit("10 per hour")
@log_request
def auth_login():
    """Login with password.

    Request body:
    {
        "password": "your-password"
    }
    """
    multi_user = current_app.config.get('MULTI_USER_MODE', False)
    db = get_database()
    if multi_user:
        data = request.get_json()
        if not data or 'username' not in data or 'password' not in data:
            return error_response('Username and password are required', 400)

        username = data['username']
        password = data['password']
        ip = request.remote_addr or ''

        if is_public_ip_for_lockout(ip):
            locked_until = db.check_lockout(ip)
            if locked_until:
                logger.warning("Login attempt on locked IP %s (until %s)", ip, locked_until)
                response = error_response('Too many failed attempts; try again later', 429)
                response.headers['Retry-After'] = locked_until
                return response

        user = db.authenticate_user(username, password)
        if not user:
            logger.warning("Failed multi-user login for username=%s from %s", username, ip)
            if is_public_ip_for_lockout(ip):
                db.record_auth_failure(ip)
            return error_response('Invalid username or password', 401)

        if is_public_ip_for_lockout(ip):
            db.record_auth_success(ip)

        session.clear()
        session.permanent = True
        session['authenticated'] = True
        session['user_id'] = user['id']
        logger.info("Multi-user login: user_id=%s username=%s from %s", user['id'], user['username'], ip)
        _warn_if_session_cookie_unstorable()

        return json_response({
            'authenticated': True,
            'message': 'Login successful',
            'username': user['username'],
            'role': user['role'],
            'userId': user['id'],
        })

    stored_hash = db.get_setting('app_password')
    password_set = stored_hash is not None and stored_hash != ''

    if not password_set:
        return json_response({
            'authenticated': True,
            'message': 'No password configured'
        })

    data = request.get_json()
    if not data or 'password' not in data:
        return error_response('Password is required', 400)

    password = data['password']
    ip = request.remote_addr or ''

    # Lockout only fires on public IPs so operators behind RFC1918, CGNAT,
    # Docker bridges, or Tailscale ULA prefixes are not denied by an
    # attacker who shares their NAT. Flask-limiter still rate-limits
    # everyone via the @limiter.limit decorators above.
    if is_public_ip_for_lockout(ip):
        locked_until = db.check_lockout(ip)
        if locked_until:
            logger.warning("Login attempt on locked IP %s (until %s)", ip, locked_until)
            response = error_response('Too many failed attempts; try again later', 429)
            response.headers['Retry-After'] = locked_until
            return response

    if not stored_hash or not check_password_hash(stored_hash, password):
        logger.warning(f"Failed login attempt from {ip}")
        if is_public_ip_for_lockout(ip):
            db.record_auth_failure(ip)
        return error_response('Invalid password', 401)

    if is_public_ip_for_lockout(ip):
        db.record_auth_success(ip)

    # Rotate the session on login so a pre-auth cookie can't ride the new authenticated state (fixation).
    session.clear()
    session.permanent = True
    session['authenticated'] = True
    logger.info(f"Successful login from {ip}")
    _warn_if_session_cookie_unstorable()

    return json_response({
        'authenticated': True,
        'message': 'Login successful'
    })


@api.route('/auth/register', methods=['POST'])
@limiter.limit("3 per hour")
@log_request
def auth_register():
    """Register the initial admin user (multi-user mode only, when no users exist)."""
    if not current_app.config.get('MULTI_USER_MODE', False):
        return error_response('Multi-user mode is not enabled', 404)

    db = get_database()
    if db.count_users() > 0:
        return error_response('Setup already complete. Use admin to create users.', 409)

    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return error_response('Username and password are required', 400)

    username = data['username'].strip()
    password = data['password']
    email = data.get('email', '')

    if len(username) < 3:
        return error_response('Username must be at least 3 characters', 400)
    if len(username) > 64:
        return error_response('Username must be at most 64 characters', 400)
    if len(password) < 12:
        return error_response('Password must be at least 12 characters', 400)

    user_id = db.create_user(username, password, role='admin', email=email or None)
    if user_id is None:
        return error_response('Username already exists', 409)

    session.clear()
    session.permanent = True
    session['authenticated'] = True
    session['user_id'] = user_id
    logger.info("Initial admin registered: username=%s from %s", username, request.remote_addr)
    _warn_if_session_cookie_unstorable()

    return json_response({
        'authenticated': True,
        'message': 'Admin account created',
        'username': username,
        'role': 'admin',
        'userId': user_id,
    }, 201)


@api.route('/auth/users', methods=['GET'])
@log_request
def auth_list_users():
    """List all users (admin only, multi-user mode only)."""
    if not current_app.config.get('MULTI_USER_MODE', False):
        return error_response('Multi-user mode is not enabled', 404)

    user_id = session.get('user_id')
    db = get_database()
    user = db.get_user_by_id(user_id) if user_id else None
    if not user or user.get('role') != 'admin':
        return error_response('Admin access required', 403)

    return json_response({'users': db.list_users()})


@api.route('/auth/users', methods=['POST'])
@log_request
def auth_create_user():
    """Create a new user (admin only, multi-user mode only)."""
    if not current_app.config.get('MULTI_USER_MODE', False):
        return error_response('Multi-user mode is not enabled', 404)

    user_id = session.get('user_id')
    db = get_database()
    requester = db.get_user_by_id(user_id) if user_id else None
    if not requester or requester.get('role') != 'admin':
        return error_response('Admin access required', 403)

    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return error_response('Username and password are required', 400)

    username = data['username'].strip()
    if len(username) < 3:
        return error_response('Username must be at least 3 characters', 400)
    if len(username) > 64:
        return error_response('Username must be at most 64 characters', 400)
    if len(data['password']) < 12:
        return error_response('Password must be at least 12 characters', 400)

    role = data.get('role', 'user')
    if role not in ('admin', 'user'):
        return error_response('Role must be admin or user', 400)

    new_id = db.create_user(
        username,
        data['password'],
        role=role,
        email=data.get('email'),
    )
    if new_id is None:
        return error_response('Username already exists', 409)

    return json_response({'user': db.get_user_by_id(new_id)}, 201)


@api.route('/auth/users/<int:target_user_id>', methods=['DELETE'])
@log_request
def auth_delete_user(target_user_id):
    """Delete a user (admin only)."""
    if not current_app.config.get('MULTI_USER_MODE', False):
        return error_response('Multi-user mode is not enabled', 404)

    user_id = session.get('user_id')
    db = get_database()
    requester = db.get_user_by_id(user_id) if user_id else None
    if not requester or requester.get('role') != 'admin':
        return error_response('Admin access required', 403)

    if target_user_id == user_id:
        return error_response('Cannot delete your own account', 400)

    deleted = db.delete_user(target_user_id)
    if not deleted:
        return error_response('User not found', 404)

    return json_response({'message': 'User deleted'})


@api.route('/auth/users/<int:target_user_id>/password', methods=['PUT'])
@limiter.limit("3 per hour")
@log_request
def auth_change_user_password(target_user_id):
    """Change a user's password. Admin can change any; users can only change their own."""
    if not current_app.config.get('MULTI_USER_MODE', False):
        return error_response('Multi-user mode is not enabled', 404)

    user_id = session.get('user_id')
    db = get_database()
    requester = db.get_user_by_id(user_id) if user_id else None
    if not requester:
        return error_response('Authentication required', 401)

    is_admin = requester.get('role') == 'admin'
    is_self = user_id == target_user_id
    if not is_admin and not is_self:
        return error_response('Forbidden', 403)

    data = request.get_json()
    if not data or 'newPassword' not in data:
        return error_response('newPassword is required', 400)

    if not db.get_user_by_id(target_user_id):
        return error_response('User not found', 404)
    if len(data['newPassword']) < 12:
        return error_response('Password must be at least 12 characters', 400)

    # Always require current password when changing own account (admin or not).
    # Admins changing *other* users' passwords do not need the target's current password.
    if is_self:
        current_pw = data.get('currentPassword', '')
        user_full = db.get_user_by_username(requester['username'])
        if not check_password_hash(user_full['password_hash'], current_pw):
            return error_response('Current password is incorrect', 401)

    db.change_user_password(target_user_id, data['newPassword'])
    session.clear()
    session.permanent = True
    session['authenticated'] = True
    session['user_id'] = target_user_id
    _warn_if_session_cookie_unstorable()

    return json_response({'message': 'Password changed successfully'})


@api.route('/auth/logout', methods=['POST'])
@log_request
def auth_logout():
    """Logout and clear session.

    Listed in AUTH_EXEMPT_PATHS so an expired session can still call it,
    which means the blueprint-level CSRF check in check_auth() is skipped.
    Enforce it manually here so a cross-site POST cannot terminate an
    authenticated session. Unauthenticated callers bypass (csrf.validate
    returns None when session.authenticated is False), preserving the
    "always callable to clear stale state" property.
    """
    from api.csrf import validate as csrf_validate
    csrf_err = csrf_validate(request)
    if csrf_err:
        logger.warning("CSRF check failed on /auth/logout ip=%s", request.remote_addr)
        return error_response(csrf_err, 403)

    session.clear()
    logger.info(f"Logout from {request.remote_addr}")

    return json_response({
        'authenticated': False,
        'message': 'Logged out successfully'
    })


@api.route('/auth/password', methods=['PUT'])
@limiter.limit("3 per hour")
@log_request
def auth_set_password():
    """Set or change the application password.

    If no password is currently set, this creates a new password.
    If a password is set, the current password must be provided.

    Request body:
    {
        "currentPassword": "old-password",  // Required if password is set
        "newPassword": "new-password"       // Min 12 characters
    }

    To remove password protection, set newPassword to empty string or null.
    """
    data = request.get_json()
    if not data:
        return error_response('Request body required', 400)

    db = get_database()
    current_hash = db.get_setting('app_password')
    password_set = current_hash is not None and current_hash != ''

    # If password is set, verify current password
    if password_set:
        current_password = data.get('currentPassword', '')
        if not check_password_hash(current_hash, current_password):
            logger.warning(f"Failed password change attempt from {request.remote_addr}")
            return error_response('Current password is incorrect', 401)

    new_password = data.get('newPassword', '')

    # Remove password protection if empty
    if not new_password:
        db.set_setting('app_password', '')
        logger.info(f"Password protection removed by {request.remote_addr}")
        return json_response({
            'message': 'Password protection removed',
            'passwordSet': False
        })

    # Validate new password (grandfathered: pre-existing hashes with shorter
    # passwords still verify cleanly; the new minimum only applies to the
    # set/change path).
    if len(new_password) < 12:
        return error_response('Password must be at least 12 characters', 400)

    # Pin the hash method so security decisions are visible in code rather
    # than depending on whichever default werkzeug ships today.
    password_hash = generate_password_hash(new_password, method='scrypt')
    db.set_setting('app_password', password_hash)
    logger.info(f"Password {'changed' if password_set else 'set'} by {request.remote_addr}")

    # Rotate the session on password change for the same reason as /auth/login.
    session.clear()
    session.permanent = True
    session['authenticated'] = True
    _warn_if_session_cookie_unstorable()

    return json_response({
        'message': f"Password {'changed' if password_set else 'set'} successfully",
        'passwordSet': True
    })
