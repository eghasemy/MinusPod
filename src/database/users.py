"""User account management mixin for MinusPod database."""
import logging
from typing import Dict, List, Optional

from werkzeug.security import check_password_hash, generate_password_hash

logger = logging.getLogger(__name__)

USERNAME_MIN_LEN = 3
USERNAME_MAX_LEN = 64
PASSWORD_MIN_LEN = 12


class UsersMixin:
    """User account CRUD methods."""

    def create_user(self, username: str, password: str, role: str = 'user',
                    email: Optional[str] = None) -> Optional[int]:
        """Create a new user. Returns new user id or None on duplicate username."""
        username = username.strip()
        if not username or len(username) < USERNAME_MIN_LEN or len(username) > USERNAME_MAX_LEN:
            raise ValueError(f'Username must be {USERNAME_MIN_LEN}–{USERNAME_MAX_LEN} characters')
        if len(password) < PASSWORD_MIN_LEN:
            raise ValueError(f'Password must be at least {PASSWORD_MIN_LEN} characters')
        if role not in ('admin', 'user'):
            raise ValueError('Role must be admin or user')
        pw_hash = generate_password_hash(password, method='scrypt')
        conn = self.get_connection()
        try:
            cursor = conn.execute(
                """INSERT INTO users (username, email, password_hash, role)
                   VALUES (?, ?, ?, ?)""",
                (username, email, pw_hash, role),
            )
            conn.commit()
            logger.info('Created user id=%s username=%s role=%s', cursor.lastrowid, username, role)
            return cursor.lastrowid
        except Exception as exc:
            if 'UNIQUE' in str(exc).upper():
                return None
            raise

    def get_user_by_id(self, user_id: int) -> Optional[Dict]:
        """Return user row dict (without password_hash) or None."""
        conn = self.get_connection()
        row = conn.execute(
            "SELECT id, username, email, role, is_active, created_at, updated_at "
            "FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        return dict(row) if row else None

    def get_user_by_username(self, username: str) -> Optional[Dict]:
        """Return full user row dict including password_hash (for auth). Case-insensitive."""
        conn = self.get_connection()
        row = conn.execute(
            "SELECT id, username, email, password_hash, role, is_active, created_at, updated_at "
            "FROM users WHERE username = ? COLLATE NOCASE",
            (username.strip(),),
        ).fetchone()
        return dict(row) if row else None

    def authenticate_user(self, username: str, password: str) -> Optional[Dict]:
        """Verify username + password. Returns user dict (no password_hash) on success, else None."""
        user = self.get_user_by_username(username)
        if not user or not user.get('is_active'):
            return None
        if not check_password_hash(user['password_hash'], password):
            return None
        return {k: v for k, v in user.items() if k != 'password_hash'}

    def list_users(self) -> List[Dict]:
        """Return list of all users (without password_hash)."""
        conn = self.get_connection()
        rows = conn.execute(
            "SELECT id, username, email, role, is_active, created_at, updated_at "
            "FROM users ORDER BY created_at ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def count_users(self) -> int:
        """Count all users."""
        conn = self.get_connection()
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def count_admin_users(self) -> int:
        """Count active admin users."""
        conn = self.get_connection()
        return conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
        ).fetchone()[0]

    def update_user(self, user_id: int, **kwargs) -> bool:
        """Update allowed user fields: email, role, is_active."""
        allowed = {'email', 'role', 'is_active'}
        fields = {k: v for k, v in kwargs.items() if k in allowed}
        if not fields:
            return False
        if 'role' in fields and fields['role'] not in ('admin', 'user'):
            raise ValueError('Role must be admin or user')

        set_clause = ', '.join(f'{k} = ?' for k in fields)
        values = list(fields.values()) + [user_id]
        conn = self.get_connection()
        cursor = conn.execute(
            f"UPDATE users SET {set_clause}, "
            "updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?",
            values,
        )
        conn.commit()
        return cursor.rowcount > 0

    def change_user_password(self, user_id: int, new_password: str) -> None:
        """Change a user's password."""
        if len(new_password) < PASSWORD_MIN_LEN:
            raise ValueError(f'Password must be at least {PASSWORD_MIN_LEN} characters')

        pw_hash = generate_password_hash(new_password, method='scrypt')
        conn = self.get_connection()
        conn.execute(
            "UPDATE users SET password_hash = ?, "
            "updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?",
            (pw_hash, user_id),
        )
        conn.commit()
        logger.info('Password changed for user id=%s', user_id)

    def delete_user(self, user_id: int) -> bool:
        """Delete a user."""
        conn = self.get_connection()
        cursor = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
        return cursor.rowcount > 0
