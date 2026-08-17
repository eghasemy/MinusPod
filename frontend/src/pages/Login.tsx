import { useState, FormEvent } from 'react';
import { useNavigate, Navigate, Link } from 'react-router';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { takeLoginRedirect } from '../utils/loginRedirect';
import LoadingSpinner from '../components/LoadingSpinner';
import { btnPrimary } from '../components/buttonStyles';
import { focusRing } from '../components/fieldStyles';

function Login() {
  const navigate = useNavigate();
  const { login, isAuthenticated, isPasswordSet, isLoading, refreshStatus, multiUserMode, setupRequired } = useAuth();
  const { theme } = useTheme();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  // Show a spinner (not the login form) while auth status is still resolving,
  // so a returning user does not see a flash of the form before the redirect.
  if (isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-background">
        <LoadingSpinner size="lg" />
      </div>
    );
  }

  // In multi-user mode, redirect to /register when no users exist yet
  if (!isLoading && multiUserMode && setupRequired) {
    return <Navigate to="/register" replace />;
  }

  // Guard: wait for auth status (!isLoading) and suppress during submit
  // (!isSubmitting -- handleSubmit owns navigation once it starts, and
  // refreshStatus() inside it will have set isAuthenticated by the time
  // navigate() is called; firing the guard first double-consumes takeLoginRedirect).
  if (!isLoading && !isSubmitting && (isAuthenticated || (!multiUserMode && !isPasswordSet))) {
    return <Navigate to={takeLoginRedirect()} replace />;
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setIsSubmitting(true);

    try {
      const success = await login(password, multiUserMode ? username : undefined);
      if (success) {
        // Verify the cookie actually persisted: a Secure cookie over plain HTTP
        // is silently discarded by the browser, so the POST appears successful
        // but the next request is unauthenticated. refreshStatus() re-fetches
        // the real state and returns it without relying on stale closure values.
        const realStatus = await refreshStatus();
        if (!realStatus.authenticated) {
          setError(
            'Signed in, but the browser rejected the session cookie. ' +
            'Over plain HTTP set SESSION_COOKIE_SECURE=false or use HTTPS.'
          );
          setIsSubmitting(false);
          return;
        }
        // Keep isSubmitting=true through navigation so the guard cannot fire
        // and consume takeLoginRedirect() a second time before unmount.
        navigate(takeLoginRedirect(), { replace: true });
        return;
      }
      setError(multiUserMode ? 'Invalid username or password' : 'Invalid password');
      setPassword('');
    } catch {
      setError('Login failed. Please try again.');
    }
    setIsSubmitting(false);
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-background p-4">
      <div className="w-full max-w-sm">
        <div className="bg-card border border-border rounded-lg p-8">
          <div className="text-center mb-8">
            <img
              src={theme === 'dark' ? '/ui/logo-dark.svg' : '/ui/logo.svg'}
              alt="MinusPod"
              className="h-10 mx-auto"
            />
            <p className="text-sm text-muted-foreground mt-2">
              {multiUserMode ? 'Sign in to your account' : 'Enter password to continue'}
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {multiUserMode && (
              <div>
                <label htmlFor="username" className="sr-only">
                  Username
                </label>
                <input
                  type="text"
                  id="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="Username"
                  required
                  autoFocus
                  autoComplete="username"
                  className="w-full px-4 py-3 rounded-lg border border-input bg-background text-foreground placeholder:text-muted-foreground focus:outline-hidden focus:ring-2 focus:ring-ring"
                />
              </div>
            )}
            <div>
              <label htmlFor="password" className="sr-only">
                Password
              </label>
              <input
                type="password"
                id="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Password"
                required
                autoFocus={!multiUserMode}
                autoComplete="current-password"
                className="w-full px-4 py-3 rounded-lg border border-input bg-background text-foreground placeholder:text-muted-foreground focus:outline-hidden focus:ring-2 focus:ring-ring"
              />
            </div>

            {error && (
              <div className="p-3 rounded-lg bg-destructive/10 text-destructive text-sm text-center">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={isSubmitting || !password || (multiUserMode && !username)}
              className={`w-full px-4 py-3 rounded-lg ${btnPrimary} disabled:opacity-50 transition-colors font-medium ${focusRing}`}
            >
              {isSubmitting ? 'Signing in...' : 'Sign In'}
            </button>
          </form>
        </div>

        {multiUserMode && (
          <p className="text-center text-xs text-muted-foreground mt-4">
            Need access?{' '}
            <Link to="/register" className="underline hover:text-foreground">
              Set up first account
            </Link>
          </p>
        )}
      </div>
    </div>
  );
}

export default Login;
