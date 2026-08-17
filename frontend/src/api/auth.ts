import { apiRequest } from './client';

export interface AuthStatus {
  passwordSet: boolean;
  authenticated: boolean;
  multiUserMode: boolean;
  username: string | null;
  role: 'admin' | 'user' | null;
  userId: number | null;
  setupRequired: boolean;
}

export interface LoginResponse {
  authenticated: boolean;
  message: string;
  username?: string;
  role?: 'admin' | 'user';
  userId?: number;
}

export interface PasswordChangeResponse {
  message: string;
  passwordSet: boolean;
}

export interface UserRecord {
  id: number;
  username: string;
  email: string | null;
  role: 'admin' | 'user';
  is_active: number;
  created_at: string;
  updated_at: string;
}

export interface RegisterResponse {
  authenticated: boolean;
  message: string;
  username: string;
  role: 'admin' | 'user';
  userId: number;
}

export async function getAuthStatus(): Promise<AuthStatus> {
  return apiRequest<AuthStatus>('/auth/status');
}

export async function login(password: string, username?: string): Promise<LoginResponse> {
  return apiRequest<LoginResponse>('/auth/login', {
    method: 'POST',
    body: username !== undefined ? { username, password } : { password },
  });
}

export async function logout(): Promise<LoginResponse> {
  return apiRequest<LoginResponse>('/auth/logout', {
    method: 'POST',
  });
}

export async function setPassword(
  newPassword: string,
  currentPassword?: string
): Promise<PasswordChangeResponse> {
  return apiRequest<PasswordChangeResponse>('/auth/password', {
    method: 'PUT',
    body: {
      currentPassword: currentPassword || '',
      newPassword,
    },
  });
}

export async function removePassword(
  currentPassword: string
): Promise<PasswordChangeResponse> {
  return apiRequest<PasswordChangeResponse>('/auth/password', {
    method: 'PUT',
    body: {
      currentPassword,
      newPassword: '',
    },
  });
}

export async function logout(): Promise<LoginResponse> {
  return apiRequest<LoginResponse>('/auth/logout', {
    method: 'POST',
  });
}

export async function setPassword(
  newPassword: string,
  currentPassword?: string
): Promise<PasswordChangeResponse> {
  return apiRequest<PasswordChangeResponse>('/auth/password', {
    method: 'PUT',
    body: {
      currentPassword: currentPassword || '',
      newPassword,
    },
  });
}

export async function removePassword(
  currentPassword: string
): Promise<PasswordChangeResponse> {
  return apiRequest<PasswordChangeResponse>('/auth/password', {
    method: 'PUT',
    body: {
      currentPassword,
      newPassword: '',
    },
  });
}

export async function registerAdmin(
  username: string,
  password: string,
  email?: string
): Promise<RegisterResponse> {
  return apiRequest<RegisterResponse>('/auth/register', {
    method: 'POST',
    body: { username, password, email: email || undefined },
  });
}

export async function listUsers(): Promise<{ users: UserRecord[] }> {
  return apiRequest<{ users: UserRecord[] }>('/auth/users');
}

export async function createUser(
  username: string,
  password: string,
  role: 'admin' | 'user' = 'user',
  email?: string
): Promise<{ user: UserRecord }> {
  return apiRequest<{ user: UserRecord }>('/auth/users', {
    method: 'POST',
    body: { username, password, role, email: email || undefined },
  });
}

export async function deleteUser(userId: number): Promise<{ message: string }> {
  return apiRequest<{ message: string }>(`/auth/users/${userId}`, {
    method: 'DELETE',
  });
}

export async function changeUserPassword(
  userId: number,
  newPassword: string,
  currentPassword?: string
): Promise<{ message: string }> {
  return apiRequest<{ message: string }>(`/auth/users/${userId}/password`, {
    method: 'PUT',
    body: { newPassword, currentPassword: currentPassword || undefined },
  });
}
