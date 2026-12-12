export function can(user, action) {
  const permissions = {
    platform_admin: new Set(['read', 'write', 'approve', 'manage_users']),
    security_admin: new Set(['read', 'write', 'approve']),
    operator: new Set(['read', 'write']),
    analyst: new Set(['read', 'write']),
    auditor: new Set(['read']),
    viewer: new Set(['read'])
  };
  return Boolean(user && permissions[user.role]?.has(action));
}

export function validateScopeEntry(type, value) {
  const clean = String(value ?? '').trim();
  if (!clean || clean.length > 253 || /[\s\u0000-\u001f]/.test(clean)) return false;
  if (type === 'url') {
    try {
      const url = new URL(clean);
      return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password;
    } catch { return false; }
  }
  if (type === 'repository') return /^(https:\/\/|ssh:\/\/|git@)[^\s]+$/i.test(clean);
  if (type === 'ip') return /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(clean) || clean.includes(':');
  if (type === 'cidr') return /^([\da-f:.]+)\/(\d{1,3})$/i.test(clean);
  if (type === 'domain') return /^(?=.{1,253}$)(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,63}$/i.test(clean);
  return false;
}

export function isEngagementAuthorized(engagement, now = new Date()) {
  return engagement?.authorization_status === 'approved' &&
    (!engagement.authorization_expires_at || Date.parse(engagement.authorization_expires_at) > now.getTime());
}
