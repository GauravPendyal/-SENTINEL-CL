// Centralized API client, XSS escaping, and session token helpers for SENTINEL-CL.

window.SentinelAPI = (function () {
    const TOKEN_KEY = 'sentinel_access_token';
    const USER_KEY = 'sentinel_user_profile';

    function esc(val) {
        return String(val ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function getToken() {
        return sessionStorage.getItem(TOKEN_KEY) || '';
    }

    function getUser() {
        try {
            const raw = sessionStorage.getItem(USER_KEY);
            return raw ? JSON.parse(raw) : null;
        } catch {
            return null;
        }
    }

    function setSession(token, user) {
        sessionStorage.setItem(TOKEN_KEY, token);
        sessionStorage.setItem(USER_KEY, JSON.stringify(user));
    }

    function clearSession() {
        sessionStorage.removeItem(TOKEN_KEY);
        sessionStorage.removeItem(USER_KEY);
    }

    async function request(path, options = {}) {
        const headers = new Headers(options.headers || {});
        const token = getToken();
        if (token) {
            headers.set('Authorization', 'Bearer ' + token);
        }
        if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type')) {
            headers.set('Content-Type', 'application/json');
        }

        const resp = await fetch(path, { ...options, headers });
        if (resp.status === 401) {
            if (typeof window.openAuthModal === 'function') {
                window.openAuthModal();
            }
            const errBody = await resp.json().catch(() => ({}));
            throw new Error(errBody.detail || 'Authentication required');
        }
        if (!resp.ok) {
            const errBody = await resp.json().catch(() => ({}));
            throw new Error(errBody.detail || `HTTP ${resp.status}`);
        }
        const ct = resp.headers.get('content-type') || '';
        if (ct.includes('application/json')) {
            return resp.json();
        }
        return resp;
    }

    function fmtBytes(b) {
        const n = Number(b || 0);
        if (n < 1024) return n + ' B';
        if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
        return (n / 1048576).toFixed(2) + ' MB';
    }

    function verdictBadge(verdict) {
        if (verdict === 'Malware Detected') return 'red';
        if (verdict === 'Suspicious File') return 'amber';
        if (verdict === 'File is Clean') return 'green';
        return 'purple';
    }

    return { esc, getToken, getUser, setSession, clearSession, request, fmtBytes, verdictBadge };
})();
