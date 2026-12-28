(() => {
  'use strict';

  const SESSION_KEY = 'vg_admin_session_v1';

  function getApiBase() {
    const cfg = window.API_CONFIG || {};
    const raw = String(cfg.baseUrl || '').trim().replace(/\/+$/, '');
    if (!raw || raw.includes('REPLACE_WITH_')) return '';
    try {
      const parsed = new URL(raw);
      const isLocalHttp =
        parsed.protocol === 'http:' &&
        ['localhost', '127.0.0.1'].includes(parsed.hostname.toLowerCase());
      if (parsed.protocol !== 'https:' && !isLocalHttp) return '';
      if (parsed.username || parsed.password) return '';
      return raw;
    } catch {
      return '';
    }
  }

  function readSession() {
    try {
      const raw = window.sessionStorage.getItem(SESSION_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed.token !== 'string') return null;
      if (parsed.expires_at && Date.parse(parsed.expires_at) <= Date.now()) {
        clearSession();
        return null;
      }
      return parsed;
    } catch {
      return null;
    }
  }

  function writeSession(data) {
    try {
      window.sessionStorage.setItem(
        SESSION_KEY,
        JSON.stringify({
          token: data.token,
          expires_at: data.expires_at,
          user: data.user,
        }),
      );
    } catch {
      // sessionStorage may be disabled in strict private modes.
    }
  }

  function clearSession() {
    try {
      window.sessionStorage.removeItem(SESSION_KEY);
    } catch {
      // ignore storage errors
    }
  }

  async function requestJson(path, { method = 'GET', body, auth = false } = {}) {
    const base = getApiBase();
    if (!base) {
      const err = new Error('Portfolio API is not configured.');
      err.code = 'NOT_CONFIGURED';
      throw err;
    }
    const headers = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (auth) {
      const session = readSession();
      if (!session?.token) {
        const err = new Error('Authentication required.');
        err.status = 401;
        throw err;
      }
      headers.Authorization = `Bearer ${session.token}`;
    }

    const response = await fetch(`${base}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      credentials: 'omit',
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const err = new Error(data?.error || `Request failed (${response.status}).`);
      err.status = response.status;
      if (response.status === 401 && auth) clearSession();
      throw err;
    }
    return data;
  }

  window.PortfolioAPI = {
    isConfigured() {
      return Boolean(getApiBase());
    },

    getBaseUrl: getApiBase,
    getSession: readSession,
    clearSession,

    async getPortfolio() {
      return requestJson('/api/portfolio');
    },

    async getProject(id) {
      const data = await requestJson(`/api/projects/${encodeURIComponent(id)}`);
      return data.project || null;
    },

    async login(email, password) {
      const data = await requestJson('/api/auth/login', {
        method: 'POST',
        body: { email, password },
      });
      writeSession(data);
      return data;
    },

    async me() {
      const data = await requestJson('/api/auth/me', { auth: true });
      return data;
    },

    async logout() {
      try {
        await requestJson('/api/auth/logout', { method: 'POST', auth: true });
      } catch {
        // Always clear local session state even if network logout fails.
      } finally {
        clearSession();
      }
    },

    async listAdminProjects() {
      const data = await requestJson('/api/admin/projects', { auth: true });
      return data.projects || [];
    },

    async createProject(payload) {
      const data = await requestJson('/api/admin/projects', {
        method: 'POST',
        body: payload,
        auth: true,
      });
      return data.project;
    },

    async updateProject(id, payload) {
      const data = await requestJson(`/api/admin/projects/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: payload,
        auth: true,
      });
      return data.project;
    },

    async deleteProject(id) {
      return requestJson(`/api/admin/projects/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        auth: true,
      });
    },

    async getAdminSettings() {
      const data = await requestJson('/api/admin/settings', { auth: true });
      return data.settings || {};
    },

    async saveAdminSettings(content) {
      const data = await requestJson('/api/admin/settings', {
        method: 'PUT',
        body: content,
        auth: true,
      });
      return data.settings;
    },

    async uploadMedia(file, contentType) {
      const slot = await requestJson('/api/admin/media/upload-url', {
        method: 'POST',
        body: { content_type: contentType, size: file.size },
        auth: true,
      });

      const uploadResponse = await fetch(slot.upload_url, {
        method: 'PUT',
        headers: slot.headers || { 'Content-Type': contentType },
        body: file,
        credentials: 'omit',
      });

      if (!uploadResponse.ok) {
        const errData = await uploadResponse.json().catch(() => ({}));
        throw new Error(errData?.error || 'Media upload failed. Check storage CORS and upload limits.');
      }

      if (slot.requires_confirm) {
        const confirmed = await requestJson('/api/admin/media/confirm', {
          method: 'POST',
          body: { key: slot.key },
          auth: true,
        });
        return { url: confirmed.url, key: confirmed.key, isImage: Boolean(confirmed.is_image) };
      }

      const uploaded = await uploadResponse.json().catch(() => ({}));
      return {
        url: uploaded.url || slot.public_url,
        key: uploaded.key || slot.key,
        isImage: Boolean(uploaded.is_image ?? slot.is_image),
      };
    },
  };
})();
