const CTAdmin = (() => {
  const menus = {
    admin: [
      ['fa-tachometer-alt', 'Dashboard', 'dashboard.html'],
      ['fa-box-open', 'Products', 'products.html'],
      ['fa-users', 'Users', 'users.html']
    ],
    catalog_manager: [
      ['fa-tachometer-alt', 'Dashboard', 'dashboard.html'],
      ['fa-box-open', 'Products', 'products.html']
    ],
    teller: [
      ['fa-tachometer-alt', 'Dashboard', 'dashboard.html'],
      ['fa-box-open', 'Products', 'products.html']
    ]
  };

  async function api(path, options = {}) {
    const response = await fetch(path, {
      credentials: 'same-origin',
      headers: options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' },
      ...options
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(payload.error || 'Request failed.');
    return payload;
  }

  async function requireAuth(permission) {
    const { user } = await api('/api/session');
    if (!user) {
      window.location.href = 'login.html';
      return null;
    }
    if (user.mustChangeCredentials) {
      window.location.href = 'login.html?force_change=1';
      return null;
    }
    if (permission && !user.permissions.includes(permission)) {
      window.location.href = 'dashboard.html';
      return null;
    }
    return user;
  }

  function populateSidebar(role, activePage) {
    const menu = document.getElementById('adminMenu');
    if (!menu) return;
    menu.innerHTML = '';
    (menus[role] || menus.teller).forEach(([icon, label, href]) => {
      const li = document.createElement('li');
      const a = document.createElement('a');
      a.href = href;
      a.className = href === activePage ? 'active' : '';
      a.innerHTML = `<i class="fa-solid ${icon}"></i> <span>${label}</span>`;
      li.appendChild(a);
      menu.appendChild(li);
    });

    const logoutLi = document.createElement('li');
    const logout = document.createElement('a');
    logout.href = '#';
    logout.innerHTML = '<i class="fa-solid fa-right-from-bracket"></i> <span>Logout</span>';
    logout.addEventListener('click', async (event) => {
      event.preventDefault();
      await api('/api/logout', { method: 'POST', body: JSON.stringify({}) });
      window.location.href = 'login.html';
    });
    logoutLi.appendChild(logout);
    menu.appendChild(logoutLi);
  }

  function showAlert(message, type = 'success', containerId = 'alertContainer') {
    const container = document.getElementById(containerId);
    if (!container) {
      const log = type === 'error' ? console.error : console.warn;
      log(`[CTAdmin] ${message}`);
      return;
    }
    container.innerHTML = `<div class="alert alert-${type}">${escapeHtml(message)}</div>`;
    setTimeout(() => {
      container.innerHTML = '';
    }, 5000);
  }

  function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, (char) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#039;'
    })[char]);
  }

  return { api, requireAuth, populateSidebar, showAlert, escapeHtml };
})();
