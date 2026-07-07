let users = [];
let roles = {};
let editingUserId = null;

const userForm = document.getElementById('userForm');
const modal = document.getElementById('userModal');

async function loadUsers() {
  const payload = await CTAdmin.api('/api/users');
  users = payload.users;
  roles = payload.roles;
  renderRoleOptions();
  renderUsers();
}

function renderRoleOptions() {
  const select = document.getElementById('userRole');
  select.innerHTML = Object.entries(roles)
    .map(([value, role]) => `<option value="${value}">${CTAdmin.escapeHtml(role.label)}</option>`)
    .join('');
}

function renderUsers() {
  const tbody = document.getElementById('usersTableBody');
  tbody.innerHTML = '';
  users.forEach(user => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>${CTAdmin.escapeHtml(user.username)}</td>
      <td>${CTAdmin.escapeHtml(user.fullName)}</td>
      <td>${CTAdmin.escapeHtml(user.email)}</td>
      <td><span class="role-badge role-${CTAdmin.escapeHtml(user.role)}">${CTAdmin.escapeHtml(user.roleLabel)}</span></td>
      <td>${user.lastLogin ? new Date(user.lastLogin).toLocaleString() : 'Never'}</td>
      <td>
        <button type="button" class="admin-action-btn edit" data-id="${user.id}">
          <i class="fa-solid fa-pen-to-square"></i> Edit
        </button>
        ${user.username !== 'admin' ? `
          <button type="button" class="admin-action-btn delete" data-id="${user.id}">
            <i class="fa-solid fa-trash"></i> Delete
          </button>
        ` : ''}
      </td>
    `;
    tbody.appendChild(tr);
  });
}

function openModal(user = null) {
  editingUserId = user?.id || null;
  document.getElementById('modalTitle').textContent = user ? 'Edit User' : 'Add User';
  userForm.reset();
  document.getElementById('username').value = user?.username || '';
  document.getElementById('fullName').value = user?.fullName || '';
  document.getElementById('email').value = user?.email || '';
  document.getElementById('userRole').value = user?.role || 'teller';
  document.getElementById('password').required = !user;
  modal.style.display = 'block';
}

function closeModal() {
  modal.style.display = 'none';
}

userForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const payload = {
    username: document.getElementById('username').value.trim(),
    fullName: document.getElementById('fullName').value.trim(),
    email: document.getElementById('email').value.trim(),
    role: document.getElementById('userRole').value,
    password: document.getElementById('password').value
  };
  if (!payload.password) delete payload.password;
  try {
    const path = editingUserId ? `/api/users/${editingUserId}` : '/api/users';
    await CTAdmin.api(path, {
      method: editingUserId ? 'PUT' : 'POST',
      body: JSON.stringify(payload)
    });
    closeModal();
    await loadUsers();
    CTAdmin.showAlert(editingUserId ? 'User updated successfully.' : 'User added successfully.');
  } catch (error) {
    CTAdmin.showAlert(error.message, 'error');
  }
});

document.getElementById('usersTableBody').addEventListener('click', async (event) => {
  const button = event.target.closest('button');
  if (!button) return;
  const user = users.find(item => item.id === button.dataset.id);
  if (!user) return;
  if (button.classList.contains('edit')) openModal(user);
  if (button.classList.contains('delete') && confirm(`Delete ${user.username}?`)) {
    try {
      await CTAdmin.api(`/api/users/${user.id}`, { method: 'DELETE' });
      await loadUsers();
      CTAdmin.showAlert('User deleted successfully.');
    } catch (error) {
      CTAdmin.showAlert(error.message, 'error');
    }
  }
});

document.getElementById('addUserBtn').addEventListener('click', () => openModal());
document.getElementById('cancelModal').addEventListener('click', closeModal);
modal.querySelector('.admin-close').addEventListener('click', closeModal);
window.addEventListener('click', event => {
  if (event.target === modal) closeModal();
});

(async () => {
  const user = await CTAdmin.requireAuth('users:read');
  if (!user) return;
  CTAdmin.populateSidebar(user.role, 'users.html');
  await loadUsers();
})().catch(error => CTAdmin.showAlert(error.message, 'error'));
