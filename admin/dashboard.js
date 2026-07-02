(async () => {
  const user = await CTAdmin.requireAuth();
  if (!user) return;
  CTAdmin.populateSidebar(user.role, 'dashboard.html');
  document.getElementById('adminUsername').textContent = `${user.fullName} (${user.roleLabel})`;

  const productsPayload = await CTAdmin.api('/api/products');
  const activeProducts = productsPayload.products.filter(product => product.status === 'active').length;
  const draftProducts = productsPayload.products.filter(product => product.status === 'draft').length;

  document.getElementById('mainContent').innerHTML = `
    <div class="admin-stats">
      <div class="admin-stat-card"><h3>${productsPayload.products.length}</h3><p>Total Products</p></div>
      <div class="admin-stat-card"><h3>${activeProducts}</h3><p>Active Products</p></div>
      <div class="admin-stat-card"><h3>${draftProducts}</h3><p>Draft Products</p></div>
      <div class="admin-stat-card"><h3>${user.roleLabel}</h3><p>Your Role</p></div>
    </div>
    <div class="admin-widget">
      <h3><i class="fa-solid fa-shield-halved"></i> Access Level</h3>
      <p>${user.permissions.includes('products:write')
        ? 'You can add, edit, delete, and upload product images.'
        : 'You can view product information. Catalog changes are restricted for your role.'}</p>
    </div>
  `;
})().catch(error => CTAdmin.showAlert(error.message, 'error'));
