let currentUser = null;
let products = [];
let editingProductId = null;

const grid = document.getElementById('productsGrid');
const modal = document.getElementById('productModal');
const productForm = document.getElementById('productForm');
const imagePreview = document.getElementById('imagePreview');

function canWriteProducts() {
  return currentUser?.permissions.includes('products:write');
}

async function loadProducts() {
  const payload = await CTAdmin.api('/api/products');
  products = payload.products;
  renderProducts(document.getElementById('productSearch').value || '');
}

function renderProducts(filter = '') {
  const term = filter.toLowerCase();
  const filtered = products.filter(product =>
    product.name.toLowerCase().includes(term) ||
    product.category.toLowerCase().includes(term)
  );
  grid.innerHTML = filtered.length ? '' : '<p class="text-center">No products found.</p>';
  filtered.forEach(product => {
    const card = document.createElement('div');
    card.className = 'admin-product-card';
    card.innerHTML = `
      <div class="admin-sidebar-image" style="background-image: url('${CTAdmin.escapeHtml(productImageSrc(product.image))}');"></div>
      <h3>${CTAdmin.escapeHtml(product.name)}</h3>
      <p>${CTAdmin.escapeHtml(product.description || '').slice(0, 120)}</p>
      <div class="admin-product-meta">
        <span>${CTAdmin.escapeHtml(product.category)}</span>
      </div>
      <div class="admin-product-meta">
        <span>${CTAdmin.escapeHtml(product.status)}</span>
        <span>${product.featured ? 'Featured' : ''}</span>
      </div>
      <div class="admin-product-actions">
        <button type="button" class="admin-action-btn view" data-id="${product.id}">
          <i class="fa-solid fa-eye"></i> View
        </button>
        ${canWriteProducts() ? `
          <button type="button" class="admin-action-btn edit" data-id="${product.id}">
            <i class="fa-solid fa-pen-to-square"></i> Edit
          </button>
          <button type="button" class="admin-action-btn delete" data-id="${product.id}">
            <i class="fa-solid fa-trash"></i> Delete
          </button>
        ` : ''}
      </div>
    `;
    grid.appendChild(card);
  });
}

function openModal(product = null) {
  editingProductId = product?.id || null;
  document.getElementById('modalTitle').textContent = product ? 'Edit Product' : 'Add New Product';
  productForm.reset();
  document.getElementById('productName').value = product?.name || '';
  document.getElementById('productCategory').value = product?.category || '';
  document.getElementById('productDescription').value = product?.description || '';
  document.getElementById('productStatus').value = product?.status || 'active';
  document.getElementById('productFeatured').checked = Boolean(product?.featured);
  imagePreview.innerHTML = product?.image
    ? `<img src="${CTAdmin.escapeHtml(productImageSrc(product.image))}" alt="Product preview">`
    : '<i class="fa-solid fa-image"></i> No image selected';
  modal.style.display = 'block';
}

function productImageSrc(image) {
  if (!image) return '';
  if (/^(data:|https?:|\/)/.test(image)) return image;
  return `../${image}`;
}

function closeModal() {
  modal.style.display = 'none';
}

productForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const formData = new FormData(productForm);
  formData.set('featured', String(document.getElementById('productFeatured').checked));
  const image = document.getElementById('productImage');
  if (!image.files.length) formData.delete('image');

  try {
    const path = editingProductId ? `/api/products/${editingProductId}` : '/api/products';
    await CTAdmin.api(path, {
      method: editingProductId ? 'PUT' : 'POST',
      body: formData
    });
    closeModal();
    await loadProducts();
    CTAdmin.showAlert(editingProductId ? 'Product updated successfully.' : 'Product added successfully.');
  } catch (error) {
    CTAdmin.showAlert(error.message, 'error');
  }
});

document.getElementById('productImage').addEventListener('change', (event) => {
  const file = event.target.files[0];
  if (!file) return;
  imagePreview.innerHTML = `<img src="${URL.createObjectURL(file)}" alt="Product preview">`;
});

grid.addEventListener('click', async (event) => {
  const button = event.target.closest('button');
  if (!button) return;
  const product = products.find(item => item.id === button.dataset.id);
  if (!product) return;
  if (button.classList.contains('view')) {
    alert(`${product.name}\n${product.category}\n${product.description}`);
  }
  if (button.classList.contains('edit')) openModal(product);
  if (button.classList.contains('delete') && confirm(`Delete ${product.name}?`)) {
    try {
      await CTAdmin.api(`/api/products/${product.id}`, { method: 'DELETE' });
      await loadProducts();
      CTAdmin.showAlert('Product deleted successfully.');
    } catch (error) {
      CTAdmin.showAlert(error.message, 'error');
    }
  }
});

document.getElementById('searchBtn').addEventListener('click', () => {
  renderProducts(document.getElementById('productSearch').value);
});
document.getElementById('resetBtn').addEventListener('click', () => {
  document.getElementById('productSearch').value = '';
  renderProducts('');
});
document.getElementById('cancelModal').addEventListener('click', closeModal);
modal.querySelector('.admin-close').addEventListener('click', closeModal);
window.addEventListener('click', event => {
  if (event.target === modal) closeModal();
});

(async () => {
  currentUser = await CTAdmin.requireAuth('products:read');
  if (!currentUser) return;
  CTAdmin.populateSidebar(currentUser.role, 'products.html');
  document.getElementById('addProductBtn').hidden = !canWriteProducts();
  document.getElementById('addProductBtn').addEventListener('click', () => openModal());
  await loadProducts();
})().catch(error => CTAdmin.showAlert(error.message, 'error'));
