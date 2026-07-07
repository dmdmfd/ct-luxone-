if (typeof document !== 'undefined') (async () => {
  const grid = document.querySelector('.shop-grid');
  if (!grid || !window.fetch) return;
  try {
    const response = await fetch('/api/products');
    if (!response.ok) return;
    const { products } = await response.json();
    const visibleProducts = products.filter(shouldShowProduct);
    if (!Array.isArray(visibleProducts) || !visibleProducts.length) return;
    grid.innerHTML = visibleProducts.map((product, index) => `
      <article class="product-card visible stagger-${(index % 4) + 1}" data-category="${CTEscape(product.category)}">
        <div class="product-image-wrap">
          <div class="product-image" style="background-image: url('${CTEscape(product.image)}');"></div>
        </div>
        <div class="product-info">
          <div>
            <h3>${CTEscape(product.name)}</h3>
            <p>${categoryLabel(product.category)}</p>
          </div>
        </div>
      </article>
    `).join('');
    bindShopFilters();
  } catch (error) {
    /* Static products remain available when the API is not running. */
  }
})();

function CTEscape(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#039;'
  })[char]);
}

function categoryLabel(category) {
  return {
    bespoke: 'CT Bespoke',
    femme: 'CT Femme',
    corporate: 'CT Corporate',
    accessories: 'Accessories'
  }[category] || category;
}

function shouldShowProduct(product) {
  const searchable = `${product.name || ''} ${product.category || ''} ${product.image || ''}`.toLowerCase();
  return !searchable.includes('clerical') &&
    !searchable.includes('school') &&
    !searchable.includes('uniform');
}

function bindShopFilters() {
  const buttons = document.querySelectorAll('[data-filter]');
  const items = document.querySelectorAll('[data-category]');

  buttons.forEach((button) => {
    button.addEventListener('click', () => {
      const filter = button.dataset.filter;

      buttons.forEach((item) => {
        item.classList.remove('active');
        item.setAttribute('aria-pressed', 'false');
      });

      button.classList.add('active');
      button.setAttribute('aria-pressed', 'true');

      items.forEach((item) => {
        item.hidden = filter !== 'all' && item.dataset.category !== filter;
      });
    });
  });
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { CTEscape, categoryLabel, shouldShowProduct, bindShopFilters };
}
