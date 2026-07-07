if (typeof document !== 'undefined') (async () => {
  const section = document.querySelector('[data-featured-products]');
  const grid = document.getElementById('featuredProducts');
  if (!section || !grid || !window.fetch) return;
  try {
    const response = await fetch('/api/products');
    if (!response.ok) return;
    const { products } = await response.json();
    const featured = (Array.isArray(products) ? products : [])
      .filter((product) => product.featured && product.status === 'active');
    if (!featured.length) return;
    grid.innerHTML = featured.slice(0, 8).map((product, index) => `
      <article class="product-card reveal visible stagger-${(index % 4) + 1}">
        <div class="product-image-wrap">
          <div class="product-image" style="background-image: url('${HomeEscape(product.image)}');"></div>
        </div>
        <div class="product-info">
          <div>
            <h3>${HomeEscape(product.name)}</h3>
            <p>${HomeCategoryLabel(product.category)}</p>
          </div>
        </div>
      </article>
    `).join('');
    section.hidden = false;
  } catch (error) {
    /* Leave the static homepage content in place when the API is unavailable. */
  }
})();

function HomeEscape(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#039;'
  })[char]);
}

function HomeCategoryLabel(category) {
  return {
    bespoke: 'CT Bespoke',
    femme: 'CT Femme',
    corporate: 'CT Corporate',
    accessories: 'Accessories'
  }[category] || category;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { HomeEscape, HomeCategoryLabel };
}
