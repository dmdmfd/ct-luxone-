'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const shop = require('../shop-products');

test('CTEscape escapes HTML-significant characters', () => {
  assert.equal(shop.CTEscape('<script>&"\''), '&lt;script&gt;&amp;&quot;&#039;');
});

test('CTEscape coerces null/undefined to empty string', () => {
  assert.equal(shop.CTEscape(null), '');
  assert.equal(shop.CTEscape(undefined), '');
  assert.equal(shop.CTEscape(42), '42');
});

test('categoryLabel maps known categories', () => {
  assert.equal(shop.categoryLabel('bespoke'), 'CT Bespoke');
  assert.equal(shop.categoryLabel('femme'), 'CT Femme');
  assert.equal(shop.categoryLabel('corporate'), 'CT Corporate');
  assert.equal(shop.categoryLabel('accessories'), 'Accessories');
});

test('categoryLabel passes through unknown categories', () => {
  assert.equal(shop.categoryLabel('mystery'), 'mystery');
});

test('shouldShowProduct hides clerical/school/uniform items', () => {
  assert.equal(shop.shouldShowProduct({ name: 'School Uniform', category: 'x' }), false);
  assert.equal(shop.shouldShowProduct({ name: 'Clerical Robe', category: 'x' }), false);
  assert.equal(shop.shouldShowProduct({ category: 'uniform' }), false);
  assert.equal(shop.shouldShowProduct({ image: 'PICS_SITE/UNIFORM.png' }), false);
});

test('shouldShowProduct shows regular products', () => {
  assert.equal(shop.shouldShowProduct({ name: 'Classic Suit', category: 'bespoke', image: 'SUIT.jpeg' }), true);
});

test('shouldShowProduct tolerates missing fields', () => {
  assert.equal(shop.shouldShowProduct({}), true);
});
