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

