'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const home = require('../home-products');

test('HomeEscape escapes HTML-significant characters', () => {
  assert.equal(home.HomeEscape('<b>&"\''), '&lt;b&gt;&amp;&quot;&#039;');
  assert.equal(home.HomeEscape(null), '');
  assert.equal(home.HomeEscape(undefined), '');
});

test('HomeCategoryLabel maps known categories and passes through others', () => {
  assert.equal(home.HomeCategoryLabel('bespoke'), 'CT Bespoke');
  assert.equal(home.HomeCategoryLabel('femme'), 'CT Femme');
  assert.equal(home.HomeCategoryLabel('mystery'), 'mystery');
});
