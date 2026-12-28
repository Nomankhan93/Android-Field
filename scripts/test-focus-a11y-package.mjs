// Focus/accessibility package: modal trap wrap, nested Escape, ActionDialog
// double-submit guard, ActionMenu close, Tabs arrows, Field describedby.
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, rmSync, mkdirSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { pathToFileURL } from 'node:url';
import ts from 'typescript';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

const read = (path) => readFileSync(path, 'utf8');
const pkg = JSON.parse(read('package.json'));
let passed = 0;
const ok = async (name, fn) => { await fn(); passed += 1; console.log(`PASS ${name}`); };

await ok('focus-a11y package test is registered', () => {
  assert.equal(pkg.scripts['test:focus-a11y-package'],
    'node --experimental-strip-types scripts/test-focus-a11y-package.mjs');
  assert.ok(pkg.scripts.test.includes('test:focus-a11y-package'));
});

// --- trapFocus against a minimal fake DOM (order = document order) ---
const { trapFocus, focusableWithin } = await import('../src/components/system/focusManagement.ts');
let order = 0;
function fakeElement({ tabindex = null, disabled = false, inert = false } = {}) {
  const el = {
    order: order++, tabindex, focused: false,
    getClientRects: () => [{}],
    matches: (sel) => sel === ':disabled' ? disabled
      : sel === '[tabindex^="-"]' ? (tabindex !== null && tabindex < 0) : false,
    closest: (sel) => sel === '[inert]' && inert ? el : null,
    focus() { el.focused = true; globalThis.document.activeElement = el; },
    compareDocumentPosition(other) {
      return other.order > el.order ? 4 : other.order < el.order ? 2 : 0;
    },
  };
  return el;
}
function fakeContainer(items) {
  const container = fakeElement({ tabindex: -1 });
  container.querySelectorAll = () => items;
  container.contains = (el) => el === container || items.includes(el);
  return container;
}
globalThis.Node = { DOCUMENT_POSITION_PRECEDING: 2, DOCUMENT_POSITION_FOLLOWING: 4 };
globalThis.getComputedStyle = () => ({ visibility: 'visible' });
globalThis.document = { activeElement: null };
const tab = (shiftKey = false) => {
  const event = { key: 'Tab', shiftKey, prevented: false, preventDefault() { event.prevented = true; } };
  return event;
};

await ok('trap wraps from container, last, first and outside focus', () => {
  const first = fakeElement(), middle = fakeElement(), last = fakeElement();
  const container = fakeContainer([first, middle, last]);

  globalThis.document.activeElement = container;
  let event = tab(); trapFocus(event, container);
  assert.equal(event.prevented, true); assert.equal(first.focused, true);

  first.focused = false; last.focused = false;
  globalThis.document.activeElement = container;
  event = tab(true); trapFocus(event, container);
  assert.equal(event.prevented, true); assert.equal(last.focused, true);

  globalThis.document.activeElement = last;
  event = tab(); trapFocus(event, container);
  assert.equal(event.prevented, true); assert.equal(first.focused, true);

  globalThis.document.activeElement = first;
  event = tab(true); trapFocus(event, container);
  assert.equal(event.prevented, true); assert.equal(last.focused, true);

  const outside = fakeElement();
  globalThis.document.activeElement = outside;
  event = tab(); trapFocus(event, container);
  assert.equal(event.prevented, true); assert.equal(first.focused, true);
});

await ok('trap leaves browser move alone when a stop remains inside', () => {
  const heading = fakeElement({ tabindex: -1 });
  const first = fakeElement(), middle = fakeElement(), last = fakeElement();
  const container = fakeContainer([heading, first, middle, last]);
  container.contains = (el) => [container, heading, first, middle, last].includes(el);

  globalThis.document.activeElement = first;
  let event = tab(); trapFocus(event, container);
  assert.equal(event.prevented, false);

  globalThis.document.activeElement = heading;
  event = tab(); trapFocus(event, container);
  assert.equal(event.prevented, false, 'heading Tab moves to first stop inside');

  globalThis.document.activeElement = heading;
  event = tab(true); trapFocus(event, container);
  assert.equal(event.prevented, true); assert.equal(last.focused, true);
});

await ok('focusableWithin excludes disabled and inert, trap excludes negative tabindex', () => {
  const enabled = fakeElement(), disabled = fakeElement({ disabled: true, tabindex: 0 });
  const inert = fakeElement({ inert: true }), negative = fakeElement({ tabindex: -1 });
  const container = fakeContainer([enabled, disabled, inert, negative]);
  assert.deepEqual(focusableWithin(container), [enabled, negative]);
  globalThis.document.activeElement = container;
  const event = tab(true); trapFocus(event, container);
  assert.equal(enabled.focused, true); assert.equal(negative.focused, false);
});

await ok('empty trap keeps focus on the container', () => {
  const container = fakeContainer([]);
  const event = tab(); trapFocus(event, container);
  assert.equal(event.prevented, true); assert.equal(container.focused, true);
});

// --- source contracts for hook/dialog/menu/tabs ---
const overlay = read('src/components/system/useOverlayFocus.ts');
const actionDialog = read('src/components/ui/ActionDialog.tsx');
const fieldLanceUi = read('src/components/ui/FieldLanceUI.tsx');

await ok('nested overlay Escape stops propagation and respects defaultPrevented', () => {
  assert.match(overlay, /event\.stopPropagation\(\)/);
  assert.match(overlay, /if \(event\.defaultPrevented\) return;/);
  assert.match(overlay, /cancelAnimationFrame\(frame\)/);
  assert.match(overlay, /opener\?\.focus\?\.\(\)/);
  assert.match(overlay, /event\.target !== event\.currentTarget/);
});

await ok('ActionDialog double-submit guard blocks before disabled renders', () => {
  assert.match(actionDialog, /if \(submissionRef\.current\) return;/);
  assert.match(actionDialog, /const submission = \(submissionRef\.current = \{\}\);/);
  assert.match(actionDialog, /disabled=\{working \|\| !valid\}/);
  assert.match(actionDialog, /if \(!working\) onCancel\(\)/);
  assert.match(actionDialog, /readOnly=\{working\}/);
  assert.match(actionDialog, /aria-busy=\{working \|\| undefined\}/);
});

await ok('ActionMenu closes on outside pointerdown and Escape with focus return', () => {
  const menu = fieldLanceUi.slice(fieldLanceUi.indexOf('export function ActionMenu'),
    fieldLanceUi.indexOf('export function Field'));
  assert.match(menu, /pointerdown/);
  assert.match(menu, /Escape/);
  assert.match(menu, /\.focus\(\)/);
});

await ok('Tabs roving tabindex with arrow/Home/End keys', () => {
  const tabs = fieldLanceUi.slice(fieldLanceUi.indexOf('export function Tabs'),
    fieldLanceUi.indexOf('export function SectionNav'));
  assert.match(tabs, /ArrowLeft/); assert.match(tabs, /ArrowRight/);
  assert.match(tabs, /Home/); assert.match(tabs, /End/);
  assert.match(tabs, /tabIndex=\{item\.id === tabStop \? 0 : -1\}/);
  assert.match(tabs, /role="tab"/); assert.match(tabs, /aria-selected/);
});

// --- rendered Field/Pager/Tabs markup ---
const dir = mkdtempSync(resolve('.focus-a11y-test-'));
try {
  const compile = (source) => ts.transpileModule(source, {
    compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const emit = (rel, source) => {
    const target = resolve(dir, rel);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, compile(source));
  };
  emit('system/focusManagement.mjs', read('src/components/system/focusManagement.ts'));
  emit('system/useOverlayFocus.mjs',
    read('src/components/system/useOverlayFocus.ts').replace('./focusManagement', './focusManagement.mjs'));
  emit('ui/ActionDialog.mjs',
    read('src/components/ui/ActionDialog.tsx').replace('../system/useOverlayFocus', '../system/useOverlayFocus.mjs'));
  emit('ui/FieldLanceUI.mjs', read('src/components/ui/FieldLanceUI.tsx')
    .replace('../system/useOverlayFocus', '../system/useOverlayFocus.mjs')
    .replace('./ActionDialog', './ActionDialog.mjs'));
  emit('ui/Pager.mjs', read('src/components/ui/Pager.tsx'));
  const ui = await import(pathToFileURL(resolve(dir, 'ui/FieldLanceUI.mjs')));
  const { Pager } = await import(pathToFileURL(resolve(dir, 'ui/Pager.mjs')));

  await ok('Field hint/error wired via aria-describedby, label via aria-labelledby', () => {
    const html = renderToStaticMarkup(React.createElement(ui.Textarea,
      { label: 'Phone', hint: 'Include country code', error: 'Phone is required', name: 'phone' }));
    const describedBy = html.match(/<textarea[^>]*aria-describedby="([^"]+)"/)?.[1];
    assert.ok(describedBy, html);
    assert.ok(html.includes(`id="${describedBy}"`), html);
    assert.match(html, /aria-invalid="true"/);
    assert.match(html, /aria-labelledby="[^"]+"/);
    assert.match(html, /Phone is required/);
  });

  await ok('Tabs render one tab stop; Pager group label exposed', () => {
    const tabs = renderToStaticMarkup(React.createElement(ui.Tabs, {
      items: [{ id: 'a', label: 'Alpha' }, { id: 'b', label: 'Beta' }],
      activeId: 'a', onChange() {},
    }));
    assert.equal((tabs.match(/tabindex="0"/g) || []).length, 1, tabs);
    assert.equal((tabs.match(/tabindex="-1"/g) || []).length, 1, tabs);
    const pager = renderToStaticMarkup(React.createElement(Pager,
      { page: 1, more: true, busy: false, onChange() {} }));
    assert.match(pager, /role="group"/);
    assert.match(pager, /aria-label="Pagination"/);
    assert.match(pager, /type="button"/);
  });
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} focus/accessibility package scenarios passed.`);
