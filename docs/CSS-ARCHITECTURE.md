# CSS architecture (Phase 2, 2026-12-27)

## Layers

Declared once in `src/styles/tokens.css`, the first stylesheet loaded
(`src/main.tsx`):

```css
@layer tokens, globals;
```

- **tokens** — `src/styles/tokens.css` only: every design token,
  defined once on `:root`.
- **globals** — `src/style.css`, `src/styles/design-system.css`,
  `src/styles/fieldlance-2420.css`, in that import order, each wrapped
  in `@layer globals`. They share one layer on purpose: their internal
  order and specificity decide overrides exactly as before layers
  existed. Splitting them into separate layers would change winners
  (a later layer beats higher specificity in an earlier layer).
- **Unlayered** — CSS Modules, `canonical.css`, MapLibre CSS. Unlayered
  styles beat layered styles, matching the pre-layer behavior where
  modules loaded after globals. Do not wrap modules in a layer without
  re-proving cascade outcomes.

## Tokens

- Canonical: `--fl-*`. New CSS must use these.
- Legacy aliases `--fieldlance-*` and `--poem-*` remain defined in
  `tokens.css` for existing references. Do not add new uses; migrate
  opportunistically when touching a file.
- Token values change only in `tokens.css`. Defining a token anywhere
  else is a defect (the `--fl-space-5` bug came from a token used in
  11 modules and defined nowhere).

## Where new CSS goes

- Feature styles: the feature's CSS Module, lazy-loaded with it.
- Globals: only reset/base and primitives shared by ≥2 features.
- Single-feature rules still sitting in globals migrate out in
  Phase 3, feature by feature.

## Verifying no visual change

`scripts/visual-check-css.mjs` (see `docs/CSS-VISUAL-CHECK.md`) —
capture before/after, compare screenshots, spot-check computed token
values. Logged-in workspaces are not screenshot-covered.
