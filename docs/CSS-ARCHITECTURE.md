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

## Phase 3 (2026-12-27): single-feature rules moved to modules

943 selectors (844 rules removed from globals, 12 split rules) whose
classes were provably used by exactly one feature moved from the three
global files into that feature's CSS Module(s), renamed to camelCase
module classes; shared classes inside moved selectors are referenced
via `:global(...)`. Global source CSS: 140.6 KB → 63.3 KB. Initial
dist CSS: 144,608 B → 95,947 B raw (26,378 → 18,549 B gzip); the
moved rules for lazy features now load with their lazy chunks
(organizations, projects, notifications, payments, workforce schedule,
cases, needs, parts of surveys).

What stayed global and why:

- Shared/base/component classes (`.panel`, `.primary`, `.badge`,
  `.field`, sidebar/layout, `fl-*` primitives incl. the dynamic
  `fl-button-${variant}` set) — Phase 4 territory.
- `.area-selector` / `.geo-picker`: eager shared geography components
  rendered inside other features; the cross-feature override rules
  (`.ngo-area-builder .area-selector`, `.preferred-areas .geo-picker`)
  moved with the feature side via `:global`.
- Status/state values applied dynamically (`badge.under_review`,
  `badge.canceled`, `priority-urgent`, `status-*`): not feature
  classes.
- Eager-feature rules (auth, task center, volunteers profile,
  geography manager, organization logo, survey sync) moved to modules
  for organization but remain in the initial bundle because their
  components are statically imported. That eager remainder (~24.6 KB
  source) plus shared globals (~63.3 KB) is why initial CSS is
  ~96 KB rather than the ~85 KB estimate: reaching it needs
  lazy-loading those eager components or Phase 4 shared-class work,
  not more CSS moves.

Cascade: modules are unlayered and beat layered globals, so every
moved selector was checked against remaining global rules that could
match the same real JSX elements. Real conflicts were resolved by
moving the whole chain (e.g. `:hover` rules) or dropping declarations
that were already dead (`.choice-item input` min-height/accent-color,
overridden by `input[type=checkbox]`; `.ngo-review-workspace td/th`
padding, overridden by `.fl-data-table`). Declaration accounting:
5,426 selector-declarations before, 5,422 after, 0 added. Auth
screenshots desktop/mobile identical; computed-style spot checks on
moved lazy classes identical. Logged-in workspaces are not
screenshot-covered.
