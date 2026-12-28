# CSS visual check

Repeatable screenshot check for global CSS changes, added in CSS Phase 0
(2026-12-27) after the CSS audit found no visual regression net.

## Method

```bash
# 1. Baseline (before the CSS change)
npm run build
npx vite preview --host 127.0.0.1 --port 4173 &
node scripts/visual-check-css.mjs /tmp/css-shots-before

# 2. Make the CSS change, rebuild, restart preview, capture again
node scripts/visual-check-css.mjs /tmp/css-shots-after

# 3. Compare (exit 1 if any screenshot differs)
node scripts/visual-check-css.mjs --compare /tmp/css-shots-before /tmp/css-shots-after
```

The script captures the unauthenticated landing/auth screen at desktop
(1440×900) and mobile (390×844) widths and prints the computed
`--fl-space-5` token value. A dummy `VITE_SUPABASE_URL` /
`VITE_SUPABASE_ANON_KEY` is enough for the build; no real session is used.

## Limits

- Logged-in workspaces are **not** covered: they need a real authenticated
  session, which this check deliberately does not use. Spacing changes in
  authenticated workspaces (for example the `--fl-space-5:20px` token fix,
  which restores padding/gap in 11 CSS Modules) must be eyeballed after
  deploy or with a synthetic session.
- Comparison is exact PNG hash equality. Any intentional visual change
  will report `DIFFERS`; inspect the two images before accepting it.

## Phase 0+1 record (2026-12-27)

- Baseline captured at remote main `9ab3dbd`; computed `--fl-space-5`
  was empty, confirming the undefined-token bug.
- After Phase 0+1 the landing/auth screenshots are expected to be
  identical (the token is only consumed by authenticated workspace
  modules, and the deleted classes were unused), while the computed
  `--fl-space-5` reports `20px`.
