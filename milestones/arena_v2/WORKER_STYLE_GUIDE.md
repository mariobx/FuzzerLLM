# Arena v2 Worker Copy and UI Style Guide (`M401` Baseline)

Pass this file as `--context` to every local GPU (`local-coder`) and `coi` worker editing UI components, tooltips, glossary text, or documentation in FuzzerLLM Arena v2.

## 1. UI Writing Rules (Adapted from Mario Marku's `match-my-writing-style`)

1. Zero prose dashes: Never put an em dash, an en dash, a double hyphen (`--`), or a spaced hyphen (` - `) in UI copy, headings, tooltips, empty states, or comments meant for users. Use a comma, period, colon, or parentheses instead.
2. Zero emojis: Never put emoji characters anywhere in buttons, labels, headings, badges, or tooltips. Use Lucide SVG icons (`lucide-react`) instead.
3. Zero cringe or gamer labels: Never write "War Room", "Command Center", "AI Boost", "Boost This Blocker", "Sweaty", "Unleash", "Supercharge", or "Mission Control". Use plain engineering terms: `Overview`, `Queue`, `Coverage`, `Crashes`, `Corpus`, `Seed Synthesis`, `Compare`, `Nodes`, `Logs`.
4. Zero AI hype vocabulary: Never write `delve`, `tapestry`, `leverage`, `utilize`, `robust`, `seamless`, `pivotal`, `crucial`, `vital`, `landscape`, `ecosystem`, `realm`, `multifaceted`, `intricate`, `nuanced`, `foster`, `cultivate`, `bolster`, `underscore`, `showcase`, `streamline`, `embark`, `journey`, `testament`, `meticulous`, `moreover`, `furthermore`, or `additionally`. Use direct verbs (`use`, `run`, `show`, `check`, `build`, `compare`, `speed up`).
5. Plain cause and effect tooltips: Every tooltip answers two short things in 1 to 2 sentences: what this metric or control represents, and what threshold or action matters.

## 2. Anti Slop Visual Rules (Pure OLED Red and Black + Subtle Liquid Glass + Calm Data Colors)

1. Core component library: Build all UI controls, tabs, dialogs, tooltips, selects, popovers, switches, badges, and cards on `@radix-ui/themes` (`panelBackground="translucent"` in Glass mode, `"solid"` in OLED mode) plus `@tanstack/react-table` and `lucide-react`. Use `@liqui-design/glass` optical glass surfaces selectively on the top navigation bar, floating modals, and active tab chrome while keeping dense tables crisp and legible.
2. Primary palette and easy on the eyes chart colors: Keep crisp red and black as the primary brand contrast (`#000000` canvas, `#121214` surface, `#18181B` elevated, hairline `rgba(255,255,255,0.08..0.14)` borders, `#F5F5F7` text, primary red `#E11D48` / `#FF3B4E` strictly on primary buttons, active indicators, and critical crash accents without neon glow). For charts, status dots, and telemetry readouts, use a calm, high contrast engineering palette that stays easy on the eyes: emerald `#30D158` (coverage and healthy states), sky `#38BDF8` (throughput and corpus), amber `#FF9F0A` (warnings and builds), soft indigo `#818CF8` (features and synthesis), and red `#FF453A` (crashes and errors).
3. Zero inline hex styles in views: Never write `style={{ background: "#0B0B0D" }}` or hardcoded color hexes inside `arena/web/src/views/*.tsx`. Use semantic CSS variables (`var(--bg-canvas)`, `var(--bg-surface)`, `var(--bg-elevated)`, `var(--border-subtle)`, `var(--text-primary)`, `var(--text-secondary)`, `var(--text-muted)`, `var(--accent-primary)`, `var(--chart-cov)`, `var(--chart-execs)`, `var(--chart-warn)`, `var(--chart-feat)`, `var(--status-err)`) and shared primitives from `arena/web/src/components/ui/`.
4. Zero neon glow or marketing blobs: Never add colored `box-shadow` glow halos, radial background mesh blobs, gradient text headings (`bg-clip-text text-transparent`), or pulsing decorative rings on idle elements.
5. Monospace numbers everywhere: Apply `font-mono tabular-nums` to all numeric metrics, execution speeds, coverage percentages, byte offsets, timestamps, and memory sizes so values never jitter at 5 Hz.
6. Tight spacing rhythm: Use consistent 4px/8px grid spacing (`p-3`, `p-4`, `gap-3`, `rounded-lg` / `6px` to `8px` radii). Never use oversized `rounded-3xl` marketing cards or `p-8` dead whitespace.
7. Zero `dangerouslySetInnerHTML`, zero external CDN fonts or scripts, zero unsanitized HTML strings in chart tooltips.
