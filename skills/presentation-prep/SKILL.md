---
name: presentation-prep
description: Prepare clear, audience-calibrated technical presentations, slide decks, and reproducible supporting visuals with strict prose hygiene, model-vs-measured honesty, and numeric parity checks.
---

# Presentation & Technical Deck Preparation (`presentation-prep`)

Use this skill whenever drafting, revising, or reviewing slide decks, stakeholder briefings, technical summaries, or presentation assets.

---

## Step 1 — Identify Your Audience & Tailor the Level of Detail

Before writing or editing a single slide, **name the primary audience explicitly** and calibrate depth, vocabulary, and framing to what they need:

| Audience | What to Emphasize | Level of Detail & Tone |
| :--- | :--- | :--- |
| **Domain practitioners / operators** | System behavior, verified limits, failure boundaries, and practical outcomes. | Stay in the engineering/system lane — do **not** over-explain or lecture them on the fundamentals of their own profession. |
| **Executives / mixed stakeholders** | Impact, concrete Before-vs-After comparisons, risks, and decision trade-offs. | Plain English; expand acronyms on first use; move equations, derivations, and implementation details to an appendix or reserve deck. |
| **Peer engineers / technical reviewers** | Architecture, assumptions, ablations, modeled-vs-measured boundaries, and edge cases. | Precise technical depth with exact citations, uncertainty/error bounds, and reproducible evidence references. |

When a deck serves a mixed room, write the main sequence for the least-specialized decision-maker and place practitioner/engineer deep dives in the appendix or reserve file.

---

## Step 2 — Prose & Terminology Hygiene

1. **Match Vocabulary to the Audience:** Write crisp, direct prose. For formal external or stakeholder decks:
   - Avoid first-person pronouns (`I`, `we`, `our`) unless explicitly requested.
   - Avoid em dashes (`—`) where commas, colons, or shorter sentences read more cleanly.
   - Strip internal engineering exhaust: zero git commit SHAs, PR/issue numbers, branch names, internal file paths, module names, or CLI flags.
   - Strip unexplained internal audit/test counts (e.g., `7/7`, `33/35`) unless the slide defines what those checks measure.
2. **Expand Every Acronym on First Use:** Write `Full Name (ACR)` the first time an acronym appears in the deck (including titles, tables, and chart labels).
3. **Introduce Examples Once, Then Frame Generically:** When using a concrete case study, sample site, or benchmark dataset, name it once where introduced (e.g., Slide 1), then keep subsequent slide titles and narrative generic so the capability is not mistaken as single-example-only.

---

## Step 3 — Reproducible Visuals & Model-vs-Measured Honesty

1. **Generate Visuals From Real Code Outputs:** Produce charts, diagrams, and renders via deterministic headless/offscreen scripts running real software outputs — never hand-drawn or fabricated numbers.
2. **Label Modeled vs. Measured Data Explicitly:** Never imply that a theoretical curve, simulation output, or uncalibrated model is measured production/field telemetry. State clearly when data is **modeled** (or intended to be calibrated) and include source citations for standard equations or published models.
3. **Require Verified Split Provenance for ML Benchmark Figures:** Every ML benchmark chart or table MUST cite a serialized JSON evaluation artifact carrying `"zero_leakage_verified": true` (from companion [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid) `sdid split-audit`) and the evaluated model's SHA-256 digest (verifiable against `locked_checkpoints.json` `train_groups`).
4. **Optimize for Readability at Slide Distance:**
   - Prefer sharp 2-panel Before-vs-After comparisons and clean 2D plots/cross-sections over dense multi-panel grids or cluttered 3D views.
   - Visually inspect every rendered image to verify zero overlapping legends, clipped labels, unreadable contrast, or stale titles.

---

## Step 4 — Deck Structure, Reserve Slides & Numeric Parity Audit

1. **Keep the Main Deck Tight with a Reserve File:** Move demoted, tangential, or Q&A backup slides into a companion reserve document (e.g., `SLIDES_RESERVE.md`) instead of deleting useful context or bloating the main flow. Put plain-English walkthroughs of key formulas in appendix slides linked from the main deck.
2. **Cold Numeric-Parity Check:** Verify `100%` agreement across slide prose, bullets, tables, and rendered figures (exact units, rounding, percentages, and sample counts). Any mismatch is a fix-now defect.
3. **Keep Heavy Exports Out of Git:** Avoid committing large regenerated binary deck exports (e.g., multi-MB PDFs or slide bundles) unless the repository intentionally versions release artifacts. Keep the source Markdown, generator script, and curated visual assets reproducible instead.
