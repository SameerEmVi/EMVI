# Third-party skills — attribution & licenses

Most skills in this directory are EMVI's own. The two offensive/bug-hunting skill
packs below were imported from external projects and are redistributed here under
their original licenses. Their copyright and license notices are reproduced as
required.

---

## 1. `offensive-*` skills — from **claude-red**

- **Source:** https://github.com/SnailSploit/claude-red
- **Author / copyright:** © 2024–2025 SnailSploit / Kai Aizen
- **License:** MIT
- **Skills imported:** 79 (every directory beginning with `offensive-`, except
  `offensive-osint-bughunter`, which is from pack 2 below).

> MIT License — Copyright (c) 2024-2025 SnailSploit / Kai Aizen
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of
> this software and associated documentation files (the "Software"), to deal in
> the Software without restriction… THE SOFTWARE IS PROVIDED "AS IS", WITHOUT
> WARRANTY OF ANY KIND. (Full text: the upstream `LICENSE` file.)

**Changes made for EMVI:** the upstream repository nests skills under
`Skills/<category>/<name>/`. EMVI loads skills one level deep
(`skills/<name>/SKILL.md`), so each skill directory was moved to the flat
`skills/` root. Skill *content* was not modified.

---

## 2. `hunt-*` and related skills — from **Claude-BugHunter**

- **Source:** https://github.com/elementalsouls/Claude-BugHunter
- **Author / copyright:** © 2026 Sachin Sharma
- **License:** code under MIT; **skill/documentation content under CC BY 4.0**
  (Creative Commons Attribution 4.0 International,
  https://creativecommons.org/licenses/by/4.0/).
- **Skills imported:** 85 (the `hunt-*` family plus `bug-bounty`,
  `report-writing`, `recon-scope-triage`, `okta-attack`, `meme-coin-audit`,
  `supply-chain-attack-recon`, `mid-engagement-ir-detection`,
  `ios-redteam-pipeline`, `redteam-report-template`, `bugcrowd-reporting`, and the
  rest of that pack).

Per CC BY 4.0, attribution is given above and the changes below are indicated.

**Changes made for EMVI:**
- The directory `offensive-osint` collided with a skill of the same name in pack 1.
  The Claude-BugHunter copy was renamed to **`offensive-osint-bughunter`** (both
  the directory and its `name:` frontmatter field). Both OSINT skills are kept
  because their content differs.
- No other content was modified.

Some Claude-BugHunter skills reference that project's own tooling (its `cbh` CLI,
a `/hunt` orchestrator command, and HackerOne/Bugcrowd MCP harnesses) which is not
part of EMVI. Those skills are still useful to EMVI's agents as vulnerability-class
methodology and checklists; the tool-invocation steps that name external harnesses
simply do not apply here.

---

Nothing in this file changes the license of EMVI itself. See the repository root
`LICENSE` (AGPL-3.0) and the `Origin` note crediting ARTEX.
