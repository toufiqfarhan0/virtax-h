# Hackathon Starter Pack Audit (`vx-ipv6`)

Audited against the local reference guide (`Hackathon-Starter-Pack-Complete-Guide-Roadmap`) — specifically `11-presentation-winning`, `13-github-for-hackathons`, `15-winning-secrets`, `20-judging-insider`, `25-online-hackathon`, `28-testing-at-hackathons`, and `29-storytelling` — paired with the live rules at `https://virtax.dev/hackathon/#rules`.

## Concrete Gaps Found & Fixed

| Guide Principle | Gap Caught | Fix Applied |
| --- | --- | --- |
| `13-github-for-hackathons`: LICENSE file required ("no license = all rights reserved") | `README.md` stated Apache-2.0, but **no `LICENSE` file existed** in repo root. | Added verbatim Apache-2.0 [`LICENSE`](../LICENSE) (`11,358` bytes from `apache.org/licenses/LICENSE-2.0.txt`) and linked it from `README.md`. |
| `13-github-for-hackathons` & `25-online-hackathon`: Accuracy / zero stale facts | `README.md` still said `13 tests` (actually **14**), omitted newer `docs/`, `tests/`, `scripts/setup-boxd-virtax.sh`, `patches/virtax-worker-ebpf-ipv6.patch`, and `ndp_aya.rs`, and still framed `vx-ingress` netns probe as an open bug despite exit `0` on re-test. | Synced `README.md`, `docs/LIVE_PROOF.md`, and `patches/PATCHES.md` to exact disk state and verified outputs. |
| `28-testing-at-hackathons`: Consistent live receipts | `docs/LIVE_PROOF.md` cited `mch_2c79fc0c70916c4d0308` while `/` cited `mch_8ab1ffca707431fb48c7`. Both were real runs on `virtax-ipv6`. | Documented both explicitly in `docs/LIVE_PROOF.md` and `README.md` so judges see exact provenance. |
| `11-presentation-winning` / `20-judging-insider`: Lead with strongest proof inside first 30s | `docs/DEMO.md` and `docs/SUBMISSION.md` did not lead with the live `0.1.23` `tentative` microVM receipt or the live `6.18.0-boxd6` kernel BPF verifier `ACCEPTED` pass (critical since judges do **not** execute submitted code). | Rewrote `docs/DEMO.md` (2:45 shot list, spoken hook, backup rule, Q&A cheat lines) and `docs/SUBMISSION.md` (exact verified metrics, strictly ≤ 3,000 chars). |

## Already Passing Checks (Evidence)

- **Hook & clarity in 10 seconds:** `README.md`, `/`, and `/pitch` all lead with the concrete gap (`eth0` MTU `1450`, IPv6 stuck `tentative`) and Roadmap Item `01`.
- **Pre-filled demo, zero empty states (`15-winning-secrets`, `28-testing-at-hackathons`):** `/workspace` boots pre-seeded with `virtax-prod-eu`, realistic firewall rules, and 1-click Packet Tracer scenarios (including `PMTUD (Type 2)`).
- **80/20 automated verification:** `scripts/verify-all.ps1` runs 14 Rust unit tests, 4 CLI smoke commands, 3 standalone `rustc` patch compiles, 6 TS parity tests, `tsc --noEmit`, and `next build` in one command.
- **Secret & asset hygiene:** `.env` and `web/.env.local` are gitignored; zero hardcoded API keys or favicons exist in tracked source files.
- **Honest limitations:** Every doc explicitly separates locally/VM-verified facts from uncompleted work (swapping `/usr/local/bin/virtax-worker` for live `curl -6` across Geneve UDP/6082).

## Noted Minor Item (Intentionally Kept Exact)

- `patches/worker/ebpf/src/ndp_aya.rs:12` emits 1 harmless `dead_code` warning (`constant IPV6 is never used`). Kept verbatim so the file matches the exact build accepted by the `6.18.0-boxd6` kernel BPF verifier.

## Remaining User-Only Actions Before 2 Jan 2027, 23:59 CET

1. **Send credit-request DM/email** (with your boxd org ID, without naming the project) so `virtax-ipv6` stays up through **8 Jan 2027** judging.
2. **Commit & push to public GitHub** (`https://github.com/toufiqfarhan0/virtax-h`), checking in incognito mode that README, links, and diagrams render cleanly.
3. **Record ≤ 3:00 video** following `docs/DEMO.md` (1080p, clear mic, public or unlisted YouTube link tested in incognito).
4. **Submit ≥ 2 hours before deadline** at `https://virtax.dev/hackathon/submit/` using the copy-ready text in `docs/SUBMISSION.md` (`2,638` chars, limit `40–3,000`).
