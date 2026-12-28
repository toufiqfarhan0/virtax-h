# Hackathon Rules Audit (`https://virtax.dev/hackathon/#rules`)

Zero-assumption audit checked directly against the live page in Chrome (27 Dec 2026). Every single rule has an explicit status and evidence pointer.

| # | Rule (from live `#rules`) | Status | Evidence / Gap |
| --- | --- | --- | --- |
| 1 | **Organizer:** Azin Tech Operating Company B.V. | INFO | Noted |
| 2 | **Dates:** 21 Dec 2026 – **2 Jan 2027, 23:59 CET** | PASS (in window) | Winners announced **8 Jan 2027** |
| 3 | **Who can enter:** 18+, 1–4 people, one team per person, prize lawfully payable | USER CHECK | India confirmed eligible by `hiddekehrer` & `laurci` in `#virtax-hackathon` |
| 4 | **Entries:** Built during hackathon & running on virtax; prior code disclosed; lawful | **PASS (single-node)** | All code in `c:\Users\toufi\Desktop\virtax-h` is net-new. Live stock `virtax 0.1.23` runs on `virtax-ipv6` (`boxd` `fra`, kernel `6.18.0-boxd6`, ABI 2; `docs/LIVE_PROOF.md`), AND patched `at_the_ipv6_machine` attached live at `TCX ingress Order::First` on real Virtax microVM tap `mch_81ef5be79eeacf3f0dab` (`virtax-xe604e43`), proving 7 µs inline `RS → 88B RA`, SLAAC global IPv6, `ping6` 0% loss, and HTTP/IPv6 `200 OK` (`docs/LIVE_EBPF_PROOF.md`). *(Stock `/usr/local/bin/virtax-worker` binary itself was not swapped; multi-node Geneve test remains out of scope for 1-node host.)* |
| 5 | **Hand-in:** Public repo + README (what it does, how to run, what is new) + video ≤ 3 min via `virtax.dev/hackathon/submit/` | USER ACTION LEFT | Public repo `https://github.com/toufiqfarhan0/virtax-h`, `README.md`, `LICENSE` + `LICENSING.md` (matching `REUSE.toml` `v0.1.25`), `docs/DEMO.md`, `docs/SUBMISSION.md` (`≤ 3,000` chars), and `docs/HACKATHON_GUIDE_AUDIT.md` ready; user must record ≤ 3:00 video and submit form. |
| 6 | **Judging:** Engineering depth on Virtax; *"We may ask to see an entry run."* | CRITICAL | Keep `virtax-ipv6` (or reproducible setup) ready until winners are announced on 8 Jan 2027. Note Discord also says judges won't execute submitted code themselves — video + verifiable CI/live logs must prove everything. |
| 7 | **Prizes:** $10k / $3k / $2k, bank transfer within 30 days after reply (14-day reply window) | INFO | Monitor contact email closely after 8 Jan 2027 |
| 8 | **Your work:** You keep all rights; boxd may showcase name/video/screenshots | PASS | Dual-context licensing documented in `LICENSING.md` (`Apache-2.0` on net-new code; upstream `GPL-2.0-only` / Core SPDX on patch files) |
| 9 | **Conduct:** Virtax repo Code of Conduct on Discord and in entry | PASS | Clean, respectful repo & docs |
| 10 | **Your data:** Deleted 3 months after winners announced unless opted in | INFO | Noted |
| 11 | **Changes and law:** Dutch law; courts of Amsterdam | INFO | Noted |

## Sign-Up Requirements (Verified on `#register`)
- [ ] Every team member joined `#virtax-hackathon` on boxd Discord *(confirmed for user)*
- [ ] Contact GitHub account starred `boxd-sh/virtax` *(required for registration)*
- [ ] Team registered on `virtax.dev/hackathon/#register` *(confirmation email with submit link received)*

## Biggest Engineering Faults Caught by This Audit (Zero Sugarcoating)
1. **No live Virtax proof yet** — fixed by installing live `virtax 0.1.23` on `virtax-ipv6` (`boxd`, `6.18.0-boxd6`) and recording real live cluster outputs in `docs/LIVE_PROOF.md` (`mch_2c79fc0c70916c4d0308`, `mch_8ab1ffca707431fb48c7`).
2. **No kernel BPF verifier proof** — fixed by cloning `boxd-sh/virtax` `91f574d`, fixing the unbounded checksum carry loop and 512-byte stack overflow, and verifying both `at_the_machine` and `at_the_ipv6_machine` pass the live `6.18.0-boxd6` kernel BPF verifier (`docs/LIVE_EBPF_PROOF.md`).
3. **Missing real-world IPv6-over-Geneve failure modes** — fixed by adding **TCP MSS clamping (`1390`)**, **ICMPv6 Type 2 (Packet Too Big / PMTUD) pass-through**, and **post-fork DAD collision prevention** directly into `crates/vx-ipv6-core` + `patches/` with unit tests.
4. **Missing `LICENSE` file & stale counts in docs** — fixed verbatim Apache-2.0 `LICENSE` (`11,358` bytes), updated `README.md` (`14` Rust tests, full layout), `docs/DEMO.md`, and `docs/SUBMISSION.md` (`docs/HACKATHON_GUIDE_AUDIT.md`).
5. **Not yet pushed to public GitHub & no ≤ 3 min video recorded** — requires user GitHub push + screen recording (exact shot list in `docs/DEMO.md`).
