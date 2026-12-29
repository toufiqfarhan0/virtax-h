# Hackathon Rules Audit (`https://virtax.dev/hackathon/#rules`)

Zero-assumption audit checked directly against the live page in Chrome (**29 December 2026**, `4 days, 05:11:17` remaining; no rule changes from 27 Dec). Every single rule has an explicit status and evidence pointer.

| # | Rule (from live `#rules`) | Status | Evidence / Gap |
| --- | --- | --- | --- |
| 1 | **Organizer:** Azin Tech Operating Company B.V. | INFO | Noted |
| 2 | **Dates:** 21 Dec 2026 – **2 Jan 2027, 23:59 CET** | PASS (in window) | Winners announced **8 Jan 2027** |
| 3 | **Who can enter:** 18+, 1–4 people, one team per person, prize lawfully payable | USER CHECK | Confirm team registration, age, and eligibility on your side |
| 4 | **Entries:** Built during hackathon & running on virtax; prior code disclosed; lawful | **PASS (live `v0.1.26`)** | All code in `virtax-h` is net-new during the hackathon. Both **`ctl-0` (`virtax-control`, `36 MB`)** and **`worker-0` (`virtax-worker`, `67 MB`)** run patched **`boxd-sh/virtax` `v0.1.26`** (`8879778c328afbbf`, `RULES 5-14`) on `virtax-ipv6` (`boxd` `fra`, `6.18.0-boxd6`). Verified end-to-end: hardened 7-step native `vx` CLI E2E (`E2E_RC=0`, `PIN_COUNT=2`), **`41/41` kernel `BPF_PROG_TEST_RUN`**, `208` `virtax-fabric` tests (`Reach.prefix_sid`) + live external **FRR `bgpd 8.4.4`** EVPN peering (`FRR3_DONE=0`), 6-netns SRv6 ECMP (`End.DT6` + `End.DX4`), and cross-VM Geneve IPv6 on real **UDP/`6082`** (`mss 1390`, `133,210 B` SHA-256). See [`docs/PROD_WORKER_PROOF.md`](PROD_WORKER_PROOF.md) & [`docs/SRV6_FABRIC_PROOF.md`](SRV6_FABRIC_PROOF.md). *(Honest boundaries: `ingress-0` remains stock `0.1.23` holding cluster rules at `12`; `6.18.0-boxd6` lacks `CONFIG_NET_VRF` for live `End.DT46`; `M2` showed `NO-CARRIER` right after live point restore; SRv6 lab ran in 6 netns.)* |
| 5 | **Hand-in:** Public repo + README (what it does, how to run, what is new) + video ≤ 3 min via `virtax.dev/hackathon/submit/` | USER ACTION LEFT | Public repo `https://github.com/toufiqfarhan0/virtax-h` (pushed through `eab61d7` before local doc updates), `README.md`, `LICENSE` + `LICENSING.md` (matching `REUSE.toml` **`v0.1.26`**), `docs/DEMO.md` (`2:45`), and `docs/SUBMISSION.md` (`2,770` chars, under `3,000`) are ready. **User must record ≤ 3:00 video and submit form.** |
| 6 | **Judging:** Engineering depth on Virtax; *"We may ask to see an entry run."* | **PASS (keep VM alive)** | **`virtax-ipv6`** (`4 vCPU · 16 GiB`, `fra`, `$24.16` credit balance, Auto top-up `Off`) stays running until winners are announced on **8 Jan 2027**. Live reproduction commands & exact E2E scripts (`scripts/install-worker-ipv6.sh`, `scripts/vx-ipv6-ctl.py`, `tests/live/verify_prod_worker_e2e.sh`, `tests/live/verify_srv6_multipath.sh`) are documented in `README.md` → **Live entry verification**. |
| 7 | **Prizes:** $10k / $3k / $2k, bank transfer within 30 days after reply (14-day reply window) | INFO | Monitor contact email closely after 8 Jan 2027 |
| 8 | **Your work:** You keep all rights; boxd may showcase name/video/screenshots | PASS | Dual-context licensing documented in `LICENSING.md` (`Apache-2.0` on net-new code; upstream `GPL-2.0-only` / Core SPDX on patch files) |
| 9 | **Conduct:** Virtax repo Code of Conduct on Discord and in entry | PASS | Clean, respectful repo & docs |
| 10 | **Your data:** Deleted 3 months after winners announced unless opted in | INFO | Noted |
| 11 | **Changes and law:** Dutch law; courts of Amsterdam | INFO | Noted |

## Sign-Up Requirements (Verified on `#register`)
- [ ] Every team member joined `#virtax-hackathon` on boxd Discord *(confirm on your side)*
- [ ] Contact GitHub account starred `boxd-sh/virtax` *(required for registration)*
- [ ] Team registered on `virtax.dev/hackathon/#register` *(confirm email received)*

## Gaps Closed During the Hackathon
1. **Live Virtax cluster proof:** Installed and upgraded **`ctl-0` + `worker-0`** to real patched **`v0.1.26` (`8879778c328afbbf`, `RULES 5-14`)** with `.stock` backups and rollback (`scripts/install-worker-ipv6.sh`, `docs/PROD_WORKER_PROOF.md`).
2. **Kernel BPF verifier & `BPF_PROG_TEST_RUN` proof:** Fixed unbounded checksum carry loop and 512-byte stack limit via companion `at_the_ipv6_machine` (`Order::First`) + `at_the_srv6_fabric` (`PerCpuArray`), passing **`41/41`** assertions on `6.18.0-boxd6`.
3. **Real-world IPv6-over-Geneve & EVPN BGP interop:** Verified TCP MSS clamping (`1390`), ICMPv6 Type 2 PMTUD, MTU `1450` boundary (`1402/1403`) across two `fra` VMs on real **UDP/`6082`**, forwarded `prefix_sid` into `wire::Reach` (`208 passed`), and peered live with **FRRouting `bgpd 8.4.4`** over `[::1]:1790`.
4. **Licensing & submission hygiene:** Verbatim Apache-2.0 `LICENSE`, dual-context `LICENSING.md` matching `REUSE.toml` `v0.1.26`, zero secrets in git history, `docs/DEMO.md` (`2:45`), and `docs/SUBMISSION.md` (`2,770` chars).
5. **Remaining user actions:** commit/push local doc updates when ready, record ≤ 3:00 video (`docs/DEMO.md`), and submit at `https://virtax.dev/hackathon/submit/` before **2 Jan 2027, 23:59 CET**.
