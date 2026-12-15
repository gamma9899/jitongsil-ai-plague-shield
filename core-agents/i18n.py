"""Backend localization layer (EN / KO) for SME Immune System API responses.

Preserves internal Korean data generation intact (100% backward compatibility with
existing tests) while deterministically translating all UI-bound text payloads into
natural English whenever `lang == "en"` (or `UI_LANG=en`).
"""

from __future__ import annotations

from copy import deepcopy
import re
from typing import Any, Dict, List, Optional

_FOLDER_ENGLISH_HINTS: Dict[str, str] = {
    "/01_납품도면_최종": "/01_납품도면_최종 (Final CAD Drawings)",
    "/02_회계_ERP백업": "/02_회계_ERP백업 (Accounting & ERP Backup)",
    "/03_홍보영상_원본": "/03_홍보영상_원본 (Promo Video Raw)",
    "/04_임시다운로드": "/04_임시다운로드 (Temp Downloads)",
}

_INDUSTRY_MAP_EN: Dict[str, str] = {
    "정밀금형·CAD 제조 공장 (OT 설비 혼재)": "Precision Tooling & CAD Manufacturing Plant (Mixed IT/OT)",
    "설계·CAD 엔지니어링": "CAD Design & Engineering Studio",
    "디지털 콘텐츠·디자인 스튜디오": "Digital Content & Design Studio",
    "치과 기공·3D 모델링 센터": "Dental Lab & 3D Modeling Center",
    "제조·배합 R&D 기업": "Manufacturing & Formula R&D Facility",
    "회계·ERP 기반 제조/유통 중소기업": "Accounting & ERP Manufacturing / Distribution SME",
    "회계·ERP 기반 일반 중소기업": "Accounting & ERP Small Business",
    "생산 설비(OT) 보유 중소 제조업": "OT-Equipped Small Manufacturing Plant",
    "일반 중소기업": "General Small & Medium Business",
}

_HARDWARE_REC_EN: Dict[str, Dict[str, Any]] = {
    "zero-cost-safe-zone": {
        "budget_label_ko": "$0 (Apply Now)",
        "title_ko": "Local Immutable Safe-Zone on Existing Free Disk Space",
        "hardware_spec_ko": "No extra hardware purchase — uses spare SSD/HDD headroom on current host (recommended >= 3x Tier 1 size)",
        "security_level_ko": "Medium-High (0700 isolation + 0444/0555 read-only seal + SHA-256 tamper verification)",
        "setup_steps_ko": [
            "Click 'Create Local Safe-Zone' inside the Health & Control Center tab.",
            "The system copies Tier 1 folders, strips write permissions (0444/0555), and seals SHA-256 hashes.",
            "Periodically click 'Verify SHA-256 Integrity' or let 24/7 patrol validate zero tampering.",
            "Tip: Copy snapshots to an offline USB drive monthly to protect against single-disk hardware failure.",
        ],
    },
    "budget-offline-airgap": {
        "budget_label_ko": "Under $80 (Budget Air-Gap)",
        "title_ko": "2 Rotating Offline USB Drives (Weekly Air-Gap) or Immutable Object Lock Cloud",
        "hardware_spec_ko": "2x 2TB USB 3.0 External Drives rotated weekly (or Cloudflare R2 / Backblaze B2 Object Lock bucket)",
        "security_level_ko": "High (Unplugged drives or Object Lock buckets cannot be encrypted even on full host compromise)",
        "setup_steps_ko": [
            "Plug in USB Drive #1, copy the sealed Local Safe-Zone snapshots folder, safely eject, and store offline.",
            "Next week, rotate with USB Drive #2 so at least one offline copy always survives a live outbreak.",
            "Or point your Restic repository target to an Object-Lock-enabled cloud bucket for hands-free immutability.",
        ],
    },
    "dedicated-n100-bunker": {
        "budget_label_ko": "$200-$280 (Recommended 24/7 Bunker)",
        "title_ko": "Low-Power Intel N100 Mini-PC (or 2-Bay NAS) Dedicated Pull Backup Bunker",
        "hardware_spec_ko": "Intel N100 Mini-PC (16GB RAM / 1TB NVMe SSD) + Ubuntu Server LTS or entry NAS",
        "security_level_ko": "Maximum (Inbound Firewall 100% Dropped INPUT=DROP + Read-Only vault_ro Pull Backups)",
        "setup_steps_ko": [
            "Plug the N100 Mini-PC or NAS into an open LAN port on your office router (headless; no monitor needed).",
            "Assign a static LAN IP (e.g., 192.168.0.40) via your router's DHCP reservation table.",
            "Create a read-only share account (vault_ro) on file servers and run the backup-vault container on the bunker.",
            "Lock inbound firewall rules (INPUT=DROP) so even fully compromised PCs cannot reach Restic snapshots.",
            "Update BACKUP_VAULT_IP in .env and click 'Re-Check All Status' to verify 96/100 storage resilience.",
        ],
    },
}


def normalize_lang(lang: Optional[str], default: str = "ko") -> str:
    """Normalize language code to 'en' or 'ko'."""
    val = (lang or default or "ko").strip().lower()
    if val.startswith("en"):
        return "en"
    return "ko"


def _humanize_folder_tokens(text: str) -> str:
    out = text
    for ko_path, en_hint in _FOLDER_ENGLISH_HINTS.items():
        if en_hint not in out:
            out = out.replace(ko_path, en_hint)
    return out


def _translate_industry(ind: str) -> str:
    if ind in _INDUSTRY_MAP_EN:
        return _INDUSTRY_MAP_EN[ind]
    m = re.search(r"\((.+)\)", ind)
    if "자체 업무 자료 중심 기업" in ind and m:
        return f"Domain-Specific Business ({_humanize_folder_tokens(m.group(1))})"
    return "Custom Small Business Environment" if _contains_hangul(ind) else ind


def _contains_hangul(text: Optional[str]) -> bool:
    return bool(text and re.search(r"[가-힣]", text))


def _translate_snapshot_message(msg: str) -> str:
    m_count = re.search(r"파일\s*(\d+)개", msg)
    cnt = int(m_count.group(1)) if m_count else 0
    m_snap = re.search(r"(sz-[0-9\-]+)", msg)
    snap_id = m_snap.group(1) if m_snap else "latest"
    if "무결성 검증 통과" in msg:
        return f"Integrity verified: all {cnt} files in snapshot ({snap_id}) match SHA-256 100%"
    if "생성 및 읽기 전용" in msg:
        return f"Local Safe-Zone snapshot ({snap_id}) created and sealed read-only (0444/0555) — {cnt} files protected"
    if "아직 구성되지 않았습니다" in msg or "스냅샷이 0건" in msg:
        return "Local Safe-Zone Vault has not been provisioned yet."
    if "변조 의심" in msg:
        return f"Warning: tampering detected in Local Safe-Zone snapshot ({snap_id})!"
    return _humanize_folder_tokens(msg) if not _contains_hangul(msg) else f"Safe-Zone status ({snap_id}, {cnt} files)"


def localize_storage_diagnosis(storage: Dict[str, Any], lang: str) -> Dict[str, Any]:
    """Translate StorageDiagnosis payload into crisp English when lang == 'en'."""
    if normalize_lang(lang) != "en":
        return storage
    out = deepcopy(storage)
    mode = out.get("mode", "hardware_recommended")
    purchase_alert = bool(out.get("purchase_alert_required"))
    if mode == "pull_bunker_optimal":
        out["headline_ko"] = (
            "Dedicated Immutable Pull Backup Bunker (INPUT=DROP) is isolated and actively protecting assets."
        )
        out["reasons_ko"] = [
            "Dedicated backup vault drops 100% of inbound probes (INPUT=DROP firewall enforced).",
            "Snapshots are pulled strictly via read-only credentials (vault_ro) into Restic.",
        ]
    elif mode == "local_safe_zone_active":
        out["headline_ko"] = (
            "Local Immutable Safe-Zone (0700 + 0444/0555 Read-Only + SHA-256) is protecting critical files!"
            + (
                " (Adding physically isolated storage is recommended for disk failure resilience)"
                if purchase_alert
                else ""
            )
        )
        reasons_en: List[str] = []
        for r in out.get("reasons_ko", []):
            if "같은 물리 디스크" in r:
                reasons_en.append(
                    "Source folders and backup vault currently share the same physical disk (vulnerable to hardware failure/fire)."
                )
            elif "사내 PC가" in r:
                m_pc = re.search(r"(\d+)대", r)
                cnt = m_pc.group(1) if m_pc else "3+"
                reasons_en.append(
                    f"{cnt} workstations detected — a central dedicated Pull Bunker (e.g., N100 Mini-PC) is recommended."
                )
            elif "여유 공간 부족" in r:
                reasons_en.append("Available disk headroom is below the recommended 3x Tier 1 capacity.")
            elif "정상 가동 중" in r:
                reasons_en.append(
                    "Local Safe-Zone is active. Copying snapshots monthly to an offline USB drive is recommended."
                )
        if reasons_en:
            out["reasons_ko"] = reasons_en
    else:
        out["headline_ko"] = (
            "Storage Resilience Alert: No dedicated Pull NAS detected — "
            "create a Local Immutable Safe-Zone immediately or follow the budget hardware guide below."
        )
        reasons_en = []
        for r in out.get("reasons_ko", []):
            if "로컬 불변 보안구역" in r and "생성되지" in r:
                reasons_en.append("No dedicated NAS present and Local Safe-Zone has not been created yet.")
            elif "같은 물리 디스크" in r:
                reasons_en.append(
                    "Source and backup reside on the same physical disk (single-disk failure risk)."
                )
            elif "사내 PC가" in r:
                m_pc = re.search(r"(\d+)대", r)
                cnt = m_pc.group(1) if m_pc else "3+"
                reasons_en.append(
                    f"{cnt} workstations detected — centralized Pull Bunker storage is recommended."
                )
            elif "여유 공간 부족" in r:
                reasons_en.append("Low free disk headroom detected.")
        out["reasons_ko"] = reasons_en or ["No dedicated Pull NAS or physically separated backup vault detected."]

    if isinstance(out.get("safe_zone"), dict):
        sz = out["safe_zone"]
        sz["detail_ko"] = _translate_snapshot_message(sz.get("detail_ko", ""))

    translated_recs: List[Dict[str, Any]] = []
    for rec in out.get("recommendations", []):
        tid = rec.get("tier_id", "")
        if tid in _HARDWARE_REC_EN:
            merged = dict(rec)
            merged.update(_HARDWARE_REC_EN[tid])
            translated_recs.append(merged)
        else:
            translated_recs.append(rec)
    out["recommendations"] = translated_recs
    return out


def localize_health_dashboard(
    health: Dict[str, Any],
    storage_diag: Optional[Dict[str, Any]],
    lang: str,
) -> Dict[str, Any]:
    """Translate all 10 HealthCheckItem cards cleanly into natural English."""
    if normalize_lang(lang) != "en":
        return health
    out = deepcopy(health)
    sz = (storage_diag or {}).get("safe_zone", {}) if isinstance(storage_diag, dict) else {}
    snap_sz_cnt = int(sz.get("snapshot_count", 0))
    sz_active = bool(sz.get("active", False))
    storage_mode = (storage_diag or {}).get("mode", "hardware_recommended")
    purchase_alert = bool((storage_diag or {}).get("purchase_alert_required", False))

    translated_items: List[Dict[str, Any]] = []
    for item in out.get("items", []):
        it = dict(item)
        cid = it.get("check_id", "")
        st = it.get("status", "warning")
        orig_sum = it.get("summary_ko", "")

        if cid == "sandbox_infra":
            it["category_ko"] = "Infrastructure"
            it["title_ko"] = "1. Isolated Network & Protection Nodes (4 Containers)"
            if st == "ok":
                it["status_label_ko"] = "Healthy (4/4)"
                it["summary_ko"] = "All 4 sandbox nodes (NAS, PC, Mock OT PLC, Immutable Pull Vault) are running cleanly."
                it["fix_button_label_ko"] = "Re-Check Containers"
            else:
                m_cnt = re.search(r"(\d+)개", orig_sum)
                cnt = m_cnt.group(1) if m_cnt else "0"
                it["status_label_ko"] = f"Partial ({cnt}/4)"
                it["summary_ko"] = f"Only {cnt}/4 nodes running cleanly. Check quickstart.sh or Docker Compose status."
                it["fix_button_label_ko"] = "Rescan Nodes"
            it["why_important_ko"] = "All containment drills, active probing, and snapshot isolation execute inside a sandboxed network separated from your workstation."
            it["fix_description_ko"] = "Re-checks Docker node health and Pull Vault inbound drop rules."

        elif cid == "command_center_profile":
            it["category_ko"] = "Asset Triage"
            it["title_ko"] = "2. Command Center Auto-Profiling & Tier 1 Protection"
            if st == "ok":
                m_t1 = re.search(r"폴더\s*(\d+)개", orig_sum)
                t1_cnt = m_t1.group(1) if m_t1 else "2"
                it["status_label_ko"] = "Active"
                it["summary_ko"] = f"Zero-byte metadata profiling active — {t1_cnt} survival-critical Tier 1 folders under maximum sensitivity."
                it["fix_button_label_ko"] = "Re-Analyze Metadata"
                it["fix_description_ko"] = "Runs a fresh zero-byte metadata profiling scan without touching file contents."
            else:
                it["status_label_ko"] = "Setup Needed"
                it["summary_ko"] = "Initial LAN discovery and metadata profiling has not completed yet."
                it["fix_button_label_ko"] = "Run Auto-Profiling Now"
                it["fix_description_ko"] = "Discovers LAN assets and classifies Tier 1 critical folders automatically."
            it["why_important_ko"] = "Identifies mission-critical blueprints and accounting databases via metadata alone (0 file bytes sent to AI)."

        elif cid == "vault_pull_backup":
            it["category_ko"] = "Backup Bunker"
            it["title_ko"] = "3. Immutable Pull-Only Restic Bunker (INPUT=DROP)"
            m_sn = re.search(r"스냅샷\s*(\d+)건", orig_sum)
            sn_cnt = m_sn.group(1) if m_sn else "0"
            if st == "ok":
                it["status_label_ko"] = "Protected"
                it["summary_ko"] = f"{sn_cnt} Restic snapshot(s) safely stored inside the inbound-blocked Pull Bunker."
                it["fix_button_label_ko"] = "Pull Snapshot Now"
                it["fix_description_ko"] = "Pulls a fresh Restic snapshot using read-only vault_ro credentials."
            else:
                it["status_label_ko"] = "Backup Needed"
                it["summary_ko"] = f"Currently {sn_cnt} snapshot(s) — run at least one initial Pull backup to guarantee clean recovery."
                it["fix_button_label_ko"] = "Run Initial Pull Backup"
                it["fix_description_ko"] = "Immediately pulls Tier 1 folders via read-only vault_ro into Restic."
            it["why_important_ko"] = "Because all inbound connections to the bunker are dropped (INPUT=DROP), ransomware on PCs or NAS cannot delete backups."

        elif cid == "storage_safe_zone":
            it["category_ko"] = "Storage Resilience"
            if storage_mode == "pull_bunker_optimal" and not purchase_alert:
                it["title_ko"] = "4. Physically Isolated Storage / Local Safe-Zone Vault"
                it["status_label_ko"] = "Optimal (Dedicated Bunker)"
                extra = f" (+ {snap_sz_cnt} Local Safe-Zone snapshot(s) active)" if sz_active else ""
                it["summary_ko"] = f"Dedicated Pull Bunker is network-isolated from production assets.{extra}"
                it["fix_button_label_ko"] = "Add Dual Safe-Zone Snapshot"
                it["fix_description_ko"] = "Creates an additional read-only (0444/0555) SHA-256 Local Safe-Zone snapshot."
            elif storage_mode == "local_safe_zone_active":
                it["title_ko"] = "4. NAS-less Local Immutable Safe-Zone Vault"
                it["status_label_ko"] = "Hardware Advised" if purchase_alert else "Safe-Zone Active"
                it["summary_ko"] = (
                    (storage_diag or {}).get("headline_ko")
                    or "Local Immutable Safe-Zone (0700 + 0444/0555 + SHA-256) is active."
                )
                it["fix_button_label_ko"] = "Verify SHA-256 Integrity"
                it["fix_description_ko"] = "Recomputes SHA-256 checksums across all sealed Safe-Zone files."
            else:
                it["title_ko"] = "4. NAS-less Local Immutable Safe-Zone Vault"
                it["status_label_ko"] = "Setup / Hardware Advised"
                it["summary_ko"] = (
                    (storage_diag or {}).get("headline_ko")
                    or "No dedicated Pull NAS detected — create a Local Safe-Zone now."
                )
                it["fix_button_label_ko"] = "Create Local Safe-Zone Now"
                it["fix_description_ko"] = "Copies Tier 1 assets into spare disk space and seals them read-only (0444/0555)."
            it["why_important_ko"] = "Without a dedicated Pull bunker or read-only sealed Safe-Zone, a single ransomware outbreak or disk failure can wipe both originals and backups."

        elif cid == "weak_credentials":
            it["category_ko"] = "Vulnerability Patch"
            it["title_ko"] = "5. Shared NAS Weak Admin Password Block"
            if st == "ok":
                it["status_label_ko"] = "Patched & Verified"
                it["summary_ko"] = "Weak SMB credentials (admin/1234) are hardened and verified via re-attack check."
                it["fix_button_label_ko"] = "Re-Run Red/Blue Check"
            elif st == "error":
                it["status_label_ko"] = "Critical Exposure"
                it["summary_ko"] = "NAS admin password is weak (admin/1234), allowing attackers direct write reach to Tier 1 shares."
                it["fix_button_label_ko"] = "1-Click Harden Password"
            else:
                it["status_label_ko"] = "Scan Pending"
                it["summary_ko"] = "Red/Blue credential check has not run yet."
                it["fix_button_label_ko"] = "Run Non-Destructive Scan"
            it["why_important_ko"] = "Autonomous cyber agents and ransomware almost always pivot to weak default NAS credentials first after landing inside a LAN."
            it["fix_description_ko"] = "Hardens NAS password safely, provides copyable staff notice, and supports 1-click rollback."

        elif cid == "ot_guardrail":
            it["category_ko"] = "Factory Safety"
            it["title_ko"] = "6. Industrial OT / PLC (Modbus 502) Guardrail"
            if st == "ok":
                m_ot = re.search(r"(\d+)대", orig_sum)
                ot_cnt = m_ot.group(1) if m_ot else "1"
                it["status_label_ko"] = "OT Protected"
                it["summary_ko"] = f"{ot_cnt} industrial PLC device(s) identified — active attack packets hardcoded blocked (Passive Only)."
                it["fix_button_label_ko"] = "Re-Verify OT Passive Mode"
            else:
                it["status_label_ko"] = "Pending Scan"
                it["summary_ko"] = "OT device discovery & passive-only guardrail verification is awaiting its first run."
                it["fix_button_label_ko"] = "Run OT-Safe Scan"
            it["why_important_ko"] = "Active vulnerability scanners can crash legacy factory PLCs and halt production lines; our code hardcodes Passive Only checks."
            it["fix_description_ko"] = "Safely re-verifies OT guardrail enforcement without sending active packets to PLC ports."

        elif cid == "guardhouse_oob":
            it["category_ko"] = "Guardhouse Gate"
            it["title_ko"] = "7. Out-of-Band Daily Passphrase & Exfil Gate"
            if st == "ok":
                it["status_label_ko"] = "Clear (0 Pending)"
                it["summary_ko"] = "Today's Challenge/Response checkpoint is armed with 0 pending holds."
                it["fix_button_label_ko"] = "Rotate Daily Passphrase"
            else:
                m_p = re.search(r"(\d+)건", orig_sum)
                p_cnt = m_p.group(1) if m_p else "1"
                it["status_label_ko"] = f"{p_cnt} Pending Hold(s)"
                it["summary_ko"] = f"{p_cnt} suspicious operation(s) frozen awaiting passphrase verification on the Command Center tab."
                it["fix_button_label_ko"] = "Rotate Passphrase"
            it["why_important_ko"] = "Because today's answer lives strictly off-host (whiteboard/briefing), prompt injection or host root compromise cannot guess it."
            it["fix_description_ko"] = "Immediately rotates today's Guardhouse Challenge/Response pair."

        elif cid == "patrol_scheduler":
            it["category_ko"] = "24/7 Patrol"
            it["title_ko"] = "8. 24/7 Autonomous Background Patrol Scheduler"
            if st == "ok":
                m_p = re.search(r"수색\s*(\d+)회", orig_sum)
                m_e = re.search(r"순찰\s*(\d+)회", orig_sum)
                pr = m_p.group(1) if m_p else "1"
                er = m_e.group(1) if m_e else "1"
                it["status_label_ko"] = "Running Live"
                it["summary_ko"] = f"Automated persistence sweeps: {pr} · egress patrols: {er} completed."
                it["fix_button_label_ko"] = "Run Patrol Cycle Now"
            else:
                it["status_label_ko"] = "Manual / Idle"
                it["summary_ko"] = "Background patrol loop has not completed a sweep yet or is disabled."
                it["fix_button_label_ko"] = "Trigger 1 Patrol Cycle"
            it["why_important_ko"] = "Continuously hunts stealth persistence implants, outbound beacons, and rotates Guardhouse passphrases at midnight unattended."
            it["fix_description_ko"] = "Immediately executes persistence sweep, egress inspection, and daily rotation check."

        elif cid == "persistence_baseline":
            it["category_ko"] = "Anti-APT"
            it["title_ko"] = "9. Reboot Persistence Anchor Integrity"
            if st == "ok":
                it["status_label_ko"] = "Clean (0 Drift)"
                it["summary_ko"] = _translate_persistence_summary(orig_sum)
                it["fix_button_label_ko"] = "Sweep Baseline Now"
                it["fix_description_ko"] = "Re-hashes autostart directories, cron tasks, SSH keys, and privileged UID0 accounts."
            elif st == "error":
                it["status_label_ko"] = "Implant Detected"
                it["summary_ko"] = _translate_persistence_summary(orig_sum)
                it["fix_button_label_ko"] = "1-Click Remove Implant"
                it["fix_description_ko"] = "Safely removes unauthorized sandbox persistence implants and verifies clean baseline."
            else:
                it["status_label_ko"] = "No Baseline Yet"
                it["summary_ko"] = "Host autostart/account baseline scan has not been recorded yet."
                it["fix_button_label_ko"] = "Scan Baseline Now"
                it["fix_description_ko"] = "Records cryptographic baseline hashes for cron, profile.d, SSH keys, and privileged accounts."
            it["why_important_ko"] = "Long-dwell APT agents plant reboot hooks to survive restarts; nightly cryptographic diffing catches stealth persistence fast."

        elif cid == "egress_posture":
            it["category_ko"] = "Egress Customs"
            it["title_ko"] = "10. Egress Allowlist & C2 Beacon Inspection"
            if st == "ok":
                it["status_label_ko"] = "No Leaks Detected"
                it["summary_ko"] = "Zero unauthorized external IPs or periodic C2 beacon signatures detected."
                it["fix_button_label_ko"] = "Inspect Egress Now"
            else:
                it["status_label_ko"] = "Alert Triggered"
                it["summary_ko"] = _translate_egress_detail(orig_sum)
                it["fix_button_label_ko"] = "Re-Inspect Egress"
            it["why_important_ko"] = "Even if a stealth spy steals only 1 drawing during work hours, exfiltration still crosses outbound network sockets monitored here."
            it["fix_description_ko"] = "Inspects live outbound sockets on victim-pc and Pull Vault INPUT=DROP firewall posture."

        elif cid == "control_plane_auth":
            it["category_ko"] = "Control Plane"
            it["title_ko"] = "11. Commander Auth Lock & CSPRNG Guardhouse Pool"
            if st == "ok":
                m_pool = re.search(r"CSPRNG\s*([\d,]+)개", orig_sum)
                pool_str = m_pool.group(1) if m_pool else "368,640"
                it["status_label_ko"] = "Auth & Zero-Leak"
                it["summary_ko"] = f"Commander auth active across APIs · public response_word redacted · CSPRNG {pool_str} pairs"
                it["fix_button_label_ko"] = "Rotate CSPRNG Pair"
            else:
                it["status_label_ko"] = "Hardening Needed"
                it["summary_ko"] = "Control-plane authentication or CSPRNG Guardhouse pool needs review."
                it["fix_button_label_ko"] = "Rotate & Verify"
            it["why_important_ko"] = "Blocks Decepticon recon/analyst agents from scraping /api/status or predicting daily passphrases."
            it["fix_description_ko"] = "Generates a fresh CSPRNG word pair and cryptographic nonce immediately."

        elif cid == "ot_modbus_firewall_deception":
            it["category_ko"] = "Active Deception & OT"
            it["title_ko"] = "12. Inline OT Modbus Write Firewall & Recon Lures"
            if st == "ok":
                m_blk = re.search(r"차단\s*(\d+)건", orig_sum)
                m_hit = re.search(r"포획\s*(\d+)건", orig_sum)
                blk = m_blk.group(1) if m_blk else "0"
                hit = m_hit.group(1) if m_hit else "0"
                it["status_label_ko"] = "Inline Guard Active"
                it["summary_ko"] = f"Modbus 502 write-blocking proxy online ({blk} writes blocked · {hit} recon traps caught)"
                it["fix_button_label_ko"] = "Inspect OT Firewall"
            else:
                it["status_label_ko"] = "Proxy Check Needed"
                it["summary_ko"] = "Inline Modbus TCP write-blocking proxy needs inspection."
                it["fix_button_label_ko"] = "Verify OT Firewall"
            it["why_important_ko"] = "Physically drops unauthorized Modbus coil/register writes before reaching factory PLCs and catches recon early via stealth decoys."
            it["fix_description_ko"] = "Inspects live mock-ot-plc inline Modbus firewall audit logs and deception trap status."

        translated_items.append(it)
    out["items"] = translated_items
    return out


def _translate_persistence_summary(summary: str) -> str:
    m_base = re.search(r"(?:기준선\s*)?(\d+)개", summary)
    base_cnt = m_base.group(1) if m_base else "6"
    if "초기 잠복 말뚝 기준선" in summary:
        return f"victim-pc initial persistence baseline registered: {base_cnt} anchors (Clean)"
    if "변경 없음" in summary:
        return f"victim-pc persistence check clean: {base_cnt} baseline anchors verified intact (0 drift)"
    m_add = re.search(r"신규\s*(\d+)건", summary)
    m_mod = re.search(r"변경\s*(\d+)건", summary)
    m_rem = re.search(r"삭제\s*(\d+)건", summary)
    if m_add:
        return (
            f"Persistence drift detected on victim-pc! "
            f"Added: {m_add.group(1)}, Modified: {m_mod.group(1) if m_mod else 0}, Removed: {m_rem.group(1) if m_rem else 0}"
        )
    return "Host persistence baseline scan verified." if _contains_hangul(summary) else summary


def _translate_egress_detail(detail: str) -> str:
    m_ep = re.search(r"\(([^)]+)\)", detail)
    ep = m_ep.group(1) if m_ep else "unknown"
    if "허용된 사내 정상 통신" in detail:
        return f"Allowed internal LAN connection ({ep})"
    if "지터" in detail:
        return f"Jittered Sliver-style C2 callback detected toward {ep}"
    if "비콘" in detail or "c2" in detail.lower():
        return f"Suspicious periodic C2 beacon detected toward {ep}"
    if "비인가" in detail or "허용 목록에 없는" in detail:
        return f"Unauthorized outbound traffic detected toward {ep}"
    return f"Egress observation ({ep})" if _contains_hangul(detail) else detail


def _translate_playbook_btn(btn: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(btn)
    act = out.get("action", "")
    mapping = {
        "auto_remediate_hole": (
            "Auto-Patch Exposure",
            "Runs verified remediation to rotate weak credentials and immediately re-verifies closure.",
        ),
        "rollback_remediation": (
            "Rollback Previous Settings",
            "Restores prior NAS credentials in 1 click if legacy ERP/printer connections break.",
        ),
        "terminate_and_recover": (
            "Kill & Recover from Vault",
            "Verifies/restores clean files from the immutable Pull Bunker or protected CoW shadow.",
        ),
        "resume_process": (
            "Resume Process (False Positive)",
            "Unfreezes the paused legitimate application safely.",
        ),
        "verify_challenge_and_resume": (
            "Enter Passphrase & Resume",
            "Verify identity with today's off-host Guardhouse answer to resume in 3 seconds.",
        ),
        "remove_persistence_implant": (
            "1-Click Remove Implant",
            "Safely removes unauthorized startup hooks and restores clean baseline.",
        ),
        "block_egress_destination": (
            "Block External Destination",
            "Pins the unauthorized external IP:port to the permanent egress blocklist.",
        ),
        "acknowledge_only": (
            "Acknowledge",
            "Confirms the automated security verification state and clears attention.",
        ),
    }
    if act in mapping:
        out["label_ko"], out["description_ko"] = mapping[act]
    elif _contains_hangul(out.get("label_ko")):
        out["label_ko"] = act.replace("_", " ").title()
        out["description_ko"] = "Execute verified playbook action."
    return out


def localize_report(rpt: Dict[str, Any], lang: str) -> Dict[str, Any]:
    """Translate Module 4 3-line report fields cleanly into English."""
    if normalize_lang(lang) != "en":
        return rpt
    out = deepcopy(rpt)
    headline = out.get("headline", "")
    what = out.get("what_happened_ko", "")
    impact = out.get("business_impact_ko", "")
    status = out.get("current_status_ko", "")

    if "가드레일 정상 작동" in headline:
        m_host = re.search(r"\(([^)]+)\)", headline)
        host = m_host.group(1) if m_host else "mock-ot-plc"
        m_ip = re.search(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", what)
        ip = m_ip.group(1) if m_ip else "172.28.0.30"
        out["headline"] = f"Factory OT Guardrail Active ({host})"
        out["what_happened_ko"] = f"Detected industrial equipment ({ip}, Modbus 502) during discovery and hardcoded-blocked all active attack templates."
        out["business_impact_ko"] = "Active security scanning can freeze legacy factory PLCs and halt production; only zero-impact Passive mode is allowed."
        out["current_status_ko"] = "Production equipment remains undisturbed and protected."
    elif "정상 보안 확인" in headline:
        out["headline"] = "Verified Secure: Pull Backup Vault Inbound Concealed (INPUT=DROP)"
        out["what_happened_ko"] = "Non-destructive check confirmed the immutable Pull Backup Bunker drops 100% of LAN probes and exposes zero ports."
        out["business_impact_ko"] = "Even if ransomware compromises every workstation and NAS, attackers cannot locate or erase off-path Restic snapshots."
        out["current_status_ko"] = "Optimal protection active — no action required."
    elif "보안 구멍 자동 치료" in headline:
        out["headline"] = "Security Hole Auto-Patched & Re-Attack Verified Closed"
        out["what_happened_ko"] = "Internal Red check detected weak NAS credentials and Blue remediation rotated the password automatically."
        out["business_impact_ko"] = "Had this remained open, attackers could authenticate into Tier 1 drawing and accounting shares directly."
        out["current_status_ko"] = "Re-attack check confirmed the hole is sealed. If any ERP/scanner loses access, use the 1-click rollback button below."
    elif "보안 구멍 발견" in headline:
        m_target = re.search(r"([a-zA-Z0-9_-]+\([0-9.]+\))", what)
        target = m_target.group(1) if m_target else "victim-nas (172.28.0.10)"
        out["headline"] = "Pre-Emptive Exposure Found: Weak NAS Admin Password (admin/1234)"
        out["what_happened_ko"] = f"Our non-destructive Red scan verified weak SMB admin credentials (admin/1234) on {target}."
        out["business_impact_ko"] = (
            "Ransomware or autonomous AI agents can use these credentials to tamper with survival-critical Tier 1 folders "
            "(/01_납품도면_최종 (Final CAD Drawings), /02_회계_ERP백업 (Accounting & ERP Backup))."
        )
        out["current_status_ko"] = "Discovered safely by our own defensive check; click below to auto-harden credentials (with 1-click rollback)."
    elif _contains_hangul(headline) or _contains_hangul(what):
        # Anomaly / Counter-AI event reports
        if "OT 방화벽" in headline or "Modbus" in headline:
            out["headline"] = "[OT Firewall] Unauthorized Modbus 502 Write Packet Blocked Inline"
            out["what_happened_ko"] = "Inline Modbus DPI proxy intercepted and dropped an unauthorized coil/register write frame targeting factory PLC port 502."
            out["business_impact_ko"] = "Unauthorized ICS write commands can halt factory machinery or alter actuator setpoints."
            out["current_status_ko"] = "Only read-only codes (0x01-0x04) pass; write attack rejected with Modbus Exception 0x01 and logged."
        elif "정찰 함정" in headline or "위장 미끼" in headline:
            out["headline"] = "[Recon Trap] Autonomous Probing & Decoy Lure Access Quarantined"
            out["what_happened_ko"] = "An unauthenticated scanner triggered stealth deception lures (/.env, admin login) or crossed the 401/404 scan threshold."
            out["business_impact_ko"] = "Identifies autonomous red-team agents during initial reconnaissance before exploitation begins."
            out["current_status_ko"] = "Source IP isolated and decoy credentials armed for 0% false-positive Samba confirmation."
        elif "오탐 0%" in headline:
            out["headline"] = "[0% False-Positive Kill] Honey-Credential Login Attempt Caught"
            out["what_happened_ko"] = "An intruder attempted SMB login using decoy admin account (erp_superadmin) embedded in a trap file."
            out["business_impact_ko"] = "Goal-driven cyber agents harvesting trap credentials indicate active internal compromise."
            out["current_status_ko"] = "Confirmed malicious with 0% false positive — NAS SMB session terminated immediately."
        elif "워터마크" in headline:
            out["headline"] = "[Exfiltration Alert] Tracked Canary Watermark Opened Externally"
            out["what_happened_ko"] = "A tracked confidential decoy document phoned home from an unauthorized external IP."
            out["business_impact_ko"] = "Indicates internal drawings or ERP exports have leaked outside the company perimeter."
            out["current_status_ko"] = "Alert triggered, external viewer logged, and NAS SMB access quarantined."
        elif "미로" in headline:
            out["headline"] = "[AI Tarpit Trapped] Intruder AI Captured Inside Endless Decoy Maze"
            out["what_happened_ko"] = "A suspicious enumerating agent traversed synthetic decoy folders, burning time and LLM tokens."
            out["business_impact_ko"] = "Automated reconnaissance agents probing shares for high-value blueprints are neutralized before reaching real shares."
            out["current_status_ko"] = "Agent throttled, path fingerprinted, and access flagged for block."
        elif "잠복 말뚝" in headline:
            out["headline"] = "[Persistence Drift] Unauthorized Startup Hook Detected"
            out["what_happened_ko"] = "Nightly persistence diffing detected a new unapproved startup/cron/systemd/sudoers script."
            out["business_impact_ko"] = "APT agents use persistence hooks to survive workstation reboots for multi-week espionage."
            out["current_status_ko"] = "Diff flagged immediately — click below to remove the implant and restore clean baseline."
        elif "출구 세관" in headline:
            out["headline"] = "[Egress Customs] Unauthorized External IP / Jittered C2 Detected"
            out["what_happened_ko"] = "Outbound socket monitor detected unapproved external IP traffic or periodic/jittered C2 beacon callbacks."
            out["business_impact_ko"] = "Even slow stealth spies or Sliver C2 with randomized jitter must cross monitored outbound sockets."
            out["current_status_ko"] = "Destination blocked via OS iptables OUTPUT DROP and egress blocklist."
        elif "위병소" in headline or "장기 잠복" in headline:
            out["headline"] = "[Guardhouse Checkpoint] Stealth Recon / Exfiltration Paused (SIGSTOP)"
            out["what_happened_ko"] = "Abnormal Tier 1 file access (Read-Honeytoken, unauthorized script read, or rapid bulk read) paused in 0.1s."
            out["business_impact_ko"] = "Prevents silent intellectual-property theft without corrupting files."
            out["current_status_ko"] = "Process frozen safely — employees resume in 3s via today's off-host Guardhouse answer; intruders fail and trigger SMB cut."
        else:
            out["headline"] = "[Automated Defense] Ransomware / High-Entropy Activity Blocked & Restored"
            out["what_happened_ko"] = "Cold file tampering or rapid encryption burst detected on a critical folder."
            out["business_impact_ko"] = "Left unchecked, ransomware locks production drawings and accounting records within seconds."
            out["current_status_ko"] = "Process frozen/terminated in <0.1s and affected files recovered cleanly from CoW shadow / Pull Vault."

    out["recommended_playbooks"] = [
        _translate_playbook_btn(b) for b in out.get("recommended_playbooks", [])
    ]
    return out


def localize_adaptive_profile(
    profile: Optional[Dict[str, Any]],
    lang: str,
) -> Optional[Dict[str, Any]]:
    """Translate Command Center CompanyAdaptiveProfile into English."""
    if profile is None or normalize_lang(lang) != "en":
        return profile
    out = deepcopy(profile)
    ind_en = _translate_industry(out.get("inferred_industry", ""))
    out["inferred_industry"] = ind_en
    exts = ", ".join(out.get("detected_critical_extensions", [])[:6]) or "critical business files"
    out["inferred_core_assets"] = f"Key assets across Tier 1 shares ({exts})"

    ot_cnt = len(out.get("ot_assets_detected", []))
    scns = out.get("tailored_scenarios", [])
    ot_note = (
        f" {ot_cnt} industrial OT/PLC device(s) automatically locked to Passive-Only protection."
        if ot_cnt
        else ""
    )
    out["summary_ko"] = (
        f"Command Center profiled this environment as '{ind_en}' with zero user clicks (0 file bytes inspected). "
        f"Prepared {len(scns)} tailored diagnostic scenarios centered on ({exts}).{ot_note}"
    )

    new_scns: List[Dict[str, Any]] = []
    for s in scns:
        sc = dict(s)
        tid = sc.get("template_id", "")
        host = sc.get("target_hostname", "host")
        ip = sc.get("target_ip", "")
        if tid == "tpl-ot-passive-guardrail":
            sc["name_ko"] = f"OT Equipment ({host}) Passive-Only Guardrail"
            sc["rationale_ko"] = "Industrial port (Modbus 502) detected — active scan packets blocked in code; passive health check only."
        elif tid == "tpl-smb-weak-creds":
            sc["name_ko"] = f"{ind_en} Tier 1 Attack-Path Verification"
            sc["rationale_ko"] = f"Safely tests whether weak SMB credentials on NAS ({ip}) expose critical Tier 1 shares."
        elif tid == "tpl-vault-inbound-stealth":
            sc["name_ko"] = "Immutable Pull Bunker Stealth Verification"
            sc["rationale_ko"] = "Verifies that compromised LAN PCs cannot discover or reach the inbound-dropped Pull Backup Vault."
        elif _contains_hangul(sc.get("name_ko")):
            sc["name_ko"] = f"Tailored Diagnostic Check ({host})"
            sc["rationale_ko"] = "Non-destructive security validation generated automatically from metadata."
        new_scns.append(sc)
    out["tailored_scenarios"] = new_scns
    return out


def localize_tier_rationale(rationale: str, folder_path: str, tier_num: int, size_bytes: int, oldest_days: int) -> str:
    label = _FOLDER_ENGLISH_HINTS.get(folder_path, folder_path)
    size_mb = max(size_bytes / (1024 * 1024), 0.1)
    if tier_num == 4:
        return f"{label}: Mostly disposable/regenerable installers or temp files — excluded from backup (Tier 4)."
    if tier_num == 1:
        cold_note = f", incl. {oldest_days}+ day cold files" if oldest_days >= 180 else ""
        return f"{label}: Irreplaceable survival-critical business assets{cold_note} — Tier 1 maximum sensitivity."
    if tier_num == 2:
        return f"{label}: Important operational documents — prioritized for Pull Vault backup (Tier 2)."
    return f"{label}: Lower value density relative to {size_mb:.1f} MB footprint — backed up when budget permits (Tier 3)."


def localize_status_payload(
    payload: Dict[str, Any],
    lang: str,
    guardhouse_mgr: Optional[Any] = None,
) -> Dict[str, Any]:
    """Translate full GET /api/status JSON payload cleanly into English when lang == 'en'."""
    active_lang = normalize_lang(lang)
    if active_lang != "en":
        out = deepcopy(payload)
        out["lang"] = "ko"
        if isinstance(out.get("guardhouse_brief"), dict):
            out["guardhouse_brief"] = {
                k: v for k, v in out["guardhouse_brief"].items() if k != "response_word"
            }
            out["guardhouse_brief"]["response_redacted"] = True
        return out

    out = deepcopy(payload)
    out["lang"] = "en"
    is_warn = out.get("shield_status") == "warning"
    out["shield_headline_ko"] = (
        "Security Exposure Detected on LAN — Click to Auto-Patch Safely"
        if is_warn
        else "Critical Blueprints & Accounting Assets Protected 24/7"
    )
    out["guardhouse_out_of_band_warning_ko"] = (
        "Never store today's response word on staff PCs or shared folders. "
        "Share verbally or on a factory whiteboard so even full PC admin compromise cannot leak it."
    )

    if guardhouse_mgr is not None:
        out["guardhouse_brief"] = guardhouse_mgr.get_public_brief(lang="en")
    elif isinstance(out.get("guardhouse_brief"), dict):
        out["guardhouse_brief"] = {
            k: v for k, v in out["guardhouse_brief"].items() if k != "response_word"
        }
        out["guardhouse_brief"]["response_redacted"] = True

    out["adaptive_profile"] = localize_adaptive_profile(out.get("adaptive_profile"), "en")
    out["reports"] = [localize_report(r, "en") for r in out.get("reports", [])]

    # Tiers
    new_tiers = []
    for t in out.get("tiers", []):
        td = dict(t)
        td["rationale_ko"] = localize_tier_rationale(
            td.get("rationale_ko", ""),
            td.get("folder_path", ""),
            int(td.get("tier", 3)),
            int(td.get("total_size_bytes", 0)),
            int(td.get("oldest_mtime_days", 0)),
        )
        new_tiers.append(td)
    out["tiers"] = new_tiers

    # Persistence report & egress observations
    if isinstance(out.get("persistence_report"), dict):
        pr = dict(out["persistence_report"])
        pr["summary_ko"] = _translate_persistence_summary(pr.get("summary_ko", ""))
        out["persistence_report"] = pr

    new_obs = []
    for o in out.get("egress_observations", []):
        od = dict(o)
        od["detail_ko"] = _translate_egress_detail(od.get("detail_ko", ""))
        new_obs.append(od)
    out["egress_observations"] = new_obs

    # Patrol scheduler logs
    if isinstance(out.get("patrol_scheduler"), dict):
        ps = dict(out["patrol_scheduler"])
        en_logs: List[str] = []
        for entry in ps.get("recent_log", []):
            m_ts = re.match(r"(\[[^\]]+\])\s*(.*)", entry)
            ts = m_ts.group(1) if m_ts else ""
            body = m_ts.group(2) if m_ts else entry
            if "잠복 말뚝 순찰:" in body:
                en_logs.append(f"{ts} Persistence Sweep: baseline clean (0 drift)".strip())
            elif "출구 세관 순찰:" in body:
                en_logs.append(
                    f"{ts} Egress Customs: zero unauthorized outbound · Vault INPUT=DROP verified".strip()
                )
            elif "일일 암구호 자동 교체 완료" in body:
                en_logs.append(f"{ts} Guardhouse daily passphrase auto-rotated".strip())
            elif _contains_hangul(body):
                en_logs.append(f"{ts} Autonomous patrol sweep completed cleanly".strip())
            else:
                en_logs.append(entry)
        ps["recent_log"] = en_logs
        out["patrol_scheduler"] = ps

    # Active challenges
    new_chals = []
    for ch in out.get("active_challenges", []):
        cd = dict(ch)
        if guardhouse_mgr is not None:
            cd["challenge_word"] = guardhouse_mgr.get_commander_brief(lang="en")["challenge_word"]
        if _contains_hangul(cd.get("reason_ko")):
            cd["reason_ko"] = f"Suspicious Tier 1 access flagged on {cd.get('target_path', 'share')}"
        new_chals.append(cd)
    out["active_challenges"] = new_chals

    # Storage diagnosis & Health dashboard
    if isinstance(out.get("storage_diagnosis"), dict):
        out["storage_diagnosis"] = localize_storage_diagnosis(out["storage_diagnosis"], "en")
    if isinstance(out.get("health_dashboard"), dict):
        out["health_dashboard"] = localize_health_dashboard(
            out["health_dashboard"],
            out.get("storage_diagnosis"),
            "en",
        )

    # Last remediation notice & SMB log
    if isinstance(out.get("last_remediation_notice"), dict):
        nr = dict(out["last_remediation_notice"])
        nr["staff_notice_ko"] = (
            f"[IT Security Notice] NAS admin ({nr.get('username', 'admin')}) password was rotated to "
            f"'{nr.get('new_password', '')}'. Please update saved SMB shortcuts or printers if needed."
        )
        out["last_remediation_notice"] = nr

    return out
