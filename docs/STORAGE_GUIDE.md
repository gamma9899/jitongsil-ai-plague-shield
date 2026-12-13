# 💾 NAS-less Safe-Zone & Budget Storage Hardware Guide (`STORAGE_GUIDE`)

🇺🇸 **English** | 🇰🇷 [한국어](STORAGE_GUIDE.ko.md) | [🏠 README](../README.md)

> **Key Question**: *"Our small office only has 1 or 2 PCs and no dedicated NAS or backup server. Does ransomware protection break down for us?"*  
> **Honest Answer**: No. Even with zero extra hardware, SME Immune System immediately provisions a **Local Immutable Safe-Zone Vault** on existing spare disk headroom using OS directory isolation (`0700`) + read-only sealing (`0444/0555`) + cryptographic **SHA-256 verification** to block standard malware/ransomware encryption.  
> At the same time, the advisor runs an honest physical-disk diagnostic (`st_dev` collision, workstation count, free headroom) and triggers a clear **Hardware Purchase Advisory** with step-by-step post-purchase setup *only* when physical separation genuinely improves survivability.

---

## 1. Honest Protection Comparison Matrix

| Backup Storage Architecture | Upfront Hardware Cost | Stops User-Level Ransomware / Tampering | Survives Disk Failure, Fire, or Full Host `root` Compromise | Best Suited For |
| :--- | :---: | :--- | :--- | :--- |
| **A. Local Immutable Safe-Zone** (`Existing Disk`) | **\$0** (uses spare SSD/HDD space) | **Strong** (`0700` dir lock + `0444/0555` write stripping + SHA-256 tamper checks) | **Limited** (source & vault share the same physical SSD/HDD) | 1–3 person offices needing immediate defense before buying hardware |
| **B. Local Safe-Zone + 2 Rotating Offline USB Drives** *(or Cloud Object Lock)* | **Under \$80** *(or \$5–\$10/mo)* | **Very Strong** | **Very Strong** (unplugged offline drives or WORM cloud buckets cannot be encrypted remotely) | Budget-conscious offices wanting true physical air-gapping |
| **C. Low-Power Intel N100 Mini-PC / 2-Bay NAS Pull Bunker** | **\$200–\$280** | **Maximum** (`INPUT=DROP` firewall drops all inbound probes + `vault_ro` Pull) | **Maximum** (even if every PC & NAS gets wiped, off-path bunker snapshots survive 100%) | Workshops, factories, and 3+ PC offices storing irreplaceable blueprints/ERP DBs |

---

## 2. How the Local Immutable Safe-Zone Works (`core-agents/storage_advisor/`)

When no dedicated Pull NAS is present, the Safe-Zone engine stacks three OS & cryptographic barriers:

1. **Ownership & Path Isolation (`chmod 0700`)**: Locks the vault root (`sandbox/local_safe_zone` in sandbox mode) so guest accounts and unprivileged background processes cannot browse snapshot structures.
2. **Read-Only Kernel Seal (`chmod 0444` files / `chmod 0555` directories)**: Immediately after copying Tier 1 files, write permissions are stripped across every file and directory. If user-level ransomware, scripts, or editors attempt to modify or encrypt them, the OS kernel throws `PermissionError`.
3. **SHA-256 Tamper Manifest (`manifest.json`)**: Computes per-file SHA-256 digests and an aggregate manifest checksum. Clicking **`Verify SHA-256 Integrity`** (or Item 4 in the Health tab) detects even a 1-byte modification or missing snapshot file immediately.

> **Live Preview Tip**: The default Docker demo boots with the `sme-backup-vault` Pull Bunker enabled. Turn on **`NAS-less Small Office Preview: ON`** in the `Health & Per-Item Control Center` tab (or set `SIMULATE_NO_NAS=true` in `.env`) to inspect the hardware purchase advisory, create a `0444/0555` Local Safe-Zone snapshot, and verify SHA-256 integrity live.

![NAS-less Small Office Advisor displaying hardware warning banner and active SHA-256 Local Safe-Zone](images/en/06-nasless-safe-zone-advisor.png)
*Live UI capture: `SIMULATE_NO_NAS=true` mode showing the amber hardware advisory banner alongside a `Sealed & Active` (`0444/0555 Sealed`, `Verified 100%`) Local Immutable Safe-Zone Vault.*

---

## 3. Exact 4 Signals That Trigger the Hardware Purchase Alert

[`diagnose_storage_environment`](../core-agents/storage_advisor/advisor.py) never shows upsell spam — it raises `purchase_alert_required = true` strictly when one or more structural risks exist:

1. **No Dedicated Pull Bunker (or `INPUT=DROP` Disabled)**: Backups are directly reachable over the LAN from workstations.
2. **Single Physical Disk Collision (`st_dev` Match)**: Tier 1 source folders and backup snapshots reside on the same physical SSD/HDD — vulnerable to disk death, power surge, or fire.
3. **Free Space Below Safety Margin**: Remaining capacity is less than `3x` Tier 1 data size (or under `512 MB`), risking snapshot exhaustion.
4. **3+ Workstations Detected (`pc_count >= 3`)**: Multiple computers sharing blueprints and databases need a centralized, unattended Pull Bunker rather than per-PC local vaults.

---

## 4. Step-by-Step Setup After Purchasing Hardware (Zero Guesswork)

Scroll to the bottom of `Health & Per-Item Control Center` to view your tailored 3-tier hardware cards and follow-along installation steps:

![Budget-Tiered Backup Hardware and Post-Purchase Setup Guide UI cards](images/en/07-storage-hardware-guide.png)
*Live UI capture: `$0 (Apply Now)`, `Under $80 (Budget Air-Gap)`, and `$200-$280 (Recommended 24/7 Bunker)` setup cards.*

### Option 1 — \$0 (Apply Now): Start Immediately on Existing Free Disk Space
1. Open `http://127.0.0.1:8000/?lang=en` -> switch to **`Health & Per-Item Control Center`**.
2. Click **`Create Local Safe-Zone`** inside the Storage Advisor panel.
3. Confirm **`0444/0555 Sealed`** and **`Verified 100%`** badges turn emerald green.
4. Click **`Verify SHA-256 Integrity`** at least monthly (or let 24/7 Patrol inspect automatically).

### Option 2 — Under \$80: Rotating Offline USB 3.0 Drives *(or Immutable Cloud)*
> **Example Kit**: 2x 2 TB USB 3.0 external drives (kept disconnected when idle)
1. Plug USB Drive `#1`, copy your sealed Local Safe-Zone `snapshots/` directory (or Restic repo) onto it, and **Safely Eject Hardware** before storing it in a locked drawer.
2. Next week, rotate with USB Drive `#2`. *(Even if live ransomware wipes an attached drive during backup day, last week's disconnected drive survives 100% intact.)*
3. Alternatively, target a Restic repository at an S3-compatible bucket with **Object Lock (WORM retention)** enabled (e.g., Backblaze B2 or Cloudflare R2) to block remote deletion mathematically.

### Option 3 — \$200–\$280 (Recommended 24/7 Bunker): Intel N100 Mini-PC or Entry 2-Bay NAS
> **Example Hardware**: Intel N100 Mini-PC (16 GB RAM / 1 TB NVMe SSD) + Ubuntu Server LTS *(runs headless near your router; draws ~6–10 W)*.
1. **Connect to Router**: Plug the N100 Mini-PC or NAS directly into an open LAN port on your office router (no monitor/keyboard needed after initial install).
2. **Assign Static LAN IP**: Reserve a fixed IP (e.g., `192.168.0.40`) inside your router's DHCP reservation table.
3. **Create Read-Only Share Account (`vault_ro`)**: Configure a strictly read-only SMB user (`vault_ro`) on office file shares so the bunker pulls files without ever writing back.
4. **Lock Inbound Firewall (`INPUT=DROP`) & Run `backup-vault/`**: Deploy `backup-vault/` on the dedicated box with inbound packets dropped — workstations literally cannot see or attack the bunker on the network.
5. **Connect to Dashboard**: Set `BACKUP_VAULT_IP=192.168.0.40` in `.env` and click **`Re-Check All Status`** in the Health tab to verify your Storage Resilience score climbs to **96 / 100 (`Optimal: Dedicated Pull Bunker`)**.
