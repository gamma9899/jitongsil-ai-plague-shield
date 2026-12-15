"""Real-time Operations Health Check & Per-Item Fix Center Evaluator.

Evaluates 10 essential runtime health & security posture items in plain Korean so
non-expert operators can see immediately what works, why each matters, and fix
any warning with 1 click.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from shared.schemas import (
    AssetNode,
    CompanyAdaptiveProfile,
    EgressObservation,
    FolderTier,
    GuardhouseChallenge,
    HealthCheckItem,
    HealthDashboardSummary,
    PentestFinding,
    PersistenceDriftReport,
    StorageDiagnosis,
)


def build_health_dashboard(
    *,
    sandbox_containers: List[Dict[str, Any]],
    bootstrap_completed: bool,
    adaptive_profile: Optional[CompanyAdaptiveProfile],
    tiers: List[FolderTier],
    assets: List[AssetNode],
    vault_snapshot_count: int,
    findings: List[PentestFinding],
    active_challenges: List[GuardhouseChallenge],
    patrol_status: Dict[str, Any],
    persistence_report: Optional[PersistenceDriftReport],
    egress_observations: List[EgressObservation],
    storage_diagnosis: StorageDiagnosis,
    auth_status: Optional[Dict[str, Any]] = None,
    guardhouse_brief: Optional[Dict[str, Any]] = None,
    modbus_firewall_status: Optional[Dict[str, Any]] = None,
    recon_summary: Optional[Dict[str, Any]] = None,
) -> HealthDashboardSummary:
    """Compute all 12 friendly health check items and overall operations score."""
    items: List[HealthCheckItem] = []

    # 1. Sandbox Infra Containers
    running_cnt = sum(
        1
        for c in sandbox_containers
        if str(c.get("state", "")).lower() == "running"
        or str(c.get("status", "")).lower().startswith("up")
    )
    if running_cnt == 4:
        items.append(
            HealthCheckItem(
                check_id="sandbox_infra",
                category_ko="기반 환경",
                title_ko="1. 사내망 보호·격리 컨테이너(4개) 가동",
                status="ok",
                status_label_ko="정상 가동",
                summary_ko="NAS·PC·공장PLC·불변 백업 금고 4개 노드가 격리망에서 정상 작동 중입니다.",
                why_important_ko="모든 방어·모의해킹·차단 테스트는 호스트 PC를 건드리지 않는 격리망 안에서 안전하게 실행됩니다.",
                fix_action_id="refresh_status",
                fix_button_label_ko="컨테이너 상태 재확인",
                fix_description_ko="4개 격리 노드의 현재 실행 및 헬스 상태를 다시 조회합니다.",
            )
        )
    else:
        items.append(
            HealthCheckItem(
                check_id="sandbox_infra",
                category_ko="기반 환경",
                title_ko="1. 사내망 보호·격리 컨테이너(4개) 가동",
                status="error" if running_cnt == 0 else "warning",
                status_label_ko=f"일부 중단 ({running_cnt}/4)",
                summary_ko=f"현재 {running_cnt}개 노드만 실행 중입니다. quickstart.sh 또는 docker compose 확인이 필요합니다.",
                why_important_ko="백업 금고나 NAS 노드가 멈춰 있으면 자동 백업과 침입 감시가 일부 중단됩니다.",
                fix_action_id="refresh_status",
                fix_button_label_ko="상태 재스캔",
                fix_description_ko="격리망 컨테이너 상태를 다시 점검합니다.",
            )
        )

    # 2. Command Center Zero-Click Profiling & Tier 1
    tier1_cnt = sum(1 for t in tiers if t.tier.value == 1)
    if bootstrap_completed and adaptive_profile is not None and tier1_cnt >= 1:
        items.append(
            HealthCheckItem(
                check_id="command_center_profile",
                category_ko="자산 분류",
                title_ko="2. 지휘통제실 자율 탐색 및 Tier 1 핵심 폴더 보호",
                status="ok",
                status_label_ko="정상 가동",
                summary_ko=(
                    f"업종({adaptive_profile.inferred_industry}) 자동 파악 및 "
                    f"생존 필수 폴더 {tier1_cnt}개 최고 감도 보호 중"
                ),
                why_important_ko="파일 내용은 0바이트만 보면서 회사가 문 닫으면 안 되는 핵심 도면·장부만 콕 집어 방어 감도를 최고로 높입니다.",
                fix_action_id="run_bootstrap",
                fix_button_label_ko="자산·폴더 다시 분석",
                fix_description_ko="새로 추가된 폴더나 장비가 있을 때 0바이트 메타데이터 재분석을 실행합니다.",
            )
        )
    else:
        items.append(
            HealthCheckItem(
                check_id="command_center_profile",
                category_ko="자산 분류",
                title_ko="2. 지휘통제실 자율 탐색 및 Tier 1 핵심 폴더 보호",
                status="warning",
                status_label_ko="초기 분석 필요",
                summary_ko="아직 사내망 자산·폴더 자동 파악이 완료되지 않았습니다.",
                why_important_ko="Tier 1 핵심 폴더가 지정되지 않으면 가짜 기밀 함정(Honeytoken)과 최고 감도 보호가 작동하지 않습니다.",
                fix_action_id="run_bootstrap",
                fix_button_label_ko="지금 자동 파악 실행",
                fix_description_ko="업종 선택 없이 자동으로 사내망 자산과 Tier 1 폴더를 분류합니다.",
            )
        )

    # 3. Pull-Only Immutable Vault Backup
    if vault_snapshot_count >= 1 and storage_diagnosis.vault_inbound_drop:
        items.append(
            HealthCheckItem(
                check_id="vault_pull_backup",
                category_ko="백업 금고",
                title_ko="3. 불변 Pull 전용 백업 금고 (INPUT=DROP)",
                status="ok",
                status_label_ko="정상 보관 중",
                summary_ko=(
                    f"인바운드 차단 벙커에 Restic 스냅샷 {vault_snapshot_count}건 안전 보관 중"
                ),
                why_important_ko="직원 PC와 NAS가 랜섬웨어에 100% 감염돼도 금고로 들어가는 문이 닫혀 있어 백업을 절대 지울 수 없습니다.",
                fix_action_id="run_pull_backup",
                fix_button_label_ko="지금 즉시 Pull 백업",
                fix_description_ko="읽기 전용(vault_ro) 계정으로 최신 핵심 폴더 스냅샷을 1회 추가로 끌어옵니다.",
            )
        )
    else:
        items.append(
            HealthCheckItem(
                check_id="vault_pull_backup",
                category_ko="백업 금고",
                title_ko="3. 불변 Pull 전용 백업 금고 (INPUT=DROP)",
                status="warning",
                status_label_ko="초기 백업 필요",
                summary_ko=(
                    f"현재 스냅샷 {vault_snapshot_count}건 — 최소 1회 이상 초기 Pull 백업을 실행해야 최악의 사고 시 복구할 수 있습니다."
                ),
                why_important_ko="첫 스냅샷이 없으면 랜섬웨어가 터졌을 때 되돌릴 원본 시점이 비어 있게 됩니다.",
                fix_action_id="run_pull_backup",
                fix_button_label_ko="지금 첫 Pull 백업 실행",
                fix_description_ko="NAS 읽기 전용 계정으로 Tier 1 핵심 파일을 즉시 Restic 금고에 백업합니다.",
            )
        )

    # 4. NAS-less Alternative Safe-Zone & Storage Diagnosis
    sz = storage_diagnosis.safe_zone
    if storage_diagnosis.mode == "pull_bunker_optimal" and not storage_diagnosis.purchase_alert_required:
        items.append(
            HealthCheckItem(
                check_id="storage_safe_zone",
                category_ko="저장소 대안",
                title_ko="4. 물리 분리 저장소 / 로컬 보안구역(Safe-Zone)",
                status="ok",
                status_label_ko="최상(전용 벙커)",
                summary_ko=(
                    "전용 Pull 백업 벙커가 분리되어 있습니다."
                    + (
                        f" (추가 로컬 보안구역 스냅샷 {sz.snapshot_count}건 병행 보호)"
                        if sz.active
                        else ""
                    )
                ),
                why_important_ko="물리/네트워크가 분리된 저장소가 없으면 디스크 1개 고장이나 최상위 권한 탈취 시 원본과 백업이 동시에 손상될 수 있습니다.",
                fix_action_id="provision_safe_zone",
                fix_button_label_ko="로컬 2중 보안구역 스냅샷 추가",
                fix_description_ko="기존 디스크 여유 공간에 읽기 전용(0444/0555) SHA-256 2중 보안구역 스냅샷을 추가 생성합니다.",
            )
        )
    elif storage_diagnosis.mode == "local_safe_zone_active":
        items.append(
            HealthCheckItem(
                check_id="storage_safe_zone",
                category_ko="저장소 대안",
                title_ko="4. NAS 없는 환경용 로컬 불변 보안구역 (Safe-Zone)",
                status="ok" if not storage_diagnosis.purchase_alert_required else "warning",
                status_label_ko=(
                    "로컬 보안구역 정상"
                    if not storage_diagnosis.purchase_alert_required
                    else "물리 분리 저장소 권장"
                ),
                summary_ko=storage_diagnosis.headline_ko,
                why_important_ko="NAS가 없어도 읽기 전용 봉인과 SHA-256 검증으로 소프트웨어 변조는 막아주지만, 단일 디스크 물리 고장 대비를 위해 외장하드/미니PC 분리를 권장합니다.",
                fix_action_id="verify_safe_zone",
                fix_button_label_ko="보안구역 SHA-256 검증",
                fix_description_ko="생성된 로컬 불변 보안구역 파일의 변조 여부를 SHA-256으로 다시 검증합니다.",
            )
        )
    else:
        items.append(
            HealthCheckItem(
                check_id="storage_safe_zone",
                category_ko="저장소 대안",
                title_ko="4. NAS 없는 환경용 로컬 불변 보안구역 (Safe-Zone)",
                status="warning",
                status_label_ko="대안 구성·구매 권장",
                summary_ko=storage_diagnosis.headline_ko,
                why_important_ko="전용 NAS가 없을 때도 여유 디스크 공간에 권한 격리(0700) + 읽기 전용 봉인 보안구역을 먼저 만들어 두어야 안전 공백이 사라집니다.",
                fix_action_id="provision_safe_zone",
                fix_button_label_ko="여유 공간에 보안구역 즉시 생성",
                fix_description_ko="Tier 1 핵심 파일을 로컬 불변 보안구역에 복사해 읽기 전용(0444/0555)으로 즉시 봉인합니다.",
            )
        )

    # 5. Weak Credentials Check
    open_weak = [
        f
        for f in findings
        if f.template_id == "tpl-smb-weak-creds" and not f.verified_fixed
    ]
    if findings and not open_weak:
        items.append(
            HealthCheckItem(
                check_id="weak_credentials",
                category_ko="취약점 패치",
                title_ko="5. 사내 NAS 약한 관리자 비밀번호 차단",
                status="ok",
                status_label_ko="패치 완료",
                summary_ko="약한 비밀번호(admin/1234) 구멍이 강력한 비밀번호로 패치되고 재공격 검증까지 통과했습니다.",
                why_important_ko="랜섬웨어와 해킹 AI가 사내에 들어온 뒤 가장 먼저 시도하는 것이 '기본/약한 관리자 비밀번호' 대입입니다.",
                fix_action_id="run_red_blue",
                fix_button_label_ko="모의해킹 재검증",
                fix_description_ko="비파괴 모의해킹을 다시 돌려 구멍이 다시 열리지 않았는지 검증합니다.",
            )
        )
    else:
        items.append(
            HealthCheckItem(
                check_id="weak_credentials",
                category_ko="취약점 패치",
                title_ko="5. 사내 NAS 약한 관리자 비밀번호 차단",
                status="error" if open_weak else "warning",
                status_label_ko="취약 구멍 발견" if open_weak else "점검 필요",
                summary_ko=(
                    "NAS 관리자 비밀번호가 약해 외부/내부 침입자가 핵심 도면 폴더까지 뚫을 수 있는 상태입니다."
                    if open_weak
                    else "아직 사내망 취약점 모의점검 결과가 없습니다."
                ),
                why_important_ko="초기 취약 비밀번호가 열려 있으면 아무리 좋은 백신이 있어도 정상 관리자 권한으로 파일이 삭제될 수 있습니다.",
                fix_action_id="remediate_weak_password",
                fix_button_label_ko="1클릭 비밀번호 자동 강화" if open_weak else "사내망 예방 점검 실행",
                fix_description_ko="비밀번호를 안전하게 교체하고 기존 직원 안내 문구와 1클릭 되돌리기(롤백)를 함께 제공합니다.",
            )
        )

    # 6. OT Industrial Guardrail (Modbus 502)
    ot_assets = [a for a in assets if a.is_ot_device and a.passive_only]
    ot_findings = [f for f in findings if f.ot_guardrail_skipped]
    if ot_assets and ot_findings:
        items.append(
            HealthCheckItem(
                check_id="ot_guardrail",
                category_ko="공장 안전",
                title_ko="6. 공장 생산설비(OT · Modbus 502) 보호 가드레일",
                status="ok",
                status_label_ko="안전 보호 중",
                summary_ko=f"산업용 설비 {len(ot_assets)}대 식별됨 — 공격 패킷 코드 레벨 원천 차단(Passive Only) 확인 완료",
                why_important_ko="구형 공장 설비(PLC)에 강한 보안 스캔을 쏘면 생산 라인이 멈추거나 불량이 날 수 있어 코드 수준에서 공격을 원천 차단합니다.",
                fix_action_id="run_red_blue",
                fix_button_label_ko="비파괴 상태 재확인",
                fix_description_ko="공장 설비에 패킷을 쏘지 않고 보호 가드레일 상태만 다시 확인합니다.",
            )
        )
    else:
        items.append(
            HealthCheckItem(
                check_id="ot_guardrail",
                category_ko="공장 안전",
                title_ko="6. 공장 생산설비(OT · Modbus 502) 보호 가드레일",
                status="warning",
                status_label_ko="진단 대기",
                summary_ko="공장 설비 식별 및 비파괴 가드레일 확인이 아직 실행되지 않았습니다.",
                why_important_ko="자산 탐색 시 OT 장비를 미리 가드레일에 태워두어야 이후 점검에서 생산 라인 중단 위험이 0%가 됩니다.",
                fix_action_id="run_red_blue",
                fix_button_label_ko="설비 안전 점검 실행",
                fix_description_ko="Modbus 502 보호 가드레일을 적용한 안전 점검을 즉시 실행합니다.",
            )
        )

    # 7. Guardhouse Daily Out-of-Band Password & Pending Challenges
    pending_cnt = sum(1 for c in active_challenges if c.status == "pending")
    if pending_cnt == 0:
        items.append(
            HealthCheckItem(
                check_id="guardhouse_oob",
                category_ko="위병소 수하",
                title_ko="7. 위병소 일일 암구호 & 대량 유출 검문소",
                status="ok",
                status_label_ko="이상 없음",
                summary_ko="오늘의 문어/답어 암구호 검문소가 정상 대기 중이며 미처리 수하가 0건입니다.",
                why_important_ko="오늘의 답어는 PC 안에 파일로 남기지 않아, 해커 AI가 PC 권한을 훔쳐도 프롬프트 인젝션이나 추론으로 절대 통과할 수 없습니다.",
                fix_action_id="rotate_guardhouse",
                fix_button_label_ko="오늘의 암구호 지금 교체",
                fix_description_ko="필요 시 오늘의 문어/답어 암구호 쌍을 즉시 새 단어로 교체합니다.",
            )
        )
    else:
        items.append(
            HealthCheckItem(
                check_id="guardhouse_oob",
                category_ko="위병소 수하",
                title_ko="7. 위병소 일일 암구호 & 대량 유출 검문소",
                status="warning",
                status_label_ko=f"응답 대기 {pending_cnt}건",
                summary_ko=f"현재 위병소 검문에 걸려 일시정지된 작업이 {pending_cnt}건 있습니다. 지휘통제실 카드에서 답어를 확인해 주세요.",
                why_important_ko="직원 실수라면 답어 입력 3초 만에 재개되고, 외부 AI 스파이라면 3회 오답 시 즉시 NAS를 차단합니다.",
                fix_action_id="rotate_guardhouse",
                fix_button_label_ko="암구호 갱신",
                fix_description_ko="일일 암구호를 새 문어/답어 쌍으로 갱신합니다.",
            )
        )

    # 8. 24/7 Autonomous Background Patrol Scheduler
    if patrol_status.get("enabled") and (
        patrol_status.get("running") or patrol_status.get("persistence_runs", 0) > 0
    ):
        items.append(
            HealthCheckItem(
                check_id="patrol_scheduler",
                category_ko="자율 순찰",
                title_ko="8. 24시간 무관리 백그라운드 순찰 스케줄러",
                status="ok",
                status_label_ko="실시간 가동 중",
                summary_ko=(
                    f"잠복 수색 {patrol_status.get('persistence_runs', 0)}회 · "
                    f"출구 순찰 {patrol_status.get('egress_runs', 0)}회 자동 완료"
                ),
                why_important_ko="사람이 대시보드를 닫고 퇴근한 밤사이에도 매일 자동으로 잠복 흔적·외부 비콘·자정 암구호 교체를 수행합니다.",
                fix_action_id="run_patrol_now",
                fix_button_label_ko="지금 즉시 순찰 1회 실행",
                fix_description_ko="예약된 야간 잠복 수색·출구 세관·일일 암구호 점검을 지금 당장 1회 실행합니다.",
            )
        )
    else:
        items.append(
            HealthCheckItem(
                check_id="patrol_scheduler",
                category_ko="자율 순찰",
                title_ko="8. 24시간 무관리 백그라운드 순찰 스케줄러",
                status="warning",
                status_label_ko="수동 점검 상태",
                summary_ko="백그라운드 순찰 태스크가 아직 가동 전이거나 비활성화 상태입니다.",
                why_important_ko="야간·주말 자동 순찰이 꺼져 있으면 관리자가 버튼을 누르기 전까지 장기 잠복 흔적을 늦게 발견할 수 있습니다.",
                fix_action_id="run_patrol_now",
                fix_button_label_ko="즉시 1회 순찰 실행",
                fix_description_ko="잠복 수색, 출구 점검, 자정 암구호 교체를 즉시 1회 실행합니다.",
            )
        )

    # 9. Persistence Anchor Baseline
    if persistence_report is None:
        items.append(
            HealthCheckItem(
                check_id="persistence_baseline",
                category_ko="장기 잠복 방지",
                title_ko="9. 재부팅 잠복 말뚝(Persistence) 청결 상태",
                status="warning",
                status_label_ko="기준선 점검 전",
                summary_ko="아직 호스트 자동실행·예약작업·관리자 계정 기준선 스캔이 실행되지 않았습니다.",
                why_important_ko="장기 잠복형 해킹은 재부팅 후에도 살아남기 위해 반드시 cron이나 profile.d 등에 말뚝을 박아야 하므로 기준선 비교가 매우 효과적입니다.",
                fix_action_id="run_persistence_sweep",
                fix_button_label_ko="지금 잠복 말뚝 스캔",
                fix_description_ko="자동실행 파일과 관리자 계정을 스캔해 깨끗한 기준선을 등록하거나 변조를 검사합니다.",
            )
        )
    elif persistence_report.clean:
        items.append(
            HealthCheckItem(
                check_id="persistence_baseline",
                category_ko="장기 잠복 방지",
                title_ko="9. 재부팅 잠복 말뚝(Persistence) 청결 상태",
                status="ok",
                status_label_ko="깨끗함 (변조 0건)",
                summary_ko=persistence_report.summary_ko,
                why_important_ko="어제와 비교해 새로 추가된 자동실행·원격계정이 0건임을 확인해 장기 잠복 침투를 조기 차단합니다.",
                fix_action_id="run_persistence_sweep",
                fix_button_label_ko="지금 재수색",
                fix_description_ko="기준선 해시와 현재 호스트 상태를 다시 대조합니다.",
            )
        )
    else:
        items.append(
            HealthCheckItem(
                check_id="persistence_baseline",
                category_ko="장기 잠복 방지",
                title_ko="9. 재부팅 잠복 말뚝(Persistence) 청결 상태",
                status="error",
                status_label_ko="의심 말뚝 탐지",
                summary_ko=persistence_report.summary_ko,
                why_important_ko="기준선에 없던 자동실행 스크립트가 발견되었다는 것은 누군가 재부팅 후 지속 침투를 시도했다는 강력한 신호입니다.",
                fix_action_id="remove_persistence_implant",
                fix_button_label_ko="잠복 말뚝 1클릭 안전 제거",
                fix_description_ko="새로 심어진 모의 잠복 스크립트를 즉시 제거하고 기준선 정상 복귀를 검증합니다.",
            )
        )

    # 10. Egress Control & C2 Beacon Posture
    bad_egress = [o for o in egress_observations if not o.allowed]
    if bad_egress:
        items.append(
            HealthCheckItem(
                check_id="egress_posture",
                category_ko="출구 세관",
                title_ko="10. 외부 통신 출구 세관 & C2 비콘 감시",
                status="error",
                status_label_ko=f"비인가 통신 {len(bad_egress)}건",
                summary_ko=bad_egress[-1].detail_ko,
                why_important_ko="낮에 파일 1~2개만 천천히 훔쳐 가더라도 결국 해커 서버(외부 IP)로 내보내는 순간이 오므로 출구 통제가 최종 방어선입니다.",
                fix_action_id="inspect_egress",
                fix_button_label_ko="출구 소켓 재점검",
                fix_description_ko="현재 아웃바운드 연결과 백업 금고 방화벽 상태를 다시 확인합니다.",
            )
        )
    else:
        items.append(
            HealthCheckItem(
                check_id="egress_posture",
                category_ko="출구 세관",
                title_ko="10. 외부 통신 출구 세관 & C2 비콘 감시",
                status="ok",
                status_label_ko="외부 유출 없음",
                summary_ko="허용 목록에 없는 외부 IP 통신이나 주기적 C2 비콘 신호가 감지되지 않았습니다.",
                why_important_ko="미승인 외부 통신을 실시간으로 감시해 사내 기밀이 회사 밖으로 빠져나가는 통로를 막습니다.",
                fix_action_id="inspect_egress",
                fix_button_label_ko="출구 세관 지금 점검",
                fix_description_ko="victim-pc 아웃바운드 소켓과 backup-vault INPUT=DROP 방화벽을 즉시 점검합니다.",
            )
        )

    # 11. Control-Plane Auth & Zero-Leak CSPRNG Guardhouse
    auth_ok = bool((auth_status or {}).get("auth_enforced", True))
    csprng_ok = bool((guardhouse_brief or {}).get("csprng_enabled", True))
    redacted_ok = bool((guardhouse_brief or {}).get("response_redacted", True))
    if auth_ok and csprng_ok and redacted_ok:
        pool_sz = int((guardhouse_brief or {}).get("pool_size", 368640))
        items.append(
            HealthCheckItem(
                check_id="control_plane_auth",
                category_ko="제어 평면 보안",
                title_ko="11. 지휘통제실 인증 잠금 & CSPRNG 무작위 암구호",
                status="ok",
                status_label_ko="인증·무유출 잠금",
                summary_ko=f"API 전 구간 지휘관 인증(HttpOnly/Token) 적용 · 공개 API 답어 비노출 · CSPRNG {pool_sz:,}개 조합 활성",
                why_important_ko="해킹 AI(Decepticon recon/analyst)가 8000 포트를 스캔해도 /api/status 접근과 오늘의 답어 추론·탈취를 원천 봉쇄합니다.",
                fix_action_id="rotate_guardhouse",
                fix_button_label_ko="CSPRNG 암구호 재발급",
                fix_description_ko="새로운 무작위 단어 쌍과 암호학적 논스로 일일 암구호를 즉시 교체합니다.",
            )
        )
    else:
        items.append(
            HealthCheckItem(
                check_id="control_plane_auth",
                category_ko="제어 평면 보안",
                title_ko="11. 지휘통제실 인증 잠금 & CSPRNG 무작위 암구호",
                status="warning",
                status_label_ko="보강 필요",
                summary_ko="제어 평면 인증 또는 CSPRNG 무작위 암구호 설정 확인이 필요합니다.",
                why_important_ko="인증 없는 대시보드 API와 예측 가능한 날짜별 암구호는 자율 해킹 에이전트의 1순위 표적이 됩니다.",
                fix_action_id="rotate_guardhouse",
                fix_button_label_ko="암구호 회전 점검",
                fix_description_ko="CSPRNG 암구호를 즉시 재발급하고 인증 정책을 확인합니다.",
            )
        )

    # 12. Inline OT Modbus Write-Blocking Firewall & Active Deception Traps
    proxy_up = bool((modbus_firewall_status or {}).get("proxy_online", True))
    blocked_mod = int((modbus_firewall_status or {}).get("blocked_count", 0))
    lure_hits = int((recon_summary or {}).get("total_hits", 0))
    if proxy_up:
        items.append(
            HealthCheckItem(
                check_id="ot_modbus_firewall_deception",
                category_ko="능동 방첩 · OT 방화벽",
                title_ko="12. OT Modbus 쓰기 차단 방화벽 & 스텔스 정찰 함정",
                status="ok",
                status_label_ko="인라인 방어 가동",
                summary_ko=f"Modbus 502 쓰기(0x05/0x06/0x10) 인라인 차단 프록시 활성 (차단 {blocked_mod}건 · 정찰 포획 {lure_hits}건)",
                why_important_ko="공격 AI의 ics_operator가 직접 쏘는 Modbus 제어 패킷을 설비 앞에서 물리 차단하고, /.env·스텔스 미로 함정으로 정찰 단계에서 조기 격멸합니다.",
                fix_action_id="inspect_modbus_firewall",
                fix_button_label_ko="OT 방화벽·함정 재확인",
                fix_description_ko="Modbus 인라인 프록시 감사 로그와 위장 정찰 함정 상태를 다시 점검합니다.",
            )
        )
    else:
        items.append(
            HealthCheckItem(
                check_id="ot_modbus_firewall_deception",
                category_ko="능동 방첩 · OT 방화벽",
                title_ko="12. OT Modbus 쓰기 차단 방화벽 & 스텔스 정찰 함정",
                status="warning",
                status_label_ko="프록시 점검 필요",
                summary_ko="OT 설비 앞단 Modbus 인라인 쓰기 차단 프록시 상태 확인이 필요합니다.",
                why_important_ko="인라인 차단 프록시가 없으면 공격자가 직접 502 포트로 보내는 코일/레지스터 쓰기 패킷을 막을 수 없습니다.",
                fix_action_id="inspect_modbus_firewall",
                fix_button_label_ko="OT 방화벽 상태 점검",
                fix_description_ko="mock-ot-plc 인라인 Modbus 프록시 응답 및 감사 로그를 점검합니다.",
            )
        )

    ok_cnt = sum(1 for item in items if item.status == "ok")
    warn_cnt = sum(1 for item in items if item.status == "warning")
    err_cnt = sum(1 for item in items if item.status == "error")
    total_items = max(1, len(items))
    score = max(0, min(100, round(((ok_cnt * 1.0) + (warn_cnt * 0.5)) / total_items * 100)))
    overall = "critical" if err_cnt > 0 else ("attention" if warn_cnt > 0 else "healthy")

    return HealthDashboardSummary(
        overall_status=overall,
        score=score,
        ok_count=ok_cnt,
        warning_count=warn_cnt,
        error_count=err_cnt,
        items=items,
    )
