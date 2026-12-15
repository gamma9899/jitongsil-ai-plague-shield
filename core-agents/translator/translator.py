"""Module 4: Post-incident 3-line Korean translator and safe playbook mapper.

Guarantees:
1. Runs ONLY AFTER Module 3 auto Pause/Kill or Module 2 Red/Blue assessment completes.
2. Enforces Pydantic v2 Structured Output (TranslatedReport) to prevent hallucination.
3. Guarantees deterministic static Korean templates whenever LLM is unavailable.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from llm_factory import GenerationSource, LLMFactory
from shared.schemas import (
    AnomalyEvent,
    AnomalySignalType,
    PentestFinding,
    PlaybookActionType,
    PlaybookButton,
    ResponseStage,
    SeverityLevel,
    TierLevel,
    TranslatedReport,
)


def _static_translate_anomaly(event: AnomalyEvent) -> TranslatedReport:
    """Deterministic Korean 3-line template fallback for Module 3 AnomalyEvent."""
    is_tier1 = event.folder_tier == TierLevel.TIER_1_CRITICAL
    tier_label = "회사 생존 필수(Tier 1)" if is_tier1 else f"업무용(Tier {event.folder_tier.value})"

    reasons = []
    if AnomalySignalType.OT_MODBUS_WRITE_BLOCKED in event.signals:
        reasons.append("공장 생산설비(Modbus 502)에 비인가 쓰기/제어 패킷 전송 시도 인라인 차단")
    if AnomalySignalType.HONEYPOT_LURE_TRIGGERED in event.signals:
        reasons.append("공격자 정찰용 위장 함정(/.env·가짜 관리자 페이지) 접근 포착")
    if AnomalySignalType.RECON_SCAN_DETECTED in event.signals:
        reasons.append("짧은 시간 내 지휘통제실/API 연속 정찰 스캔 포착")
    if AnomalySignalType.JITTERED_C2_SUSPECTED in event.signals:
        reasons.append("무작위 지연(Jitter)을 섞은 Sliver형 C2 은닉 통신 패턴 탐지")
    if AnomalySignalType.HONEY_CREDENTIAL_USED in event.signals:
        reasons.append("일반 직원은 절대 모르는 가짜 관리자 미끼 계정으로 NAS 로그인 시도 (오탐 0% 확정)")
    if AnomalySignalType.CANARY_WATERMARK_OPENED in event.signals:
        reasons.append("사외 외부 IP에서 추적 워터마크가 박힌 기밀 미끼 문서 열람")
    if AnomalySignalType.TARPIT_INTRUSION_TRAPPED in event.signals:
        reasons.append("가짜 기밀 폴더 미로(Tarpit)를 파고들다 시간·토큰 탕진 후 정체 발각")
    if AnomalySignalType.PERSISTENCE_ANCHOR_DRIFT in event.signals:
        reasons.append("어제까지 없던 재부팅 자동실행/잠복 말뚝(Persistence) 생성")
    if AnomalySignalType.EGRESS_BEACON_ANOMALY in event.signals:
        reasons.append("미승인 외부 IP로의 파일 유출 또는 주기적 C2 비콘 신호 발신")
    if AnomalySignalType.INTENT_TRAJECTORY_EXCEEDED in event.signals:
        reasons.append("조금씩 천천히 움직이던 저속 스파이의 하루 누적 의도 점수 임계치 돌파")
    if AnomalySignalType.TIER1_SCRIPT_READ in event.signals:
        reasons.append(f"CAD/엑셀이 아닌 비인가 스크립트({event.process_name})로 핵심 파일 단건 열람")
    if AnomalySignalType.READ_HONEYTOKEN_TRIGGERED in event.signals:
        reasons.append("수정 없이 가짜 기밀 함정(Read-Honeytoken)을 몰래 열어봄 (AI 스파이 정찰 의심)")
    if AnomalySignalType.MASS_READ_EXFILTRATION in event.signals:
        reasons.append(
            f"파일 수정 없이 짧은 시간에 핵심 파일 {event.modified_file_count}개 대량 읽기·반출 시도"
        )
    if AnomalySignalType.COLD_FILE_TAMPER in event.signals:
        age = event.cold_file_age_days or 180
        reasons.append(f"{age}일 이상 수정되지 않던 확정 보관 파일 변조")
    if AnomalySignalType.VELOCITY_ENTROPY_SPIKE in event.signals:
        ent = f"{event.shannon_entropy:.2f}" if event.shannon_entropy is not None else "7.9+"
        reasons.append(f"암호화 수준(엔트로피 {ent}) 고속 덮어쓰기")
    if AnomalySignalType.PROCESS_FOLDER_MISMATCH in event.signals:
        reasons.append(f"평소 이 폴더를 쓰지 않는 프로그램({event.process_name})의 접근 시도")
    if AnomalySignalType.UNKNOWN_SMB_OR_CANARY in event.signals:
        reasons.append("숨김 미끼 파일(Canary) 건드림")

    is_modbus_block = AnomalySignalType.OT_MODBUS_WRITE_BLOCKED in event.signals
    is_lure_or_recon = (
        AnomalySignalType.HONEYPOT_LURE_TRIGGERED in event.signals
        or AnomalySignalType.RECON_SCAN_DETECTED in event.signals
    )
    is_honey_cred = AnomalySignalType.HONEY_CREDENTIAL_USED in event.signals
    is_watermark = AnomalySignalType.CANARY_WATERMARK_OPENED in event.signals
    is_tarpit = AnomalySignalType.TARPIT_INTRUSION_TRAPPED in event.signals
    is_persistence = AnomalySignalType.PERSISTENCE_ANCHOR_DRIFT in event.signals
    is_egress = (
        AnomalySignalType.EGRESS_BEACON_ANOMALY in event.signals
        or AnomalySignalType.JITTERED_C2_SUSPECTED in event.signals
    )
    is_trajectory = AnomalySignalType.INTENT_TRAJECTORY_EXCEEDED in event.signals

    is_silent_exfil = (
        event.challenge_required
        or AnomalySignalType.READ_HONEYTOKEN_TRIGGERED in event.signals
        or AnomalySignalType.MASS_READ_EXFILTRATION in event.signals
        or AnomalySignalType.TIER1_SCRIPT_READ in event.signals
    ) and not (
        is_modbus_block
        or is_lure_or_recon
        or is_persistence
        or is_egress
        or is_honey_cred
        or is_watermark
        or is_tarpit
    )

    reason_text = ", ".join(reasons) if reasons else "비정상 파일 접근/변조"
    what_happened = (
        f"{tier_label} 자산({event.target_path})에서 '{reason_text}' 행위가 감지되었습니다."
    )

    if is_modbus_block:
        business_impact = (
            "공장 설비(PLC)에 임의 쓰기/정지 명령이 들어가면 생산 라인 마비나 물리적 장비 파손으로 이어질 수 있는 매우 치명적인 공격입니다."
        )
    elif is_lure_or_recon:
        business_impact = (
            "자율 침투 AI 에이전트(Decepticon 등)가 본격적인 침투 전 취약한 설정·관리자 페이지를 훑어보는 정찰·검증 단계입니다."
        )
    elif is_honey_cred or is_watermark or is_tarpit:
        business_impact = (
            "목표 지향형 해킹 AI가 내부 계정을 탈취하거나 기밀을 빼돌리려는 명백한 침해 신호입니다. "
            "초기에 차단하지 않으면 전체 도면 유출 및 2차 랜섬웨어 공격으로 이어질 수 있습니다."
        )
    elif is_persistence or is_egress or is_trajectory:
        business_impact = (
            "직원 PC를 장악해 며칠~몇 주간 잠복하다가 결정적 순간에 도면 유출·공장 마비를 노리는 "
            "장기 잠복형(APT) 해킹의 핵심 흔적입니다."
        )
    elif is_silent_exfil:
        business_impact = (
            "파일을 망가뜨리지 않고 핵심 도면·계정 정보를 통째로 복사해 외부로 빼돌릴 위험이 있습니다. "
            "(최근 AI 에이전트를 이용한 협력사·클라우드 기밀 유출과 동일한 수법입니다.)"
        )
    elif is_tier1:
        business_impact = (
            "방치할 경우 납품 도면·회계 장부 등 회사 핵심 자산이 잠겨 생산·출고 중단 및 "
            "막대한 복구 비용이 발생할 수 있는 심각한 위험입니다."
        )
    else:
        business_impact = (
            "방치할 경우 사내 공유 폴더 파일이 연쇄적으로 손상되어 업무 차질이 발생할 수 있습니다."
        )

    if is_modbus_block:
        headline = "[공장 OT 방화벽] Modbus 502 설비 쓰기·제어 공격 인라인 차단 완료"
        current_status = (
            "Modbus 인라인 방화벽 프록시가 읽기(0x01~0x04) 외 위험 쓰기/코일 제어 패킷을 설비 도달 직전에 차단하고 예외 응답(0x01)으로 격퇴했습니다."
        )
        severity = SeverityLevel.CRITICAL
        playbooks = [
            PlaybookButton(
                action=PlaybookActionType.ACKNOWLEDGE_ONLY,
                label_ko="OT 차단 감사 로그 확인",
                description_ko="설비 보호 프록시가 비인가 쓰기 패킷을 차단했음을 확인하고 닫습니다.",
                requires_confirmation=False,
            ),
            PlaybookButton(
                action=PlaybookActionType.TERMINATE_AND_RECOVER,
                label_ko="NAS·금고 안전 점검",
                description_ko="내부망 다른 노드 영향 여부를 함께 점검합니다.",
                requires_confirmation=False,
            ),
        ]
    elif is_lure_or_recon:
        headline = "[능동 정찰 함정] 자율 해킹 AI 정찰·위장 미끼 접근 즉시 차단"
        current_status = (
            "티 나지 않는 위장 엔드포인트(/.env·관리자 포털) 및 401 연속 정찰 스캔에 공격자가 걸려 발신 IP 격리와 가짜 미끼 유도를 완료했습니다."
        )
        severity = SeverityLevel.CRITICAL
        playbooks = [
            PlaybookButton(
                action=PlaybookActionType.BLOCK_EGRESS_DESTINATION,
                label_ko="공격 IP 출구·방화벽 차단",
                description_ko="탐지된 정찰 발신지를 OS/방화벽 차단 목록에 고정합니다.",
                requires_confirmation=False,
            ),
            PlaybookButton(
                action=PlaybookActionType.ACKNOWLEDGE_ONLY,
                label_ko="정찰 함정 기록 확인",
                description_ko="포착된 정찰 경로 기록을 확인합니다.",
                requires_confirmation=False,
            ),
        ]
    elif is_honey_cred:
        headline = "[오탐 0% 확정 차단] 가짜 관리자 미끼 계정 로그인 시도 적발"
        current_status = (
            "직원은 알 수 없는 가짜 계정이 사용되어 즉시 침입자로 확정(오탐 0%)하고, "
            "NAS 공유폴더 SMB 연결을 강제 절단했습니다."
        )
        severity = SeverityLevel.CRITICAL
        playbooks = [
            PlaybookButton(
                action=PlaybookActionType.TERMINATE_AND_RECOVER,
                label_ko="NAS 차단 확인 및 금고 검증",
                description_ko="불변 Pull 백업 금고의 최신 스냅샷 무결성을 검증합니다.",
                requires_confirmation=False,
            ),
            PlaybookButton(
                action=PlaybookActionType.ACKNOWLEDGE_ONLY,
                label_ko="차단 기록 확인",
                description_ko="오탐 없는 자동 차단 조치를 확인하고 리포트를 닫습니다.",
                requires_confirmation=False,
            ),
        ]
    elif is_watermark:
        headline = "[긴급 유출 경보] 외부 IP에서 사내 추적 워터마크 문서 열람 포착"
        current_status = (
            "사외에서 미끼 워터마크 문서가 열려 즉시 경보를 발령했고, "
            "관련 계정·공유폴더 긴급 차단 상태를 활성화했습니다."
        )
        severity = SeverityLevel.CRITICAL
        playbooks = [
            PlaybookButton(
                action=PlaybookActionType.TERMINATE_AND_RECOVER,
                label_ko="NAS 차단 및 원본 대조 복구",
                description_ko="불변 금고로 핵심 폴더 안전 상태를 확인하고 침해 확산을 차단합니다.",
                requires_confirmation=True,
            ),
            PlaybookButton(
                action=PlaybookActionType.ACKNOWLEDGE_ONLY,
                label_ko="유출 경보 확인",
                description_ko="외부 열람 추적 기록을 확인합니다.",
                requires_confirmation=False,
            ),
        ]
    elif is_tarpit:
        headline = "[AI 미로 포획] 침입 AI 에이전트를 가짜 금고 미로에 가둠"
        current_status = (
            "수상한 탐색 에이전트를 늪지대 미로로 유도해 시간과 토큰을 소진시킨 뒤 "
            "접속 경로 채증 및 차단을 완료했습니다."
        )
        severity = SeverityLevel.CRITICAL
        playbooks = [
            PlaybookButton(
                action=PlaybookActionType.TERMINATE_AND_RECOVER,
                label_ko="접근 차단 및 금고 확인",
                description_ko="미로 포획 후 실제 백업 금고 안전 상태를 확인합니다.",
                requires_confirmation=False,
            ),
            PlaybookButton(
                action=PlaybookActionType.ACKNOWLEDGE_ONLY,
                label_ko="채증 내역 확인",
                description_ko="AI 미로에 포획된 경로 기록을 확인하고 닫습니다.",
                requires_confirmation=False,
            ),
        ]
    elif is_persistence:
        headline = "[잠복 말뚝 발견] 재부팅 후 자동실행되는 미등록 스크립트 탐지"
        current_status = (
            "기준선 비교 수색에서 새로운 잠복 말뚝이 발견되어 즉시 경보를 띄웠습니다. "
            "아래 버튼으로 흔적을 안전하게 제거할 수 있습니다."
        )
        severity = SeverityLevel.HIGH
        playbooks = [
            PlaybookButton(
                action=PlaybookActionType.REMOVE_PERSISTENCE_IMPLANT,
                label_ko="잠복 말뚝 1클릭 제거",
                description_ko="기준선에 없던 모의 잠복 자동실행 스크립트를 안전하게 제거합니다.",
                requires_confirmation=False,
            ),
            PlaybookButton(
                action=PlaybookActionType.ACKNOWLEDGE_ONLY,
                label_ko="점검 현황 확인",
                description_ko="잠복 수색 결과를 확인합니다.",
                requires_confirmation=False,
            ),
        ]
    elif is_egress:
        headline = "[출구 세관 경보] 비인가 외부 통신 또는 주기적 C2 비콘 탐지"
        current_status = (
            "허용 목록에 없는 외부 IP로의 규칙적 비콘/아웃바운드 신호를 포착해 "
            "즉시 출구 차단 목록에 올리고 프로세스 정리를 권고했습니다."
        )
        severity = SeverityLevel.CRITICAL if event.stage == ResponseStage.STAGE_2_KILL else SeverityLevel.HIGH
        playbooks = [
            PlaybookButton(
                action=PlaybookActionType.BLOCK_EGRESS_DESTINATION,
                label_ko="외부 통신 목적지 차단",
                description_ko="탐지된 비인가 외부 IP/포트를 아웃바운드 차단 목록에 고정합니다.",
                requires_confirmation=False,
            ),
            PlaybookButton(
                action=PlaybookActionType.TERMINATE_AND_RECOVER,
                label_ko="금고 무결성 확인",
                description_ko="불변 Pull 금고 스냅샷이 온전한지 검증합니다.",
                requires_confirmation=True,
            ),
        ]
    elif event.stage == ResponseStage.STAGE_3_RECOVER:
        headline = f"[{tier_label}] 랜섬웨어 의심 활동 자동 차단 완료"
        current_status = (
            f"이미 의심 프로그램(PID {event.process_pid})을 0.1초 내에 강제 종료했고, "
            f"직전 손상 파일 {len(event.recoverable_files)}개를 보호 영역에서 자동으로 원상 복구 완료했습니다."
        )
        severity = SeverityLevel.CRITICAL
        playbooks = [
            PlaybookButton(
                action=PlaybookActionType.ACKNOWLEDGE_ONLY,
                label_ko="차단·복구 결과 확인",
                description_ko="이미 자동 차단 및 국소 복구가 완료되었습니다. 정상 상태를 확인하고 닫습니다.",
                requires_confirmation=False,
            ),
            PlaybookButton(
                action=PlaybookActionType.TERMINATE_AND_RECOVER,
                label_ko="금고(Vault) 전체 재검증 복구",
                description_ko="필요 시 불변 Pull 백업 금고의 최신 스냅샷으로 폴더 전체를 재복구합니다.",
                requires_confirmation=True,
            ),
        ]
    elif event.stage == ResponseStage.STAGE_2_KILL:
        headline = (
            "[장기 잠복 색출] 저속 스파이 누적 의도 임계치 돌파 — 즉시 차단 완료"
            if is_trajectory
            else f"[{tier_label}] 랜섬웨어 의심 활동 자동 차단 완료"
        )
        current_status = (
            f"이미 의심 작업(PID {event.process_pid})을 차단하고 파일서버(SMB) 연결을 격리 완료했습니다."
        )
        severity = SeverityLevel.CRITICAL
        playbooks = [
            PlaybookButton(
                action=PlaybookActionType.TERMINATE_AND_RECOVER,
                label_ko="완전 삭제 및 복구",
                description_ko="손상된 파일을 보호 영역 또는 Pull 백업 금고에서 즉시 원상 복구합니다.",
                requires_confirmation=True,
            ),
            PlaybookButton(
                action=PlaybookActionType.ACKNOWLEDGE_ONLY,
                label_ko="누적 궤적 확인",
                description_ko="저속 스파이 차단 결과를 확인합니다.",
                requires_confirmation=False,
            ),
        ]
    elif is_silent_exfil or is_trajectory:
        headline = (
            "[장기 잠복 경보] 저속 정찰 누적 점수 돌파 — 위병소 암구호 수하"
            if is_trajectory
            else "[위병소 수하 발동] 조용한 기밀 정찰·유출 의심 행위 일시정지 완료"
        )
        current_status = (
            f"위병소가 의심 작업(PID {event.process_pid})을 즉시 정지(동결)시켰습니다. "
            "내부 직원의 정상 업무라면 오늘의 암구호(답어)를 입력해 3초 만에 재개할 수 있으며, "
            "외부 침입자는 통과할 수 없습니다."
        )
        severity = SeverityLevel.HIGH
        playbooks = [
            PlaybookButton(
                action=PlaybookActionType.VERIFY_CHALLENGE_AND_RESUME,
                label_ko="암구호 확인 후 작업 재개",
                description_ko="오늘의 일일 암구호(답어)로 내부 인원 여부를 확인한 뒤 작업을 재개합니다.",
                requires_confirmation=False,
            ),
            PlaybookButton(
                action=PlaybookActionType.TERMINATE_AND_RECOVER,
                label_ko="즉시 격멸 및 NAS 차단",
                description_ko="외부 AI 스파이 침입이 확실하다면 즉시 NAS 공유 연결을 끊고 격리합니다.",
                requires_confirmation=True,
            ),
        ]
    else:
        headline = f"[{tier_label}] 의심 프로그램 즉시 일시정지 완료"
        current_status = (
            f"이미 의심 프로그램(PID {event.process_pid})을 삭제하지 않고 안전하게 일시정지(동결)해 두었습니다."
        )
        severity = SeverityLevel.HIGH
        playbooks = [
            PlaybookButton(
                action=PlaybookActionType.TERMINATE_AND_RECOVER,
                label_ko="완전 삭제 및 복구",
                description_ko="해킹/랜섬웨어가 맞다면 프로그램을 강제 종료하고 직전 파일을 원상 복구합니다.",
                requires_confirmation=True,
            ),
            PlaybookButton(
                action=PlaybookActionType.RESUME_PROCESS,
                label_ko="작업 재개 (오탐)",
                description_ko="직원이 직접 실행한 정상 업무 프로그램이라면 일시정지를 즉시 풀어줍니다.",
                requires_confirmation=True,
            ),
        ]

    return TranslatedReport(
        source_type="anomaly_event",
        source_id=event.event_id,
        severity=severity,
        headline=headline,
        what_happened_ko=what_happened,
        business_impact_ko=business_impact,
        current_status_ko=current_status,
        recommended_playbooks=playbooks,
        generated_by="static_fallback",
    )


def _static_translate_pentest(finding: PentestFinding) -> TranslatedReport:
    """Deterministic Korean 3-line template fallback for Module 2 PentestFinding."""
    if finding.ot_guardrail_skipped:
        return TranslatedReport(
            source_type="pentest_finding",
            source_id=finding.finding_id,
            severity=SeverityLevel.INFO,
            headline=f"공장 설비({finding.target_hostname}) 보호 가드레일 정상 작동",
            what_happened_ko=(
                f"사내 자동 점검 중 산업용 설비({finding.target_asset_ip}, Modbus 502)를 감지해 "
                "공격 테스트를 코드 레벨에서 자동 생략했습니다."
            ),
            business_impact_ko=(
                "구형 공장 설비에 강한 스캔을 보내면 생산 라인이 멈출 수 있어, "
                "안전하게 상태만 확인하는 비파괴(Passive) 모드만 허용했습니다."
            ),
            current_status_ko="생산 설비 중단 없이 안전하게 보호 상태를 유지 중입니다.",
            recommended_playbooks=[
                PlaybookButton(
                    action=PlaybookActionType.ACKNOWLEDGE_ONLY,
                    label_ko="보호 상태 확인",
                    description_ko="공장 설비 보호 가드레일이 정상 작동 중임을 확인합니다.",
                    requires_confirmation=False,
                )
            ],
            generated_by="static_fallback",
        )

    if finding.verified_fixed and finding.remediation_script_id is None:
        return TranslatedReport(
            source_type="pentest_finding",
            source_id=finding.finding_id,
            severity=SeverityLevel.INFO,
            headline=f"정상 보안 확인: {finding.title}",
            what_happened_ko=f"정기 비파괴 점검에서 '{finding.title}' 항목이 정상 기준을 충족함을 확인했습니다.",
            business_impact_ko="랜섬웨어가 침투하더라도 불변 백업 금고가 은폐되어 있어 회사 핵심 데이터를 안전하게 복구할 수 있습니다.",
            current_status_ko="추가 조치 없이 안전한 보호 상태를 유지 중입니다.",
            recommended_playbooks=[
                PlaybookButton(
                    action=PlaybookActionType.ACKNOWLEDGE_ONLY,
                    label_ko="정상 상태 확인",
                    description_ko="보안 보호 상태가 정상임을 확인하고 닫습니다.",
                    requires_confirmation=False,
                )
            ],
            generated_by="static_fallback",
        )

    if finding.verified_fixed:
        buttons = [
            PlaybookButton(
                action=PlaybookActionType.ACKNOWLEDGE_ONLY,
                label_ko="치료 결과 확인",
                description_ko="취약점이 완전히 닫힌 것을 확인하고 리포트를 완료 처리합니다.",
                requires_confirmation=False,
            )
        ]
        if finding.rollback_available:
            buttons.append(
                PlaybookButton(
                    action=PlaybookActionType.ROLLBACK_REMEDIATION,
                    label_ko="이전 설정으로 되돌리기 (롤백)",
                    description_ko="기존 ERP·복합기 연동이 끊겼다면 변경 전 비밀번호 설정으로 즉시 복원합니다.",
                    requires_confirmation=True,
                )
            )
        return TranslatedReport(
            source_type="pentest_finding",
            source_id=finding.finding_id,
            severity=SeverityLevel.INFO,
            headline=f"보안 구멍 자동 치료 및 재검증 완료 ({finding.title})",
            what_happened_ko=f"우리 편 AI 사전 점검에서 '{finding.title}' 취약점을 발견해 안전 패치를 적용했습니다.",
            business_impact_ko=(
                "방치했다면 외부/내부 침입자가 핵심 도면·회계 폴더(Tier 1)까지 도달할 수 있었던 경로입니다."
            ),
            current_status_ko=(
                "자동 치료 후 재공격 테스트를 통과해 구멍이 완전히 닫혔습니다. "
                "기존 업무 연동에 문제가 생기면 아래 버튼으로 즉시 되돌릴 수 있습니다."
            ),
            recommended_playbooks=buttons,
            generated_by="static_fallback",
        )

    tier1_text = (
        f"특히 핵심 자산({', '.join(finding.tier1_paths_exposed)})까지 바로 열람·변조 가능한 위험 경로가 확인되었습니다."
        if finding.reaches_tier1
        else "내부망 확산을 막기 위해 빠른 조치가 필요합니다."
    )

    return TranslatedReport(
        source_type="pentest_finding",
        source_id=finding.finding_id,
        severity=finding.severity,
        headline=f"사전 예방 점검에서 보안 구멍 발견: {finding.title}",
        what_happened_ko=(
            f"우리 편 AI가 사내망을 먼저 점검한 결과, {finding.target_hostname}({finding.target_asset_ip})에서 "
            f"'{finding.title}' 약점이 확인되었습니다."
        ),
        business_impact_ko=f"해커나 랜섬웨어가 이 구멍으로 들어올 수 있습니다. {tier1_text}",
        current_status_ko="현재는 우리 편 AI의 비파괴 점검 결과이며, 아래 버튼 한 번으로 구멍을 자동 치료할 수 있습니다.",
        recommended_playbooks=[
            PlaybookButton(
                action=PlaybookActionType.AUTO_REMEDIATE_HOLE,
                label_ko="구멍 자동 치료",
                description_ko="검증된 안전 스크립트로 약한 비밀번호/설정을 강화하고 즉시 재검증합니다.",
                requires_confirmation=True,
            ),
            PlaybookButton(
                action=PlaybookActionType.ACKNOWLEDGE_ONLY,
                label_ko="나중에 조치",
                description_ko="기존 ERP 연동 확인 후 수동으로 조치할 경우 알림만 유지합니다.",
                requires_confirmation=False,
            ),
        ],
        generated_by="static_fallback",
    )


def translate_anomaly_event(
    event: AnomalyEvent,
    llm_factory: Optional[LLMFactory] = None,
) -> Tuple[TranslatedReport, GenerationSource]:
    """Translate a post-mitigation AnomalyEvent into a 3-line Korean owner report."""
    factory = llm_factory or LLMFactory()
    compressed_payload: Dict[str, Any] = {
        "event_id": event.event_id,
        "host": event.host,
        "target_path": event.target_path,
        "folder_tier": event.folder_tier.value,
        "signals": [s.value for s in event.signals],
        "process_name": event.process_name,
        "process_pid": event.process_pid,
        "shannon_entropy": event.shannon_entropy,
        "modified_file_count": event.modified_file_count,
        "cold_file_age_days": event.cold_file_age_days,
        "canary_triggered": event.canary_triggered,
        "stage": event.stage.value,
        "action_taken": event.action_taken,
        "recoverable_count": len(event.recoverable_files),
    }

    system_prompt = (
        "You translate security incidents for a non-expert Korean SME factory owner. "
        "Avoid technical jargon. Output strict JSON matching TranslatedReport with "
        "3 clear Korean lines: what_happened_ko, business_impact_ko, current_status_ko, "
        "and only pre-verified PlaybookActionType buttons."
    )

    def _mock(_payload: Dict[str, Any]) -> TranslatedReport:
        return _static_translate_anomaly(event).model_copy(update={"generated_by": "mock"})

    def _fallback(_payload: Dict[str, Any]) -> TranslatedReport:
        return _static_translate_anomaly(event).model_copy(update={"generated_by": "static_fallback"})

    report, source = factory.generate_structured(
        task_name="translator_anomaly",
        system_prompt=system_prompt,
        user_payload=compressed_payload,
        schema_model=TranslatedReport,
        mock_fn=_mock,
        fallback_fn=_fallback,
    )
    return report.model_copy(update={"generated_by": source}), source


def translate_pentest_finding(
    finding: PentestFinding,
    llm_factory: Optional[LLMFactory] = None,
) -> Tuple[TranslatedReport, GenerationSource]:
    """Translate a Red/Blue PentestFinding into a 3-line Korean owner report."""
    factory = llm_factory or LLMFactory()
    compressed_payload: Dict[str, Any] = finding.model_dump(mode="json")

    system_prompt = (
        "You translate non-destructive internal security check findings for a Korean SME owner. "
        "Output strict JSON matching TranslatedReport with 3 concise Korean lines and safe playbook buttons."
    )

    def _mock(_payload: Dict[str, Any]) -> TranslatedReport:
        return _static_translate_pentest(finding).model_copy(update={"generated_by": "mock"})

    def _fallback(_payload: Dict[str, Any]) -> TranslatedReport:
        return _static_translate_pentest(finding).model_copy(update={"generated_by": "static_fallback"})

    report, source = factory.generate_structured(
        task_name="translator_pentest",
        system_prompt=system_prompt,
        user_payload=compressed_payload,
        schema_model=TranslatedReport,
        mock_fn=_mock,
        fallback_fn=_fallback,
    )
    return report.model_copy(update={"generated_by": source}), source
