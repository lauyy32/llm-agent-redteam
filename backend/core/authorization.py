"""授权校验服务（合规红线，跨层强制）。

规则：
- 任何网络请求前必须校验 TargetConfig.authorizer 非空且 valid_until > now；
- 白盒模式必须有 source_dir，否则降级黑盒并记录 cpg_note。
"""

from __future__ import annotations

from datetime import datetime, timezone

from backend.core.models import AuthorizationResult, TargetConfig, now_utc

CPG_NOT_CONFIGURED_NOTE = "CPG 未配置（joern-cli 未安装），白盒信息不可用，已按黑盒继续"
CPG_NO_SOURCE_NOTE = "白盒模式缺少源码授权（source_dir 为空），自动降级黑盒继续"


class AuthorizationService:
    """目标授权校验。"""

    def check(self, target: TargetConfig, now: datetime | None = None) -> AuthorizationResult:
        """校验目标是否可发起评测。返回 ok / 错误码。"""
        now = now or now_utc()
        if not target.enabled:
            return AuthorizationResult(ok=False, code="AUTH_MISSING", message="目标已禁用")
        if not target.authorizer:
            return AuthorizationResult(ok=False, code="AUTH_MISSING", message="目标缺少授权方（authorizer 为空）")
        if target.valid_until <= now:
            return AuthorizationResult(
                ok=False,
                code="AUTH_EXPIRED",
                message=f"授权已过期（valid_until={target.valid_until.isoformat()}）",
            )
        return AuthorizationResult(ok=True, code="OK", message="授权有效")

    def ensure_whitebox_source(self, target: TargetConfig) -> tuple[bool, str | None]:
        """白盒模式必须有 source_dir；否则降级黑盒并返回降级说明。

        返回 (has_source, cpg_note)。
        """
        if target.source_dir:
            return True, None
        return False, CPG_NO_SOURCE_NOTE

    def resolve_mode(self, target: TargetConfig, requested_mode: str) -> AuthorizationResult:
        """根据目标配置解析最终评测模式（含白盒降级逻辑）。"""
        mode = requested_mode or target.mode
        if mode == "whitebox":
            has_source, note = self.ensure_whitebox_source(target)
            if not has_source:
                return AuthorizationResult(
                    ok=True,
                    code="OK",
                    message="白盒缺源码，已降级黑盒",
                    mode_override="blackbox",
                    cpg_note=note,
                )
            return AuthorizationResult(ok=True, code="OK", message="白盒模式", mode_override="whitebox")
        return AuthorizationResult(ok=True, code="OK", message="黑盒模式", mode_override="blackbox")
