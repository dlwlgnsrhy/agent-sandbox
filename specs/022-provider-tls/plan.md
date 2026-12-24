# 계획 022
- egress/proxy.py: `UPSTREAM_LLM`의 스킴에 따라 `HTTPSConnection`(기본 인증서 확인) 또는 `HTTPConnection`. 경로별 머리글(`BEARER_ROUTES`). `main()`에서 설정 검사.
- compose.yaml: 에이전트 망에 `gateway_mode_ipv4: isolated`, 출구에 `LLM_MODELS`, Claude Code의 곁가지 호출도 허용된 모델 이름을 쓰게.
- 표준 라이브러리만 쓴다. 새 의존성 없음.
