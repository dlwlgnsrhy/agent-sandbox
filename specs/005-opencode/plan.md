# 계획 005
- agent-opencode/: Dockerfile(빌드 때 한 번 돌려 모델 목록 캐시, XDG_CACHE_HOME=/opt/oc-cache 읽기 전용), opencode.json(권한 모두 허용, 제공자 주소 egress), entry.sh(003 점검 → opencode run </dev/null).
- mock/llm.py: bash 도구 설명에 description이 있으면 OpenCode 형식으로.
- tests/run_claude_test.py: --harness 인자, 내용 기반 판정, 멈춘 하네스는 300초 뒤 실패로.
