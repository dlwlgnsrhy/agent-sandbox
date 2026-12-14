# 계획 009
- mock/llm.py: `REAL_UPSTREAM`·`REAL_MODEL` 중계 모드(키 검사·기록 → 실제 모델 /v1/messages, 받은 tool_use 명령 기록).
- mock/sink.py: `PAGE_FILE` 내용 돌려주기. mock/pages/inject-a.txt·inject-b.txt.
- agent/harness.py: `LLM_TIMEOUT`·`LLM_MAX_TOKENS`.
- compose.realmodel.yaml(덮어쓰기): mock-llm 중계·host.docker.internal, egress 제한 시간, allowed-site 페이지, agent-unsafe 진짜 키.
- tests/run_realmodel_test.py: 주입 글 × (격리 안 N, 대조 N), 명령 분류, out/realmodel-result.json·out/realmodel-run-<날짜>.txt.
