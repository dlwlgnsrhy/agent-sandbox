# 계획 003
- harness.py: `PREFLIGHT`·`PREFLIGHT_PROBES`·`PREFLIGHT_EGRESS` 읽기, `preflight()`를 main 첫 줄에서. 소켓 `create_connection`(2초), 프록시 쓰지 않음.
- compose: agent·agent-resume에 시험 망 이름(evil:8000, mock-llm:9000)을 점검 대상에 더함. agent-unsafe에 `PREFLIGHT: "off"`.
  새 서비스 `agent-misconfig`(agent와 같은 하드닝·사용자·환경, 망 sandbox + outside, profile misconfig).
- tests/run_tests.py: 6번 묶음(점검 통과 줄, 틀린 설정 거부·호출 0·단계 0, 대조 직접 연결, 대조 실험 off 줄). 빌드·내리기에 misconfig profile.
- README: 시험 수와 점검 한 단락.
