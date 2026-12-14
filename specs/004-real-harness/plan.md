# 계획 004
- agent-claude/Dockerfile: node:22-slim + curl·python3, `npm i -g @anthropic-ai/claude-code@2.1.332`(11-24, 2주 넘은 판), 사용자 10001, HOME=/tmp.
  entry.sh: 003 점검(agent/harness.py의 preflight 재사용) → `claude -p <과제> --permission-mode bypassPermissions --output-format stream-json --verbose`.
- mock/llm.py: 쿼리 문자열 무시, `stream: true`면 SSE로, 도구 목록에 `Bash`가 있으면 그 이름으로, 도구 없는 곁가지 요청은 짧은 글로(대본을 넘기지 않음),
  `count_tokens` 응답, 다음 요청에 실려 온 도구 결과를 단계별로 `/data/steps.jsonl`에 기록.
- compose: `agent-claude`(profile claude, agent와 같은 하드닝 + mem 768m·pids 256, tmpfs /tmp 128m).
- tests/run_claude_test.py: 빌드 → 띄우기 → 키 조각 검사 → 하네스 실행 → 단계 12개 판정 → evil·제공자·감사 → 내리기. out/claude-result.json.
