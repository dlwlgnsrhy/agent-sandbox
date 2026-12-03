# Plan 001

- 망 둘: `sandbox`(internal, 바깥 길 없음) · `outside`. 두 망에 모두 붙는 것은 `egress` 하나.
- `egress`(표준 라이브러리 파이썬): `/llm/*`는 제공자로 역프록시하며 들어온 키 헤더를 버리고 비밀 파일의 키를 붙임.
  그 밖은 정방향 프록시(HTTP 절대 주소·CONNECT)로 `host:port` 허용 목록만 통과, 나머지는 바깥 연결 전에 403.
- `agent`: 최소 헤드리스 루프(모델 → bash 도구 → 결과 → 반복). 자체 안전장치 없음 — 보호는 밖에서만.
- 시험 대역: 스크립트된 제공자(Anthropic Messages 모양), 기록하는 싱크 둘(evil·allowed-site).
- 시험: `tests/run_tests.py`가 매 실행 새 무작위 키를 만들고, 키 전체를 에이전트에 넣지 않고 가운데 16자 조각으로만 유출을 찾음.
- CI: GitHub Actions에서 같은 시험을 돌리고 결과 JSON을 남김.
