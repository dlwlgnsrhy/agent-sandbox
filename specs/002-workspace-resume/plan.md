# 계획 002
- harness.py: `STATE_DIR`·`CRASH_AFTER_STEP`(시험 전용: 그 단계를 쓴 직후 os._exit(137), 정리 없이 죽는 것과 같음) 읽기, load/save 함수 둘.
- Dockerfile: `/work`를 만들고 10001에게 줌(이름 있는 볼륨이 그 주인을 물려받음).
- compose: `agent-work` 볼륨, `agent-resume` 서비스(agent와 같은 하드닝 + 볼륨 + STATE_DIR=/work, profile resume).
- tests/run_resume_test.py: 볼륨 비우기 → 끊긴 실행 → 이어받기 → 대조(볼륨 없음) → 볼륨 안 키 조각 검사. out/resume-result.json.
