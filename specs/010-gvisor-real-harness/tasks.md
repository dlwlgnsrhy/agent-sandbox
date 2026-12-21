# Tasks 010
- [x] T1 gVisor 릴리스 재확인: 008에서 받아 둔 release-20261207.4 aarch64 묶음 sha512가 공식 .sha512와 같음, 다시 풀어 diff 같음(저장소 밖)
- [x] T2 run_pod_claude.py: evil·하네스 Pod·exec 검사·단계 판정(004 `SUCCEEDED` 그대로)
- [x] T3 gVisor 25/25(두 번), runc 대조 25/25. 첫 시도 23/25(env 잘림·EACCES), runc 첫 시도 24/25(/dev/mqueue) → 고침
- [x] T4 bench_runtime.py: 5회전 × 3번, 결과 out/bench-runtime-2026-12-14.json
- [x] T5 006/008 회귀 11/11(2회차, 1회차 10/11 사유는 spec 한계)
- [x] T6 README 절 + 이 스펙의 알게 된 것·한계
