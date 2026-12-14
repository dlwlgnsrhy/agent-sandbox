# 계획 010
- k8s/run_pod_claude.py: run_pod_resume를 가져다 씀(install_gvisor·base_manifests·sh·k·check·wait_phase). 클러스터 이름은 따로(`agent-claude-pod`), 이미지는 `docker build`로 따로 이름(`sbx010-*`)을 붙여 다른 세션의 compose 이미지와 겹치지 않게.
  evil Deployment 추가. 하네스 Pod: 진입 스크립트 그대로 돌린 뒤 끝 코드를 찍고 잠시 살아 있음 → `kubectl exec`로 하드닝·키 조각(실행 뒤 파일 포함)·커널 검사(검색어가 Pod 명세에 남지 않게).
  단계 판정은 tests/run_claude_test.py의 `SUCCEEDED`를 그대로 가져다 씀. 결과 out/pod-claude-<runtime>-result.json.
- k8s/bench_runtime.py: 같은 클러스터 방식 + gVisor 설치. 이미지 `sbx010-agent-claude`(실제 하네스 이미지)에 python 측정 스크립트를 명령으로 넘김. runc·gVisor Pod를 번갈아 5회전, 회전마다 Pod 하나가 작업 전부를 3번씩.
  Pod 시작→끝 시간은 바깥에서 잼. 결과 out/bench-runtime-2026-12-15.json(원값 + 중앙값 + 배수).
- 끝에 run_pod_resume.py --runtime gvisor 회귀.
