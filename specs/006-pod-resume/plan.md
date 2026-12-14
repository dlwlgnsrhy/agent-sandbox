# 계획 006
- k8s/run_pod_resume.py 하나: 클러스터 만들기 → compose로 만든 이미지 4개 가져오기 → 매니페스트(YAML 문자열) 적용 → 첫 Pod(CRASH_AFTER_STEP=6) → 지우기 → 새 Pod → 대조 Pod 둘 → 판정 → 클러스터 지우기. out/pod-resume-result.json.
- 현재 kubectl 문맥을 바꾸지 않는다(--kubeconfig-switch-context=false, 모든 호출에 --context).
