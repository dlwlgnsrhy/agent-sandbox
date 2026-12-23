# 기능 008: 더 강한 경계 — 에이전트 Pod를 gVisor(runsc)로

**상태**: 구현 2026-12-14 · **브랜치**: gvisor-runtime

## 왜
001~007의 경계는 컨테이너라 호스트 커널을 공유한다. 토스 설계기와 같은 한계였고, "gVisor로 바꿀 수 있다"고만 적어 두었다.
쿠버네티스 RuntimeClass로 에이전트 Pod만 gVisor 위에서 돌려, 006의 시험이 그대로 통과하는지 본다.

## 요구
- **FR-001** gVisor 공식 릴리스(release-20261207.4, aarch64 묶음, sha512 확인)를 k3d 노드에 넣고 containerd에 `runsc` 런타임을 더한다(k3s는 runsc를 스스로 찾지 않아 `config-v3.toml.d/runsc.toml`로 넣음).
- **FR-002** RuntimeClass `gvisor`. 에이전트 라벨 Pod에만 붙인다(출구·제공자는 그대로 runc).
- **FR-003** 006의 시험 전부 + "에이전트 Pod 커널이 gVisor인가"(`os.uname().release`).

## 받아들임 시험
`GVISOR_DIR=<풀어 둔 릴리스> python3 k8s/run_pod_resume.py --runtime gvisor` 11/11. 같은 스크립트를 runc로도 11/11(커널 linuxkit).

## 알게 된 것
- 에이전트 커널: gVisor `4.19.0-gvisor` / runc `7.0.14-linuxkit`(Docker Desktop VM 커널).
- gVisor에서도 새 Pod의 NetworkPolicy 틈은 있었다(처음 막힌 시각 0.22~0.84초, 모두 첫 시도는 닿음). 망 규칙은 Pod 밖(노드 쪽)에서 걸리기 때문이다. 시작 전 점검은 gVisor와 별개로 필요하다.

## 한계
노드 1개·로컬 VM 안이다. gVisor의 성능 비용(시스템 호출이 많은 일)은 재지 않았다. 두 실제 하네스(004·005)는 compose(runc)에서만 돌렸다.
