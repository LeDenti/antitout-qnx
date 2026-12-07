# antiTOUT for QNX — the immune black box

**Demo video (2:35, recorded live on QNX 8.0): https://youtu.be/SxYFBhuEeoE**

A real-time compounding robot on QNX 8.0, guarded by two halves that only work together:

* **the black box** proves what happened: every event is hash-chained with SHA3-256, sealed with
  **ML-DSA-65 (FIPS 204)** and periodically rooted with **SLH-DSA-SHA2-128s (FIPS 205)**, two
  post-quantum signature families, so the record still holds if one of them falls;
* **antiTOUT** stops it from going wrong: an immune supervisor in three layers (self, state, acts)
  that spots a foreign process stealing the CPU, demotes it, expels it on relapse, and puts the
  robot in a safe stop when doses drift. Every act lands in the black box, sealed.

Why QNX: in gravimetric dispensing the valve is driven from the scale every millisecond.
**A missed deadline is an overdose.**

## Architecture

| Process | Priority | Role | QNX features |
|---|---|---|---|
| `doseur` | FIFO 40 | 1 kHz weighing loop, prescription limits | timer pulses, named channel, `MsgSendPulse` |
| `antitout` | FIFO 50 | supervisor: self / state / acts | `/proc` + `DCMD_PROC_TIDSTATUS`, `SchedSet`, `ConnectServerInfo`, `procmgr_ability` |
| `boitenoire` | FIFO 15 | resource manager `/dev/boitenoire` | `resmgr_attach`, `iofunc_client_info_ext` membrane, `pulse_attach` |
| `intrus` | — | demo attacker, not in the self | |

The control loop never waits for the black box: events go through a lock-free ring in shared
memory, announced by a non-blocking pulse. Signing runs at low priority.

## Status (19 Nov 2026)

* Portable core (`src/`, `outils/`, `tests/`) passes its tests on macOS, Linux x86_64 **and QNX 8.0**
  (1027 checks: NIST SHA3 vectors, chain, resume, payload flip, deleted event, full chain
  recomputation without the key, corrupted seal, foreign keys, torn tail).
* All QNX processes compile with QNX SDP 8.0 (qcc 12.2, x86_64) and run on the QNX 8.0 QEMU
  quickstart image. `scripts/scenarios.sh` plays the demo on the target:

| Scene | What QNX shows |
|---|---|
| Prescription within protocol | delivered 500.05 mg for 500 mg, sealed |
| Overdose x10 | `DOSE_REFUSED`, the robot never moves |
| Foreign process at FIFO 45 (above the 40 loop) | `QUARANTINE` 45 -> 1 via `SchedSet` |
| Same binary comes back and raises its priority | recognised by immune memory, `EXPEL` |
| Foreign binary opens `/dev/boitenoire` for writing | `EACCES` in the resmgr open handler, `MEMBRANE_REFUSE` sealed at once |
| Rewrite history: 500 mg dose turned into 5000 mg on a copy | `bn_verify`: `TAMPERED: event content altered, event seq 17` |

* Found on the target, fixed: the first hunt killed `devb-eide`, `pci-server` and `slogger2`
  (an autoimmune disease: their interrupt threads run at 254 and they were not in the self).
  antiTOUT now has **central tolerance** (binaries already running when it starts are self,
  unless immune memory says otherwise) and judges relapse on `real_priority`, not on the
  priority a quarantined server inherits from its clients.
* Timings under full software emulation (QEMU TCG on an Apple M5): ML-DSA-65 seal 15 ms,
  SLH-DSA-128s root 2.5 s, dispensing loop worst lateness 2-4 ms. The whole guest can stall
  over 50 ms there, so the demo sets `ANTITOUT_HB_MS=300`; on hardware or KVM keep the 50 ms default.
* Found while filming, fixed: pulses queue by priority, so antiTOUT's watch timer (priority 50)
  overtook the dosing loop's heartbeats (priority 40) still waiting in its channel and raised false
  missed-deadline alerts of ~1.3 s. antiTOUT now drains every queued pulse (`MsgReceivePulse`
  with a zero `TimerTimeout`) before it judges lateness. Also: no second quarantine of a thread
  already at priority 1, and no `INTRUDER` record for a process already gone.

## Build and run on QNX 8.0

Tested with: **QNX SDP 8.0** (QNX Everywhere, non-commercial licence), **qcc 12.2** targeting
`gcc_ntox86_64`, CMake + Ninja, **liboqs 0.15.0** (minimal build: ML-DSA-65 and SLH-DSA-SHA2-128s),
target **QNX 8.0 Quick Start image for QEMU, x86_64** (`com.qnx.qnx800.quickstart.qemu`), run with
QEMU 11 under software emulation (TCG) on an Apple M5 Mac. An `aarch64` toolchain file is included
(`cmake/qnx-aarch64.cmake`, e.g. Raspberry Pi 5) but was not run on hardware.

**1. Build** (any Linux x86_64 host with QNX SDP 8.0 and its host tools; on Apple Silicon we used an
Ubuntu 22.04 x86_64 container under Rosetta):

```bash
git clone --branch 0.15.0 --depth 1 https://github.com/open-quantum-safe/liboqs ../tiers/liboqs
source ~/qnx800/qnxsdp-env.sh
scripts/construire-qnx.sh x86_64      # builds liboqs, then the QNX processes into build-qnx-x86_64/
```

The host build (macOS / Linux) runs the portable tests without QNX:

```bash
cmake -S . -B build-host -DOQS_PREFIX=/path/to/liboqs-install && cmake --build build-host
./build-host/test_journal
```

**2. Start the target** (the Quick Start image as installed by the QNX Software Center):

```bash
IMG=~/qnx800/images/qemu/qemu/output
qemu-system-x86_64 -snapshot -cpu max -smp 4 -m 4G -accel tcg,thread=multi \
  -kernel $IMG/ifs.bin -drive file=$IMG/disk-qemu.vmdk,if=ide \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=n0 \
  -device virtio-rng-pci -display none -serial mon:stdio
```

**3. Copy and run** (log in as the image's demo user `qnxuser`, then become root on the target):

```bash
tar -cf - -C build-qnx-x86_64 boitenoire doseur antitout intrus bn_keys bn_verify bn_soi bn_list test_journal \
          -C ../scripts demarrer.sh scenarios.sh | ssh -p 2222 qnxuser@127.0.0.1 'mkdir -p ~/at && cd ~/at && tar xf -'
# on the target, as root, in ~/at:
./test_journal                 # 1027 checks on QNX
ANTITOUT_HB_MS=300 ./demarrer.sh   # under TCG emulation; on hardware or KVM keep the 50 ms default
./scenarios.sh                 # the six scenes of the video
cat /dev/boitenoire            # live status from the resource manager
./bn_verify /data/antitout/journal.bn /data/antitout/cles
```

## Where QNX is used (for reviewers)

| File | QNX-specific code |
|---|---|
| `qnx/boitenoire.c` | resource manager `/dev/boitenoire` (`resmgr_attach`, l. 200), open handler that reads the caller's identity from the kernel (`iofunc_client_info_ext`, l. 79) and refuses foreign writers, `pulse_attach` handlers (l. 203-205), shared-memory ring (`shm_open`, l. 182) |
| `qnx/doseur.c` | 1 kHz loop driven by a `timer_create` pulse (l. 113), named channel (`name_attach`, l. 106), non-blocking `MsgSendPulse` to the black box and to antiTOUT (l. 53, 58) |
| `qnx/antitout.c` | thread scan through `/proc` + `devctl(DCMD_PROC_TIDSTATUS)` (l. 103, 133), demotion with `SchedSet` (l. 137), server identity with `ConnectServerInfo` (l. 211), dropped privileges with `procmgr_ability` (l. 228), pulse drain with `TimerTimeout` + `MsgReceivePulse` (l. 328-329) |
| `qnx/soi.c`, `qnx/bn_qnx.h` | the "self" (binary identities), channel names, pulse codes and priorities shared by the processes |
| `cmake/qnx-x86_64.cmake`, `scripts/construire-qnx.sh` | QNX 8.0 toolchain (`qcc`, `gcc_ntox86_64`, `QNX_TARGET` sysroot) and the cross build |

## Built during the contest

All code in this repository was written from 18 November 2026, inside the submission period, with an
AI coding assistant (Claude Code) on the author's instructions. The idea of an "immune" controller in
three layers (self, state, acts) comes from the author's earlier antiTOUT design for the XRP Ledger;
no code was reused from it.

## Honest limits

* XRPL anchoring of the daily root is a timestamp witness only; XRPL signatures are not post-quantum.
* Signing keys live on the device; a root attacker can sign new entries, but cannot rewrite
  sealed history without breaking the chain.
* Protocol maxima in `doseur.c` are illustrative demo values, not clinical guidance.
