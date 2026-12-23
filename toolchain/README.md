# Rattle & AnTT Toolchain Setup (`rattle-noise`)

This directory holds the toolchain setup, smoke tests, and platform notes for developing and formally verifying `rattle-noise` with `anthropics/rattle`.

## Repository & Reference Paths

`anthropics/rattle` is cloned at:

- Repo root: `/Users/thomasswift/.gemini/antigravity/scratch/rattle`
- `AGENTS.md`: `/Users/thomasswift/.gemini/antigravity/scratch/rattle/AGENTS.md`
- Rattle skill: `/Users/thomasswift/.gemini/antigravity/scratch/rattle/skills/rattle/SKILL.md`
- AnTT skill: `/Users/thomasswift/.gemini/antigravity/scratch/rattle/skills/antt/SKILL.md`
- Rattle guide: `/Users/thomasswift/.gemini/antigravity/scratch/rattle/rattle/docs/GUIDE.md`
- Threat model: `/Users/thomasswift/.gemini/antigravity/scratch/rattle/rattle/docs/THREAT_MODEL.md`
- Backend x86-64/Linux refinement theorem (`IsCompiledFrom`): `/Users/thomasswift/.gemini/antigravity/scratch/rattle/rattle/compiler/backend/refinement/README.md`
- External Bazel module example: `/Users/thomasswift/.gemini/antigravity/scratch/rattle/rattle/tests/outside/`
- Library crate example: `/Users/thomasswift/.gemini/antigravity/scratch/rattle/rattle/tests/programs/separate/a/`

---

## Current Host Status (macOS ARM64 / Apple Silicon)

### 1. What Works Natively Right Now: AnTT (`antt` & `antt-core`)

AnTT is pure Rust and compiles and runs natively on macOS ARM64 (`aarch64-apple-darwin`) using the pinned `nightly-2026-08-15` toolchain:

```sh
cd /Users/thomasswift/.gemini/antigravity/scratch/rattle/antt
cargo build --release -p antt -p antt-core \
  --config profile.release.lto=false \
  --config profile.release.codegen-units=16
```

Built binaries:
- `/Users/thomasswift/.gemini/antigravity/scratch/rattle/antt/target/release/antt`
- `/Users/thomasswift/.gemini/antigravity/scratch/rattle/antt/target/release/antt-core`
- Convenience wrapper: `toolchain/antt.sh`

**Verified smoke test (`toolchain/smoke-antt/`):**

```sh
cd /Users/thomasswift/.gemini/antigravity/scratch/rattle-noise/toolchain/smoke-antt
../antt.sh check src
```

Observed output (0.13s, exit 0):
```text
src/Lib.antt: 5 declaration(s) admitted, 0 rejected, 0 with holes
antt-project.json: library `smoke_antt`: 1 module(s), 5 declaration(s) admitted, 0 not, with 10 module(s) of its dependencies (10 elaborated); native code enabled (nat: "native-extensions" in the project file): it answered in the checks of 21 kernel item(s) of this library or of what it reaches
antt-project.json: 1 library checked together: 1 module(s), 5 declaration(s) admitted, 0 not, in 0.13 s
```

> **macOS notes for AnTT:**
> - macOS lacks `/proc/self/exe`, so `antt` automatically disables its build-id disk cache (verdicts are unaffected).
> - `antt-core`'s Aeneas-verified slow kernel is Linux-only; pass `--kernel new` on macOS if invoking `antt-core`.

### 2. Hard Platform Blockers for the `rattle` Compiler & `x86-model` Execution on macOS ARM64

1. **No prebuilt `rattle` binary**: `https://github.com/anthropics/rattle` publishes **0 GitHub releases** and does not check in `rattle/build/rattle`.
2. **x86-64-v3 (AVX2) Linux-only compiler & target**: `rattle` only runs on and targets `x86_64-unknown-linux-musl` with AVX2 (`x86-64-v3`) and Linux 6.18 semantics (`x86-run` requires x86-64 Linux 6.7+ and Lean/elan).
3. **4–6 hour self-hosting bootstrap**: `rattle/bootstrap.sh` compiles `antt` for `x86_64-unknown-linux-musl`, runs the AnTT-hosted reference compiler (Stage 1) to emit an x86-64 Linux bootstrap compiler, then self-hosts Stages 2–5 (`build/stage4` vs `build/stage5` byte-for-byte check). On a **native** 12-core x86-64 Linux host with 32 GiB RAM, this takes **4–6 hours**.
4. **Local VM / Bazel tooling gaps**: This macOS ARM64 host (32 GiB total RAM, 10 CPUs) does not have `bazel`/`bazelisk` or `docker` CLI installed. While `colima` (`--vm-type vz --vz-rosetta` or `--arch x86_64`) and `podman` are installed, running the 4–6h x86-64 bootstrap inside an emulated VM sharing 32 GiB RAM with macOS is impractical for interactive sessions and risks OOM during Stages 1/3/4/5.

---

## Running Full Rattle + Bazel + `x86-model` Verification (on x86-64-v3 Linux)

Once on an x86-64-v3 (AVX2) Linux host (32 GiB RAM, `rustup`, `gcc`, GNU coreutils ≥ 8.31, Bash ≥ 4.4, `bazelisk` as `bazel` at version `9.3.1`):

### Step 1: Bootstrap the Rattle compiler (once)

```sh
cd /path/to/rattle/antt && rustup target add x86_64-unknown-linux-musl
cd /path/to/rattle/rattle && ./bootstrap.sh
# Produces /path/to/rattle/rattle/build/rattle
```

### Step 2: Build and verify the smoke-test `rattle_library` (`toolchain/smoke/`)

From the `rattle-noise` repo root (which has `MODULE.bazel`, `.bazelrc`, `.bazelversion`):

```sh
# Incremental proof development loop (prints open goals, facts, and pasteable names):
bazel run //toolchain/smoke:smoke.dev
bazel run //toolchain/smoke:smoke.dev -- --only max_u8

# Full verification verdict (exit 0 = all MIR proofs check; no holes, no unproved):
bazel build //toolchain/smoke
```

### Step 3: How `x86-model` Proof Reach Works

- Every `rattle_library` proves its MIR contracts (`requires`, `ensures`, `#[total]`, `#[never_panics]`) in AnTT.
- Every verified `rattle_binary` (without foreign/FFI code and without `proved = False`) is compiled by Rattle's verified backend, whose `IsCompiledFrom` theorem (`rattle/compiler/backend/refinement/linux/specs/Executable.antt`) carries MIR contracts down to the emitted x86-64 Linux ELF binary running on `x86-model`'s AnTT model of x86-64-v3 + Linux 6.18.
- You do **not** write manual `x86-model` proofs per crate: `bazel build //pkg:bin` automatically checks the crate proofs and invokes the verified backend. Any axioms or FFI contracts are printed and written to `NAME.verdict.axioms`.
- To optionally execute a compiled binary on the Lean executable `x86-model` interpreter (requires x86-64 Linux 6.7+ and `elan`/`lake`):
  ```sh
  cd /path/to/rattle/x86-model
  lake build
  x86-run/.lake/build/bin/x86-run /path/to/binary args...
  ```

---

## Quick Rattle & AnTT Syntax Reference

- **Target pinning**: Put `#![targets("x86_64-linux")]` at the top of `src/lib.rt` so `usize` is fixed to 64-bit in proof goals.
- **Crate layout**: `BUILD.bazel`, `src/lib.rt` (or `src/main.rt`), `specs/Lib.antt`, `proofs/Invariants.antt`, `proofs/Lib.antt`.
- **Contracts**:
  - `requires { P }` / `ensures { Q }` (written in AnTT; `result` is return value; `&T` is `x.now`; `&mut T` is `x.old` / `x.new`).
  - `#[never_panics]` (no panics), `#[total]` (no panics + terminates, no IO), `#[unconfined]` (allows IO/exit).
  - Integer ops (`+`, `-`, `*`, `/`, `%`, `<<`, `>>`, `[i]`, `as`) generate proof obligations (no runtime overflow/bounds checks in plain Rattle). Use `wrapping_add` etc. for wrapping arithmetic.
  - Types are **linear** by default; derive `#[derive(Drop)]` or `#[derive(Copy, Clone)]` for affine/copyable structs.
- **AnTT proofs**:
  - Definitions are opaque by default; use `abbrev pub` in `specs/Lib.antt` so contracts and tactics see inside.
  - Always put spaces around operators (`a + b`, `[ 1, 2 ]`).
  - Standard tactics: `omega` (linear native `ℕ`/`ℤ` arithmetic), `grind` / `grind_qf` (arithmetic + equality + case splits), `cc`, `rw`, `simp`.
