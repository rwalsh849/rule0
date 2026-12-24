# CONTRACT-003 — Language-Neutral Rule 0 AST & Import-DAG Invariants

## Scope

Defines the exact, implementation-independent semantics of Rule 0 structural AST checks, import-DAG boundary enforcement, and public API / default-parameter / enum drift auditing. Any clean-room port or native language analyzer plugin (TypeScript/ESLint/Biome, Go/`go/analysis`, Rust/Clippy/dylint) MUST match these semantics without consulting `rule0/*.py`.

## Global Suppression Contract

- **Inline Waiver Pattern:** Case-insensitive regex `#\s*rule0-ok\s*:\s*\S+` (in non-Python languages, use the host language's line-comment token equivalent, e.g., `// rule0-ok: <reason>`).
- **Line Window:**
  - Exception handlers (`[BroadExcept]`, `[SilentSwallower]`): checked on the handler header line, the immediately preceding line, and up to the first 2 statements of the handler body.
  - Default-parameter checks (`[AutoDefault]`): checked on the default expression line, the preceding line, and the function definition header line.
  - Import, hardcoded-path, runtime air-gap, inline-vocab, and subprocess-timeout checks: checked on the offending node's line and the immediately preceding line.
  - Import-DAG checks (`[SpecForbiddenImport]`, `[SpecUndeclaredImport]`): checked strictly on the import statement line.
- **No Unreasoned Waivers:** A bare `rule0-ok:` with no non-whitespace justification token after the colon MUST NOT suppress a finding.

## Core AST Invariant Catalog

### 1. `[BroadExcept]` (ratchet category: `broad_except`)

- **Flagged:** Any exception handler catching all exceptions (`except:`, `Exception`, `BaseException`, `builtins.Exception`, `builtins.BaseException`, `__builtins__.Exception`, `__builtins__.BaseException`) when the handler body is **not** guaranteed to raise or terminate on every control-flow path.
- **Guaranteed-Exit Control-Flow Analysis:** A statement list always exits if, scanning sequentially before any statement that may escape without exiting (`return`, non-loop `break`/`continue`, or any `yield`/`yield from`), a statement always exits:
  - Unconditional `raise` (with no `yield` in exception/cause expressions).
  - Direct call to a terminating function: bare `exit`/`quit` or qualified `sys.exit`, `os._exit`, `os.abort`, `flask.abort`, `werkzeug.exceptions.abort`, `builtins.exit`, `builtins.quit`, `pytest.exit`, `pytest.fail`.
  - `if` / `else` where **both** branches are non-empty and always exit.
  - `with` / `async with` whose body always exits.
  - `try` / `try*` where either (a) `finally` always exits and no `yield` occurs before `finally`, or (b) `try` body (or `else` when `body` cannot return/break/continue/yield) and every handler body always exit.
  - `match` containing an unguarded wildcard catch-all (`_`) where every case body always exits.
  - Nested function, class, and lambda definitions are **not** traversed for exits.
- **Output Format:** `[BroadExcept] <file>:<line> unannotated `<handler>` -> `<body_preview>`` (body preview truncated to 120 chars).

### 2. `[SilentSwallower]` (ratchet category: `silent_swallower`)

- **Flagged:** Any exception handler matching a configured `rule0.data_corruption_exceptions` entry (default: `JSONDecodeError`, `json.JSONDecodeError`, `sqlite3.Error`, `struct.error`, `zlib.error`), **or** a `ValueError` / `builtins.ValueError` / `__builtins__.ValueError` handler protecting an uncaught `json.load()` / `json.loads()` call (including module/function import aliases) when `JSONDecodeError` is active and no earlier sibling handler catches `JSONDecodeError` or broad `Exception`, provided the handler neither:
  1. is guaranteed to raise/exit (same analysis as `[BroadExcept]`), nor
  2. visibly logs, responds with an HTTP error, or records the error.
- **Visibility / Recording Criteria (no nested defs traversed):**
  - Method call on a receiver matching HTTP/log error methods: `warning`, `warn`, `error`, `exception`, `critical`, `send_error`, `send_response`, `send_json`, `_send_json`.
  - Method call `debug`, `info`, or `log` with a non-empty payload on a receiver whose tokenized identifier contains `log`, `logger`, or `logging`.
  - `.write(...)` with a non-empty payload on `stderr` or `__stderr__`.
  - Bare call to `print(...)` or `warn(...)`.
  - `.append(...)` / `.add(...)` where either the receiver identifier contains a canonical error-tracking word (`err`, `error`, `errno`, `stderr`, `warn`, `warning`, `fail`, `failure`, `bad`, `drop`, `skip`, `miss`, `invalid`, `corrupt`, `reject`, `issue`, `violate`, `violation`, `status`, `ok`, and common inflections) or an argument references the bound exception variable name.
  - Assignment (`=`) or augmented assignment (`+=`, etc.) whose target identifier contains a canonical error-tracking word.
- **Output Format:** `[SilentSwallower] <file>:<line> `<handler>` -> `<body_preview>``.

### 3. `[AutoDefault]` (ratchet category: `auto_default`)

- **Flagged:** Any function or async function parameter (positional-only, positional, or keyword-only) whose name is in `rule0.auto_param_names` (default: `mode`, `device`, `backend`, `provider`, `source`, `engine`, `platform`, `profile`, `arch`) and whose default value is a string literal equal to `"auto"` after `strip().lower()`.
- **Output Format:** `[AutoDefault] <file>:<line> `<func>(<param>='auto')``.

### 4. `[PrivateImport]` (ratchet category: `private_import`)

- **Flagged:** Any `from <module> import <symbol>` importing a symbol starting with `_` that is **not** a dunder (`__*__`), excluding:
  - imports strictly inside `if [mod.]TYPE_CHECKING:` bodies (not `else:`),
  - when `rule0.allow_intra_package_private_imports` is `true`, relative imports (`level > 0`) and absolute imports targeting the same outermost package owning the importing file (handling PEP 517 `src/<pkg>/` layout).
- **Output Format:** `[PrivateImport] <file>:<line> `from <module> import <symbol>``.

### 5. `[HardcodedPath]` (ratchet category: `hardcoded_path`)

- **Scope:** Checked only in `rule0.strict_src_dirs`.
- **Flagged:** Any string literal matching case-insensitive regex `(?:(?<![A-Za-z0-9_])[A-Z]:\\|/Users/|/home/)`, excluding bare standalone expression statements (docstrings).
- **Output Format:** `[HardcodedPath] <file>:<line> literal `'<literal_prefix_80>'``.

### 6. `[RuntimeAirgap]` (ratchet category: `runtime_airgap`)

- **Scope:** Checked only in `rule0.strict_src_dirs`.
- **Flagged:** Any `import rule0`, `import rule0.*`, `from rule0 import ...`, or `from rule0.* import ...` (absolute imports only, `level == 0`).
- **Output Format:** `[RuntimeAirgap] <file>:<line> production code must not import dev-governance package (`<stmt>`)`.

### 7. `[SubprocessNoTimeout]` (ratchet category: `subprocess_timeout`, opt-in)

- **Gate:** Enabled when `rule0.check_subprocess_timeout` is `true`.
- **Tracked Calls:** Blocking helpers `run`, `call`, `check_call`, `check_output` on `subprocess` (including module import aliases and direct `from subprocess import ...` aliases). `Popen` is excluded because `Popen.__init__` does not accept `timeout=`.
- **Flagged:** Any tracked call that neither unpacks `**kwargs` nor passes a non-`None` `timeout=` keyword argument.
- **Output Format:** `[SubprocessNoTimeout] <file>:<line> `subprocess.<fn>()` must specify an explicit finite `timeout=``.

### 8. Module Size & Inline Vocabulary Checks

- **`max_module_lines` (opt-in, integer >= 50 or `null`):** Any source file in `rule0.strict_src_dirs` exceeding `rule0.max_module_lines` fails closed.
- **`check_inline_vocab_in_diff` (opt-in, default `false`):** Flags assignments of literal sets/lists/tuples/dicts (or `frozenset`/`set`/`tuple`/`list` wrappers around literals) containing at least `rule0.inline_vocab_min_items` (default `12`) strings matching `^[A-Za-z][A-Za-z0-9 '&-]{1,40}$`.
- **`check_magic_numbers_in_diff` (opt-in, default `false`):** Flags newly added bare non-trivial numeric literals (`[Diff MagicNumber]`) and unguarded `int(os.getenv(...))` / `float(os.getenv(...))` / `os.environ` numeric casts (`[Diff UnguardedEnvCast]`) on touched diff lines under `rule0.strict_src_dirs`, exempting `rule0.magic_number_exempt_literals` (default `[-1, 0, 1, 2, 100]`), booleans, named `UPPER_CASE` module/class constants, `Enum`/`Flag` members, range-clamped/validated env casts, test files, and `# rule0-ok:` annotated lines.

## Import-DAG Resolution (`system_graph.json`)

1. Each node in `spec/architecture/system_graph.json` declares `module_globs`, `depends_on`, and `forbidden_deps`.
2. Direct candidate paths for module `a.b.c` are always `a/b/c.py` and `a/b/c/__init__.py`.
3. Non-package `source_roots` (entries from `strict_src_dirs` + `scan_dirs` having no `__init__.py` on the directory or its ancestors) are probed **only** for absolute imports (`level == 0`) whose top-level segment is not a Python stdlib module, keeping only candidates that exist on disk.
4. Relative imports (`level > 0`) resolve relative to the importing file's directory (trimming `level - 1` parent segments).
5. `from mod import sym` checks both `mod` and `mod.sym` (skipping `*`), deduplicating per `(file, line, src_node, dst_node, kind)` and retaining the most specific match.
6. Violations:
   - Destination node in `src_node.forbidden_deps` -> `[SpecForbiddenImport] <file>:<line> (node '<src>') imports `<mod>` (node '<dst>'), which is forbidden by <spec_dir>/architecture/system_graph.json`.
   - Under `--strict-undeclared-deps` or `spec.enforce_declared_depends_on: true`, cross-node imports (`src != dst`) omitted from `src_node.depends_on` and not already forbidden -> `[SpecUndeclaredImport]`.

## Public API, Default-Parameter & Enum Drift

Within `module_globs` across `<merge-base>..HEAD` (`--check-api-drift`):
- Tracks top-level public functions (`def`/`async def` not starting with `_`), top-level public classes (not starting with `_`), `UPPER_SNAKE_CASE` module constants (distinguishing allowlist expressions: tuples, sets, `frozenset`/`set`/`tuple`/`list` calls), public function and method default-parameter AST expressions (including `__init__` and `__call__`), and enum classes with public members.
- Added public symbols, added/modified `UPPER_SNAKE_CASE` constants, changed default-parameter values, or mutated enum/allowlist values fail closed with `[SpecApiDrift]` unless either:
  - an updated `spec/` document mentions the owning node ID, module path/basename, or symbol name, or
  - a valid `.sdid_ack.json` manifest (see `spec/schemas/sdid_ack.schema.json`) matches the exact `<merge-base>..HEAD` non-spec `diff_sha256` and covers the affected node(s).

## Native Polyglot Analyzer Mappings

Consumer repos MUST enforce non-Python AST rules via native ecosystem linters wired into `rule0.extra_check_commands` (`shell=False`), never via regex pseudo-ASTs inside `rule0/`:

| Rule 0 Invariant | TypeScript / ESLint / Biome | Go / `go/analysis` | Rust / Clippy / `dylint` |
| :--- | :--- | :--- | :--- |
| `[BroadExcept]` | `@typescript-eslint` / custom rule banning `catch {}` or `catch (e)` without `throw` | Custom analyzer banning empty `if err != nil {}` or `_ = err` | `clippy::let_underscore_must_use`, `clippy::ok_expect`, forbid `let _ = res;` on `Result` |
| `[SilentSwallower]` | Custom rule banning swallowed `JSON.parse` / DB errors without log or rethrow | `errcheck` + custom analyzer flagging ignored decode/SQL errors | Forbid `unwrap_or_default()` / `ok()` on deserialization & DB `Result`s |
| `[AutoDefault]` | Custom rule banning `mode = "auto"` / `device = "auto"` default parameters | Flag literal `"auto"` fallback constants on option structs | Custom `dylint` rule banning `"auto"` default enum/string variants |
| `[PrivateImport]` | `import/no-internal-modules` / package `exports` map | Compiler-enforced unexported identifiers & `internal/` packages | Compiler-enforced module visibility (`pub(crate)` vs private) |
| `[HardcodedPath]` | `no-restricted-syntax` on `/Users/`, `/home/`, `^[A-Z]:\\` literals | `go/analysis` string-literal check in non-test packages | `dylint` string-literal check in non-`#[cfg(test)]` modules |
| `[SubprocessNoTimeout]` | Require `timeout` option on `child_process.spawnSync`/`execFile` | Require `exec.CommandContext(ctx, ...)` instead of `exec.Command` | Require `tokio::time::timeout` / bounded wait wrapper around `std::process::Command` |
| Import DAG (`system_graph.json`) | `eslint-plugin-boundaries` / `dependency-cruiser` | `depguard` (`golangci-lint`) | Workspace crate dependencies / `cargo-deny` |
