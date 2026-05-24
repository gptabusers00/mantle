"""MantleAudit static analyzer.

A collection of deterministic checks over Solidity source. Each check returns a
list of `Finding` objects. The analyzer keeps regex/text-level heuristics so it
works without a compiler toolchain — at the cost of some imprecision, which is
why every finding is also reviewed by the LLM layer when available.

The line numbers we emit refer to the *original* source.
"""

from __future__ import annotations

import re
from typing import Callable, List

from backend.app.models.schemas import Category, Finding, Severity
from backend.app.core import source_utils as su


CheckFn = Callable[[str, str, List[su.FunctionSpan]], List[Finding]]


# ---------------------------------------------------------------------------
# Security checks
# ---------------------------------------------------------------------------


def check_tx_origin(raw: str, clean: str, _funcs):
    findings: List[Finding] = []
    for m in re.finditer(r"\btx\.origin\b", clean):
        line = su.line_of_offset(clean, m.start())
        findings.append(
            Finding(
                id="SEC-001",
                title="Use of tx.origin for authorization",
                severity=Severity.HIGH,
                category=Category.SECURITY,
                description=(
                    "tx.origin returns the EOA at the root of the call chain, "
                    "which lets any contract the EOA later interacts with "
                    "impersonate the owner. Use msg.sender instead."
                ),
                lines=[line],
                code_snippet=su.snippet_for_lines(raw, [line], context=1),
                recommendation=(
                    "Replace `tx.origin` with `msg.sender` for authorization "
                    "checks, e.g. `require(msg.sender == owner)`."
                ),
                references=[
                    "https://docs.soliditylang.org/en/latest/security-considerations.html#tx-origin",
                ],
            )
        )
    return _dedup_by_line(findings)


def check_reentrancy(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    call_pattern = re.compile(
        r"\.\s*(?:call|delegatecall)\s*\{[^}]*\}\s*\("
    )
    for fn in funcs:
        body = fn.body
        # Find the offset of every external call in the body, mapped to global
        # offset in `clean`.
        for m in call_pattern.finditer(body):
            call_offset = m.start()
            after = body[m.end():]
            mapping_write = re.search(
                r"\b[A-Za-z_]\w*\s*\[[^\]]+\]\s*(?:\-=|=)\s*",
                after,
            )
            if not mapping_write:
                continue
            # Reentrancy heuristic: the function does not use a nonReentrant
            # modifier and writes to a balance-style mapping AFTER an external
            # call.
            if any(mod.lower().startswith("nonreentrant") for mod in fn.modifiers):
                continue
            call_line = fn.start_line + body[: m.start()].count("\n")
            write_line = fn.start_line + body[: m.end() + mapping_write.start()].count("\n")
            findings.append(
                Finding(
                    id="SEC-002",
                    title="Reentrancy: state updated after external call",
                    severity=Severity.CRITICAL,
                    category=Category.SECURITY,
                    description=(
                        f"In `{fn.name}`, an external call is made before the "
                        "contract updates balance-style state. A malicious "
                        "recipient can re-enter and drain funds."
                    ),
                    lines=sorted({call_line, write_line}),
                    code_snippet=su.snippet_for_lines(
                        raw, [call_line, write_line], context=1
                    ),
                    recommendation=(
                        "Apply checks-effects-interactions: update state BEFORE "
                        "making external calls, or wrap the function in a "
                        "`nonReentrant` modifier from OpenZeppelin's "
                        "ReentrancyGuard."
                    ),
                    references=[
                        "https://docs.openzeppelin.com/contracts/4.x/api/security#ReentrancyGuard",
                    ],
                )
            )
    return findings


def check_unchecked_low_level_call(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    # Look for `to.call{...}("")` or `to.call(...)` not assigned to a tuple.
    pat = re.compile(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*call\s*\{[^}]*\}\s*\(([^)]*)\)\s*;")
    for m in pat.finditer(clean):
        line = su.line_of_offset(clean, m.start())
        findings.append(
            Finding(
                id="SEC-003",
                title="Unchecked return value from low-level call",
                severity=Severity.MEDIUM,
                category=Category.SECURITY,
                description=(
                    "The return value of a low-level `.call{...}()` is "
                    "discarded. A failing recipient call will be silently "
                    "ignored and the contract continues as if it succeeded."
                ),
                lines=[line],
                code_snippet=su.snippet_for_lines(raw, [line], context=1),
                recommendation=(
                    "Capture the result and revert on failure: "
                    "`(bool ok, ) = to.call{value: amount}(\"\"); require(ok);`"
                ),
                references=[
                    "https://swcregistry.io/docs/SWC-104",
                ],
            )
        )
    return findings


def check_weak_randomness(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    sources = [r"\bblock\.timestamp\b", r"\bblock\.prevrandao\b", r"\bblock\.difficulty\b", r"\bblockhash\s*\("]
    for src in sources:
        for m in re.finditer(src, clean):
            line = su.line_of_offset(clean, m.start())
            fn = su.function_at_line(funcs, line)
            if not fn:
                continue
            # Only flag when the value participates in a hash/derivation or
            # selection.
            ctx = fn.body
            if not re.search(r"keccak256\s*\(|%\s*\w+\.length|abi\.encodePacked\s*\(", ctx):
                continue
            findings.append(
                Finding(
                    id="SEC-004",
                    title="Weak source of randomness",
                    severity=Severity.HIGH,
                    category=Category.SECURITY,
                    description=(
                        "Block variables (timestamp, prevrandao, blockhash) "
                        "are predictable and influenceable by the sequencer. "
                        "Using them as a randomness source allows winners or "
                        "outcomes to be chosen adversarially. On Mantle's "
                        "fast L2 cadence this is still adversarial — the "
                        "sequencer controls block production."
                    ),
                    lines=[line],
                    code_snippet=su.snippet_for_lines(raw, [line], context=1),
                    recommendation=(
                        "Use a verifiable randomness source (Chainlink VRF, "
                        "drand, RANDAO with reveal-commit). For lotteries, "
                        "combine an off-chain commitment with on-chain reveal."
                    ),
                    references=[
                        "https://docs.chain.link/vrf/v2/introduction",
                    ],
                )
            )
    return _dedup_by_line(findings)


def check_missing_access_control(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for fn in funcs:
        if fn.visibility not in ("external", "public", "default"):
            continue
        if "view" in fn.modifiers or "pure" in fn.modifiers:
            continue
        # Heuristic: function looks like a state-changing setter or owner action.
        name_signals = re.match(r"set[A-Z]|transferOwnership|rescue|withdrawAll|mint|burn", fn.name)
        body_signals = re.search(
            r"\bowner\s*=|\bselfdestruct\s*\(|\.transfer\s*\(|\.delegatecall\s*\(",
            fn.body,
        )
        if not (name_signals or body_signals):
            continue
        has_modifier = any(
            mod.startswith("only") or mod in ("nonReentrant", "whenNotPaused")
            for mod in fn.modifiers
        )
        has_require = re.search(
            r"require\s*\(\s*msg\.sender\s*==", fn.body
        ) or re.search(r"if\s*\(\s*msg\.sender\s*==", fn.body)
        if has_modifier or has_require:
            continue
        findings.append(
            Finding(
                id="SEC-005",
                title=f"Missing access control on `{fn.name}`",
                severity=Severity.CRITICAL,
                category=Category.SECURITY,
                description=(
                    f"`{fn.name}` is externally callable and modifies sensitive "
                    "state but lacks an access-control modifier or msg.sender "
                    "check."
                ),
                lines=[fn.start_line],
                code_snippet=su.snippet_for_lines(raw, [fn.start_line], context=2),
                recommendation=(
                    "Restrict the function with an `onlyOwner` modifier "
                    "(OpenZeppelin Ownable) or an explicit "
                    "`require(msg.sender == owner)`."
                ),
                references=[
                    "https://docs.openzeppelin.com/contracts/4.x/access-control",
                ],
            )
        )
    return findings


def check_delegatecall_user_input(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for fn in funcs:
        m = re.search(r"([A-Za-z_]\w*)\s*\.\s*delegatecall\s*\(", fn.body)
        if not m:
            continue
        target = m.group(1)
        # If the target name appears in the function parameter list, it's user
        # input and dangerous.
        if re.search(rf"\b{re.escape(target)}\b", fn.parameters):
            line = fn.start_line + fn.body[: m.start()].count("\n")
            findings.append(
                Finding(
                    id="SEC-006",
                    title="delegatecall to user-supplied target",
                    severity=Severity.CRITICAL,
                    category=Category.SECURITY,
                    description=(
                        f"`{fn.name}` performs a delegatecall against an "
                        f"address (`{target}`) that comes from the caller. "
                        "An attacker can execute arbitrary code in this "
                        "contract's storage context and take full control."
                    ),
                    lines=[line],
                    code_snippet=su.snippet_for_lines(raw, [line], context=2),
                    recommendation=(
                        "Never delegatecall a user-supplied address. Maintain "
                        "an immutable allow-list of approved implementations."
                    ),
                    references=[
                        "https://swcregistry.io/docs/SWC-112",
                    ],
                )
            )
    return findings


def check_selfdestruct(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for m in re.finditer(r"\bselfdestruct\s*\(", clean):
        line = su.line_of_offset(clean, m.start())
        findings.append(
            Finding(
                id="SEC-007",
                title="Use of selfdestruct",
                severity=Severity.HIGH,
                category=Category.SECURITY,
                description=(
                    "selfdestruct is being deprecated (EIP-6780) and its "
                    "semantics changed across EVM forks. Any reachable "
                    "selfdestruct that is not protected by strong access "
                    "control is also a critical operational risk."
                ),
                lines=[line],
                code_snippet=su.snippet_for_lines(raw, [line], context=2),
                recommendation=(
                    "Remove selfdestruct. If you need to disable a contract, "
                    "use a pause flag or migrate state to a new contract via "
                    "explicit functions."
                ),
                references=[
                    "https://eips.ethereum.org/EIPS/eip-6780",
                ],
            )
        )
    return findings


def check_dos_in_loop(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for fn in funcs:
        body = fn.body
        # Loops that contain an external call followed by a require.
        loop_iter = re.finditer(r"for\s*\([^)]*\)\s*\{", body)
        for m in loop_iter:
            depth = 1
            i = m.end()
            while i < len(body) and depth > 0:
                if body[i] == "{":
                    depth += 1
                elif body[i] == "}":
                    depth -= 1
                i += 1
            loop_body = body[m.end():i]
            if (
                re.search(r"\.\s*call\s*\{", loop_body)
                and re.search(r"require\s*\(", loop_body)
            ):
                line = fn.start_line + body[: m.start()].count("\n")
                findings.append(
                    Finding(
                        id="SEC-008",
                        title="Denial-of-service in batched loop",
                        severity=Severity.HIGH,
                        category=Category.SECURITY,
                        description=(
                            f"`{fn.name}` iterates and reverts inside the "
                            "loop when any single recipient fails. One bad "
                            "recipient (revert, OOG, blacklist) blocks the "
                            "entire batch for every other user."
                        ),
                        lines=[line],
                        code_snippet=su.snippet_for_lines(raw, [line], context=2),
                        recommendation=(
                            "Use a pull pattern: credit each user's balance in "
                            "the loop and let them `withdraw()` individually. "
                            "Or wrap each transfer in a try/catch and emit a "
                            "failure event."
                        ),
                        references=[
                            "https://consensys.github.io/smart-contract-best-practices/attacks/denial-of-service/",
                        ],
                    )
                )
    return findings


def check_single_step_ownership(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for fn in funcs:
        if fn.name != "transferOwnership":
            continue
        if re.search(r"pending|accept|Pending", fn.body):
            continue
        findings.append(
            Finding(
                id="SEC-009",
                title="Single-step ownership transfer",
                severity=Severity.MEDIUM,
                category=Category.SECURITY,
                description=(
                    "`transferOwnership` immediately replaces the owner. "
                    "Mistyping the new owner address permanently locks the "
                    "contract."
                ),
                lines=[fn.start_line],
                code_snippet=su.snippet_for_lines(raw, [fn.start_line], context=2),
                recommendation=(
                    "Use a two-step pattern (e.g. OpenZeppelin's "
                    "`Ownable2Step`): the proposed owner must call "
                    "`acceptOwnership()` before the change takes effect."
                ),
                references=[
                    "https://docs.openzeppelin.com/contracts/5.x/api/access#Ownable2Step",
                ],
            )
        )
    return findings


def check_deprecated_latest_answer(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for m in re.finditer(r"\.\s*latestAnswer\s*\(", clean):
        line = su.line_of_offset(clean, m.start())
        findings.append(
            Finding(
                id="SEC-010",
                title="Use of deprecated `latestAnswer`",
                severity=Severity.HIGH,
                category=Category.SECURITY,
                description=(
                    "`latestAnswer` returns only the price — no `updatedAt` or "
                    "`answeredInRound`. There is no way to detect a stale or "
                    "stuck oracle, which has been the root cause of multiple "
                    "DeFi exploits."
                ),
                lines=[line],
                code_snippet=su.snippet_for_lines(raw, [line], context=1),
                recommendation=(
                    "Use `latestRoundData()` and validate the returned "
                    "`updatedAt` against a freshness threshold and "
                    "`answeredInRound >= roundId`."
                ),
                references=[
                    "https://docs.chain.link/data-feeds/api-reference#latestrounddata",
                ],
            )
        )
    return findings


def check_unchecked_staleness(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for fn in funcs:
        if "latestRoundData" not in fn.body:
            continue
        if re.search(r"updatedAt|answeredInRound", fn.body):
            continue
        findings.append(
            Finding(
                id="SEC-011",
                title="Oracle staleness not validated",
                severity=Severity.HIGH,
                category=Category.SECURITY,
                description=(
                    f"`{fn.name}` reads `latestRoundData` but ignores "
                    "`updatedAt` and `answeredInRound`. A stale or frozen "
                    "feed will silently return outdated prices."
                ),
                lines=[fn.start_line],
                code_snippet=su.snippet_for_lines(raw, [fn.start_line], context=2),
                recommendation=(
                    "Require `updatedAt` to be within a recent window (e.g. "
                    "`block.timestamp - updatedAt <= MAX_AGE`) and "
                    "`answeredInRound >= roundId`."
                ),
                references=[
                    "https://docs.chain.link/data-feeds/api-reference#latestrounddata",
                ],
            )
        )
    return findings


def check_spot_dex_price(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for fn in funcs:
        if "getReserves" not in fn.body:
            continue
        # Heuristic: reserve-derived ratio returned as price
        if not re.search(r"r\d|reserve|getReserves", fn.body, re.I):
            continue
        if not re.search(r"price|swap|rate", fn.name, re.I):
            continue
        findings.append(
            Finding(
                id="SEC-012",
                title="Single-block DEX reserve used as price oracle",
                severity=Severity.HIGH,
                category=Category.SECURITY,
                description=(
                    f"`{fn.name}` derives a price from the current AMM "
                    "reserves. This can be manipulated within a single "
                    "transaction via a flash loan and is the most common DeFi "
                    "exploit pattern. On a fast L2 like Mantle, the cheap gas "
                    "makes such attacks even more economical."
                ),
                lines=[fn.start_line],
                code_snippet=su.snippet_for_lines(raw, [fn.start_line], context=2),
                recommendation=(
                    "Use a time-weighted average price (TWAP) over multiple "
                    "blocks, or an external price feed (Chainlink/Pyth). "
                    "Combine multiple sources for redundancy."
                ),
                references=[
                    "https://docs.uniswap.org/concepts/protocol/oracle",
                ],
            )
        )
    return findings


def check_missing_slippage(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for fn in funcs:
        if not re.search(r"swap|trade|exchange", fn.name, re.I):
            continue
        if "view" in fn.modifiers or "pure" in fn.modifiers:
            continue
        if re.search(r"minOut|minAmountOut|amountOutMin|slippage|deadline", fn.parameters):
            continue
        findings.append(
            Finding(
                id="SEC-013",
                title="Swap exposes user to unlimited slippage",
                severity=Severity.MEDIUM,
                category=Category.SECURITY,
                description=(
                    f"`{fn.name}` looks like a swap but accepts no minOut, "
                    "slippage, or deadline parameter. A sandwich or simply "
                    "an adversarial sequencer can settle the trade at a "
                    "much worse price than expected."
                ),
                lines=[fn.start_line],
                code_snippet=su.snippet_for_lines(raw, [fn.start_line], context=2),
                recommendation=(
                    "Add `uint256 minAmountOut` and `uint256 deadline` "
                    "parameters and revert if either guard is violated."
                ),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Gas checks
# ---------------------------------------------------------------------------


def check_require_string(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    # Use raw source to preserve the string literal we want to measure.
    pat = re.compile(r'require\s*\([^,]*,\s*"([^"]{16,})"\s*\)')
    for m in pat.finditer(raw):
        line = raw[: m.start()].count("\n") + 1
        findings.append(
            Finding(
                id="GAS-001",
                title="Long require string instead of custom error",
                severity=Severity.GAS,
                category=Category.GAS,
                description=(
                    "Long revert strings inflate bytecode and runtime gas. A "
                    "custom error is cheaper to deploy and to revert with."
                ),
                lines=[line],
                code_snippet=su.snippet_for_lines(raw, [line], context=1),
                recommendation=(
                    "Replace with a custom error: "
                    "`error InsufficientBalance(); ... if (...) revert InsufficientBalance();`"
                ),
                estimated_gas_savings=50,
            )
        )
    return findings


def check_memory_should_be_calldata(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for fn in funcs:
        if fn.visibility not in ("external", "public"):
            continue
        # Only public+external functions benefit from calldata.
        for m in re.finditer(
            r"\b(?:[a-zA-Z_]\w*\[\]|string|bytes)\s+memory\s+([A-Za-z_]\w*)",
            fn.parameters,
        ):
            findings.append(
                Finding(
                    id="GAS-002",
                    title=f"Parameter `{m.group(1)}` should be `calldata`",
                    severity=Severity.GAS,
                    category=Category.GAS,
                    description=(
                        "External-facing function parameter declared `memory` "
                        "when `calldata` would work. `calldata` avoids the "
                        "implicit memory copy, saving gas linearly with input "
                        "size."
                    ),
                    lines=[fn.start_line],
                    code_snippet=su.snippet_for_lines(
                        raw, [fn.start_line], context=1
                    ),
                    recommendation=(
                        f"Change `memory {m.group(1)}` to `calldata {m.group(1)}`."
                    ),
                    estimated_gas_savings=200,
                )
            )
    return findings


def check_state_write_in_loop(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    state_vars = set(su.list_state_variables(clean))
    for fn in funcs:
        body = fn.body
        for m in re.finditer(r"for\s*\([^)]*\)\s*\{", body):
            depth = 1
            i = m.end()
            while i < len(body) and depth > 0:
                if body[i] == "{":
                    depth += 1
                elif body[i] == "}":
                    depth -= 1
                i += 1
            loop_body = body[m.end():i]
            for var in state_vars:
                if re.search(
                    rf"\b{re.escape(var)}\b\s*(?:\+=|\-=|=)", loop_body
                ):
                    line = fn.start_line + body[: m.start()].count("\n")
                    findings.append(
                        Finding(
                            id="GAS-003",
                            title=f"State variable `{var}` written inside a loop",
                            severity=Severity.GAS,
                            category=Category.GAS,
                            description=(
                                "Each SSTORE inside a loop costs ~5,000–20,000 "
                                "gas. Accumulate into a local variable and "
                                "write to storage once after the loop."
                            ),
                            lines=[line],
                            code_snippet=su.snippet_for_lines(
                                raw, [line], context=2
                            ),
                            recommendation=(
                                f"Cache `{var}` into a local, mutate the "
                                "local in the loop, and assign back once."
                            ),
                            estimated_gas_savings=2000,
                        )
                    )
                    break  # one finding per loop is plenty
    return findings


def check_unchecked_counter(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for m in re.finditer(
        r"for\s*\(\s*uint\d*\s+(\w+)\s*=\s*0\s*;\s*\w+\s*<\s*[^;]+;\s*\1\+\+\s*\)",
        clean,
    ):
        line = su.line_of_offset(clean, m.start())
        findings.append(
            Finding(
                id="GAS-004",
                title="Loop counter could use unchecked increment",
                severity=Severity.GAS,
                category=Category.GAS,
                description=(
                    "On Solidity >=0.8.0 the compiler inserts overflow checks "
                    "on every `i++`. The counter is guaranteed to fit, so the "
                    "increment can safely be wrapped in `unchecked { ++i; }`."
                ),
                lines=[line],
                code_snippet=su.snippet_for_lines(raw, [line], context=1),
                recommendation=(
                    "Refactor to: `for (uint256 i = 0; i < n; ) { ...; "
                    "unchecked { ++i; } }`."
                ),
                estimated_gas_savings=30,
            )
        )
    return findings


def check_bool_comparison(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for m in re.finditer(r"==\s*(?:true|false)\b|\b(?:true|false)\s*==", clean):
        line = su.line_of_offset(clean, m.start())
        findings.append(
            Finding(
                id="GAS-005",
                title="Redundant boolean comparison",
                severity=Severity.GAS,
                category=Category.GAS,
                description=(
                    "`x == true` is equivalent to `x` and `x == false` to "
                    "`!x`. The comparison adds bytecode and runtime gas."
                ),
                lines=[line],
                code_snippet=su.snippet_for_lines(raw, [line], context=1),
                recommendation=(
                    "Drop the comparison: write `if (x)` or `if (!x)` directly."
                ),
                estimated_gas_savings=15,
            )
        )
    return _dedup_by_line(findings)


def check_redundant_zero_init(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for m in re.finditer(
        r"\b(?:uint256|uint\d*|int256|int\d*)\s+\w+\s*=\s*0\s*;", clean
    ):
        line = su.line_of_offset(clean, m.start())
        findings.append(
            Finding(
                id="GAS-006",
                title="Redundant zero initialization",
                severity=Severity.GAS,
                category=Category.GAS,
                description=(
                    "Integer types default to 0 in Solidity, so `uint256 x = 0;`"
                    " emits an unnecessary MSTORE/SSTORE."
                ),
                lines=[line],
                code_snippet=su.snippet_for_lines(raw, [line], context=1),
                recommendation="Drop the `= 0` initializer.",
                estimated_gas_savings=10,
            )
        )
    return findings


def check_public_should_be_external(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for fn in funcs:
        if fn.visibility != "public":
            continue
        # If the same name appears called as a bare identifier within the
        # contract source, it might be called internally — skip.
        if re.search(rf"(?<![\.A-Za-z0-9_]){re.escape(fn.name)}\s*\(", clean.replace(fn.signature_line, "")):
            continue
        findings.append(
            Finding(
                id="GAS-007",
                title=f"`{fn.name}` could be `external`",
                severity=Severity.GAS,
                category=Category.GAS,
                description=(
                    "Functions only called from outside the contract should "
                    "be `external` to avoid the extra calldata-to-memory copy "
                    "Solidity emits for `public` functions."
                ),
                lines=[fn.start_line],
                code_snippet=su.snippet_for_lines(raw, [fn.start_line], context=1),
                recommendation=f"Change `public` to `external` on `{fn.name}`.",
                estimated_gas_savings=120,
            )
        )
    return findings


def check_storage_packing(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    # Look for sequences of state variables where two small types are split
    # apart by a large type — a packing antipattern.
    section_m = re.search(
        r"\bcontract\s+[A-Za-z_]\w*\s*(?:is\s+[^\{]+)?\{",
        clean,
    )
    if not section_m:
        return findings
    func_m = re.search(r"\b(function|modifier|constructor)\b", clean[section_m.end():])
    end = section_m.end() + (func_m.start() if func_m else len(clean) - section_m.end())
    section = clean[section_m.end():end]
    decls = re.findall(
        r"\b(bool|uint8|uint16|uint32|uint64|uint128|uint256|address)\b\s+"
        r"(?:public|private|internal|external|constant|immutable|\s)*"
        r"\s*([A-Za-z_]\w*)\s*[;=]",
        section,
    )
    if len(decls) >= 3:
        small_types = {"bool", "uint8", "uint16", "uint32", "uint64", "address"}
        types = [d[0] for d in decls]
        for i in range(1, len(types) - 1):
            if (
                types[i - 1] in small_types
                and types[i] == "uint256"
                and types[i + 1] in small_types
            ):
                # Compute approximate source line of the first declaration in
                # the section so we point the user at the right spot.
                first_decl = re.search(
                    rf"\b{re.escape(types[i - 1])}\b[^\n]*\b{decls[i - 1][1]}\b",
                    raw,
                )
                line = (
                    raw[: first_decl.start()].count("\n") + 1
                    if first_decl
                    else section_m.end()
                )
                findings.append(
                    Finding(
                        id="GAS-008",
                        title="State variable order wastes a storage slot",
                        severity=Severity.GAS,
                        category=Category.GAS,
                        description=(
                            "A `bool`/small-int sits between two large slots. "
                            "Reordering so that small types are adjacent allows"
                            " the compiler to pack them into a single 32-byte "
                            "slot, saving one cold SSTORE/SLOAD."
                        ),
                        lines=[line],
                        code_snippet=su.snippet_for_lines(raw, [line], context=3),
                        recommendation=(
                            "Reorder declarations so that all `bool`/small "
                            "types are adjacent at the bottom of the contract."
                        ),
                        estimated_gas_savings=2100,
                    )
                )
                break  # one finding is enough
    return findings


# ---------------------------------------------------------------------------
# Mantle-specific checks
# ---------------------------------------------------------------------------


_MAINNET_ADDRESSES = {
    "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2": "WETH on Ethereum mainnet",
    "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84": "stETH on Ethereum mainnet",
    "0xdAC17F958D2ee523a2206206994597C13D831ec7": "USDT on Ethereum mainnet",
    "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48": "USDC on Ethereum mainnet",
    "0x6B175474E89094C44Da98b954EedeAC495271d0F": "DAI on Ethereum mainnet",
}


def check_hardcoded_mainnet_addresses(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    cleaned = clean
    for addr, label in _MAINNET_ADDRESSES.items():
        for m in re.finditer(re.escape(addr), cleaned, flags=re.IGNORECASE):
            line = su.line_of_offset(cleaned, m.start())
            findings.append(
                Finding(
                    id="MNT-001",
                    title=f"Hard-coded {label}",
                    severity=Severity.CRITICAL,
                    category=Category.MANTLE,
                    description=(
                        f"Address `{addr}` is {label}. On Mantle (chain id "
                        "5000) this address either does not exist or refers "
                        "to an unrelated contract. Production calls will fail "
                        "or — worse — succeed against a hostile contract."
                    ),
                    lines=[line],
                    code_snippet=su.snippet_for_lines(raw, [line], context=1),
                    recommendation=(
                        "Replace with the corresponding Mantle ecosystem "
                        "token (e.g. WMNT for WETH, mETH for stETH, USDY "
                        "for stablecoin yield) or read the address from a "
                        "constructor argument so the contract is portable "
                        "across networks."
                    ),
                    references=[
                        "https://docs.mantle.xyz/",
                    ],
                )
            )
    return findings


def check_block_number_as_time(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    for fn in funcs:
        if not re.search(r"block\.number\s*-\s*\w+|\w+\s*-\s*block\.number", fn.body):
            continue
        # Skip if the subtraction is purely inside a blockhash() call — that's
        # the weak-randomness pattern, already caught by SEC-004.
        body_no_blockhash = re.sub(r"blockhash\s*\([^)]*\)", "", fn.body)
        if not re.search(
            r"block\.number\s*-\s*\w+|\w+\s*-\s*block\.number",
            body_no_blockhash,
        ):
            continue
        findings.append(
            Finding(
                id="MNT-002",
                title="block.number used as a clock",
                severity=Severity.HIGH,
                category=Category.MANTLE,
                description=(
                    f"`{fn.name}` uses block-count arithmetic, which assumes a "
                    "stable block time. Mantle's sequencer produces blocks "
                    "much faster than Ethereum L1 (~2s vs ~12s) and can drift; "
                    "any reward/rate logic keyed on `block.number` will pay "
                    "out at the wrong rate on Mantle."
                ),
                lines=[fn.start_line],
                code_snippet=su.snippet_for_lines(raw, [fn.start_line], context=2),
                recommendation=(
                    "Use `block.timestamp` and a duration in seconds. "
                    "`block.timestamp` is sequencer-controlled but reflects "
                    "wall-clock time within a small window."
                ),
            )
        )
    return findings


def check_hardcoded_gas_in_call(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    pat = re.compile(r"\.\s*call\s*\{[^}]*\bgas\s*:\s*(\d+)[^}]*\}\s*\(")
    for m in pat.finditer(clean):
        line = su.line_of_offset(clean, m.start())
        findings.append(
            Finding(
                id="MNT-003",
                title="Hard-coded gas limit in low-level call",
                severity=Severity.MEDIUM,
                category=Category.MANTLE,
                description=(
                    f"Forwarding only {m.group(1)} gas to an external call is "
                    "fragile across chains. Mantle's gas accounting and "
                    "EigenDA-backed data-availability costs differ from "
                    "Ethereum mainnet — a hard-coded limit that worked on L1 "
                    "may be too low here and silently fail recipients."
                ),
                lines=[line],
                code_snippet=su.snippet_for_lines(raw, [line], context=1),
                recommendation=(
                    "Drop the explicit `gas:` field or expose it as a "
                    "configurable parameter. Prefer typed interface calls "
                    "(`IERC20.transfer(...)`) when possible."
                ),
            )
        )
    return findings


def check_missing_ecosystem_tokens(raw: str, clean: str, funcs):
    findings: List[Finding] = []
    contract_name = su.contract_name(raw).lower()
    triggers = ("staking", "vault", "router", "lending")
    if not any(t in contract_name for t in triggers) and not any(
        t in (fn.name.lower()) for fn in funcs for t in ("stake", "deposit", "borrow", "swap")
    ):
        return findings
    tokens = ("meth", "mnt", "wmnt", "fbtc", "usdy")
    if any(tok in clean.lower() for tok in tokens):
        return findings
    findings.append(
        Finding(
            id="MNT-004",
            title="No support for Mantle ecosystem tokens",
            severity=Severity.LOW,
            category=Category.MANTLE,
            description=(
                f"`{su.contract_name(raw)}` looks like a "
                "staking/router/vault but does not reference any of the "
                "canonical Mantle ecosystem assets (mETH, MNT/WMNT, fBTC, "
                "USDY). Supporting these unlocks distribution from the "
                "Mantle ecosystem and avoids re-listing friction."
            ),
            lines=[1],
            code_snippet="",
            recommendation=(
                "Acknowledge at least mETH and WMNT in the asset allow-list "
                "or constructor configuration, and document which assets the "
                "contract is intended for."
            ),
            references=[
                "https://www.mantle.xyz/meth",
            ],
        )
    )
    return findings


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


SECURITY_CHECKS: List[CheckFn] = [
    check_tx_origin,
    check_reentrancy,
    check_unchecked_low_level_call,
    check_weak_randomness,
    check_missing_access_control,
    check_delegatecall_user_input,
    check_selfdestruct,
    check_dos_in_loop,
    check_single_step_ownership,
    check_deprecated_latest_answer,
    check_unchecked_staleness,
    check_spot_dex_price,
    check_missing_slippage,
]

GAS_CHECKS: List[CheckFn] = [
    check_require_string,
    check_memory_should_be_calldata,
    check_state_write_in_loop,
    check_unchecked_counter,
    check_bool_comparison,
    check_redundant_zero_init,
    check_public_should_be_external,
    check_storage_packing,
]

MANTLE_CHECKS: List[CheckFn] = [
    check_hardcoded_mainnet_addresses,
    check_block_number_as_time,
    check_hardcoded_gas_in_call,
    check_missing_ecosystem_tokens,
]


def _dedup_by_line(findings: List[Finding]) -> List[Finding]:
    """Deduplicate findings that have the same id + first line. We sometimes
    match the same construct via multiple regexes (e.g. block.timestamp seen
    both inside keccak256 and at the function level)."""

    seen = set()
    out: List[Finding] = []
    for f in findings:
        key = (f.id, f.lines[0] if f.lines else 0)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def analyze_source(source: str) -> List[Finding]:
    """Run every check on the given Solidity source and return the combined,
    deduplicated finding list."""

    clean = su.strip_comments_and_strings(source)
    funcs = su.find_function_spans(clean)
    findings: List[Finding] = []
    for check in SECURITY_CHECKS + GAS_CHECKS + MANTLE_CHECKS:
        try:
            findings.extend(check(source, clean, funcs))
        except Exception as exc:  # pragma: no cover - defensive
            findings.append(
                Finding(
                    id="ENG-000",
                    title=f"Internal check `{check.__name__}` raised {exc.__class__.__name__}",
                    severity=Severity.INFO,
                    category=Category.SECURITY,
                    description=str(exc),
                    lines=[],
                    code_snippet="",
                    recommendation=(
                        "This is an analyzer bug, not a contract issue. "
                        "Please open a GitHub issue."
                    ),
                )
            )
    # Order: severity then category then id
    sev_rank = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
        Severity.GAS: 5,
    }
    findings.sort(key=lambda f: (sev_rank[f.severity], f.category.value, f.id))
    return _dedup_by_line(findings)
