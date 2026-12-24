"""QuartetFuzz-inspired 4-principle static harness quality scorer (P1-P4)."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field


class PrincipleScores(BaseModel):
    p1_oracle: float = 0.0        # 0..25: real assertion/round-trip/bounds oracle
    p2_protocol: float = 0.0      # 0..25: cleanup pairs, zero static errors, no t.Skip
    p3_bounds: float = 0.0        # 0..25: size/length guard, zero forbidden, C null-term
    p4_adequacy: float = 0.0      # 0..25: structured input, seeds, dict tokens, branching
    total: float = 0.0            # sum 0..100 rounded to 1 decimal
    findings: list[str] = Field(default_factory=list)

def score_harness_quality(spec: Any, code: str, report: Any, constraints: Any = None) -> PrincipleScores:
    findings = []
    
    # --- P1: Oracle ---
    p1 = 0.0
    if getattr(report, 'calls_target', False):
        p1 += 10
    else:
        findings.append('target_not_called')
    
    tautology_patterns = [r'assert\s*(?:\(\s*)?True\b', r'assert!\s*\(\s*true\s*\)', r'catch\s*\{\s*\}', r'catch\s*\(\.\.\.\)\s*\{\s*\}']
    has_tautology = any(re.search(p, code) for p in tautology_patterns)
    oracle_patterns = [r'\bassert\b', r'assert_eq!', r't\.Fatal', r'throw\s+new\s+Error', r'abort\(', r'panic\!']
    code_no_tautology = re.sub(r'|'.join(tautology_patterns), '', code)
    if any(re.search(p, code_no_tautology) for p in oracle_patterns):
        p1 += 10
    else:
        findings.append('no_explicit_oracle')
    
    if len(getattr(spec, 'invariants', [])) >= 1:
        p1 += 5
    else:
        findings.append('no_invariants_declared')

    rt_pair = getattr(constraints, 'roundtrip_pair', None)
    if rt_pair and re.search(rf'\b{re.escape(rt_pair.split(".")[-1])}\b', code):
        p1 += 5
    
    if has_tautology:
        p1 -= 10
    
    p1 = max(0.0, min(25.0, p1))

    # --- P2: Protocol ---
    p2 = 0.0
    if getattr(report, 'error_count', 0) == 0:
        p2 += 15
    else:
        findings.append('static_errors_present')
    
    if not re.search(r't\.Skip\(', code):
        p2 += 5
    else:
        findings.append('go_t_skip_in_fuzz')
        
    cleanup_passed = True
    if 'cJSON_Parse' in code and 'cJSON_Delete' not in code:
        findings.append('missing_cjson_delete')
        cleanup_passed = False
    if ('malloc(' in code or 'calloc(' in code) and 'free(' not in code:
        findings.append('missing_free')
        cleanup_passed = False
    if 'fopen(' in code and 'fclose(' not in code:
        findings.append('missing_fclose')
        cleanup_passed = False
    
    if cleanup_passed:
        p2 += 5
    
    p2 = max(0.0, min(25.0, p2))

    # --- P3: Bounds ---
    p3 = 0.0
    size_guard_pattern = r'(?:size\s*[<>=]|len\s*\(\s*data\s*\)|data\.len\(\)|data\.length|remaining_bytes\(\)|remainingBytes\(\)|FuzzedDataProvider)'
    if re.search(size_guard_pattern, code):
        p3 += 10
    else:
        findings.append('no_size_guard')
        
    if getattr(report, 'warning_count', 0) == 0:
        p3 += 10
    else:
        p3 += 5
        
    lang = getattr(spec, 'language', getattr(constraints, 'language', 'unknown'))
    if lang not in ('c', 'cpp') or not re.search(r'\(\s*const\s+char\s*\*\s*\)\s*data\b', code):
        p3 += 5
    else:
        findings.append('unsafe_c_str_cast')
        
    p3 = max(0.0, min(25.0, p3))

    # --- P4: Adequacy ---
    p4 = 0.0
    structured_patterns = [r'FuzzedDataProvider', r'Unstructured', r'Arbitrary']
    is_structured = any(re.search(p, code) for p in structured_patterns) or getattr(spec, 'strategy', None) == 'stateful_object'
    if is_structured:
        p4 += 10
    else:
        p4 += 5
        
    seed_count = len(getattr(spec, 'seed_inputs', []))
    if seed_count >= 2:
        p4 += 5
    elif seed_count == 1:
        p4 += 2
    if seed_count < 2:
        findings.append('few_seeds')

    token_count = len(getattr(spec, 'dict_tokens', []))
    if token_count >= 3:
        p4 += 5
    elif token_count >= 1:
        p4 += 2
    if token_count < 3:
        findings.append('few_dict_tokens')
            
    if any(p in code for p in ['if ', 'match ', 'switch ']):
        p4 += 5
        
    p4 = max(0.0, min(25.0, p4))

    total = round(p1 + p2 + p3 + p4, 1)
    
    return PrincipleScores(
        p1_oracle=p1,
        p2_protocol=p2,
        p3_bounds=p3,
        p4_adequacy=p4,
        total=total,
        findings=findings
    )
