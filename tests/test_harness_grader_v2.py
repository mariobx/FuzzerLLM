"""Deterministic offline tests for harness_grader_v2 (Wave J M562)."""
import unittest

from fuzzer_llm.verification.harness_grader_v2 import (
    DimensionScore,
    HarnessGradeV2,
    grade_harness_v2,
)

CLEAN_C = """\
#include <stddef.h>
#include <stdint.h>
extern void parse_pkt(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) return 0;
    parse_pkt(data, size);
    return 0;
}
"""

CLEAN_RUST = """\
#![no_main]
use libfuzzer_sys::{fuzz_target, Data};
fn Fuzz(data: &mut Data) {
    let slice = data.take(4096);
    parse_pkt(slice);
}
fuzz_target!(|data: &[u8]| parse_pkt(data));
"""

FLAWED_PY = """\
import time, random
def harness(data):
    try:
        time.sleep(1)
        if random.randint(1, 5) > 3:
            return None
        return None
    except BaseException:
        pass
"""


class CleanHarnessTests(unittest.TestCase):
    def test_clean_c_scores_high(self):
        g = grade_harness_v2(CLEAN_C, language="c")
        self.assertIsInstance(g, HarnessGradeV2)
        self.assertGreaterEqual(g.total_score, 75)
        self.assertIn(g.letter_grade, ("A", "B"))
        self.assertTrue(g.passed)

    def test_clean_rust_scores_high(self):
        g = grade_harness_v2(CLEAN_RUST, language="rust")
        self.assertGreaterEqual(g.total_score, 70)
        self.assertTrue(g.passed)

    def test_rust_dict_and_markdown_clean(self):
        g = grade_harness_v2(CLEAN_RUST, language="rust")
        d = g.to_dict()
        self.assertEqual(d["language"], "rust")
        self.assertEqual(set(d), {
            "language", "total_score", "letter_grade", "grade",
            "dimensions", "repair_hints", "passed",
        })
        md = g.to_markdown()
        self.assertIn("Harness Grade V2", md)
        self.assertIn("Total Score", md)
        for dim in g.dimensions:
            self.assertIsInstance(dim, DimensionScore)
            self.assertEqual(set(dim.to_dict()), {
                "name", "score", "max_score", "findings", "repair_hint",
            })

    def test_flawed_python_scores_low(self):
        g = grade_harness_v2(FLAWED_PY, language="python")
        self.assertLess(g.total_score, 60)
        self.assertFalse(g.passed)
        self.assertTrue(g.repair_hints)
        self.assertTrue(all(h.strip() for h in g.repair_hints))


class RobustnessTests(unittest.TestCase):
    def test_empty_input_never_raises(self):
        g = grade_harness_v2("", language="c")
        self.assertIsInstance(g, HarnessGradeV2)
        self.assertEqual(g.total_score, 0)
        self.assertEqual(g.letter_grade, "F")
        self.assertFalse(g.passed)
        self.assertGreaterEqual(len(g.repair_hints), 1)

    def test_lone_surrogate_never_raises(self):
        g = grade_harness_v2("int main() {\udce9}", language="c")
        self.assertIsInstance(g, HarnessGradeV2)
        self.assertGreaterEqual(g.total_score, 0)

    def test_malformed_source_never_raises(self):
        g = grade_harness_v2("def broken(:   {{" , language="python")
        self.assertIsInstance(g, HarnessGradeV2)
        self.assertGreaterEqual(g.total_score, 0)

    def test_non_string_input_capped(self):
        g = grade_harness_v2(12345, language="c")
        self.assertIsInstance(g, HarnessGradeV2)
        self.assertEqual(g.total_score, 0)


if __name__ == "__main__":
    unittest.main()