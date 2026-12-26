"""Deterministic offline tests for Wave G M533 concurrency_ranker."""

import unittest

from fuzzer_llm.ingestion.concurrency_ranker import (
    ConcurrencyProfile,
    score_concurrency_hazards,
)


class ConcurrencyRankerTest(unittest.TestCase):
    def test_rust_async_mutex_scores_positive(self):
        rust = """
        use std::sync::Arc;
        use std::sync::Mutex;
        async fn worker(state: Arc<Mutex<i32>>) {
            let _ = tokio::spawn(async move {
                let mut guard = state.lock().unwrap();
                *guard += 1;
            });
        }
        """
        profile = score_concurrency_hazards(rust, language="rust")
        self.assertIsInstance(profile, ConcurrencyProfile)
        self.assertGreater(profile.score, 0.0)
        self.assertGreaterEqual(profile.lock_count, 1)
        self.assertGreaterEqual(profile.async_entrypoints, 1)
        self.assertIn("lock_plus_async_hazard", profile.tags)

    def test_multilanguage_hazards_positive_and_sequential_zero(self):
        cases = {
            "go": "package main\nimport sync\nfunc main(){ var m sync.Mutex; go func(){ m.Lock() }() }",
            "python": "import asyncio\nasync def worker():\n    lock = asyncio.Lock()\n    async with lock:\n        pass",
            "c": "#include <pthread.h>\nvoid* t(void* s){ pthread_mutex_lock((pthread_mutex_t*)s); return NULL; }",
        }
        for language, source in cases.items():
            with self.subTest(language=language):
                profile = score_concurrency_hazards(source, language=language)
                self.assertGreater(profile.score, 0.0)

        plain = "int main() { int x = 0; x = x + 1; return x; }\n"
        for language in ("rust", "go", "python", "c"):
            with self.subTest(language=language):
                self.assertEqual(score_concurrency_hazards(plain, language=language).score, 0.0)

    def test_to_dict_and_hostile_inputs_never_raise(self):
        profile = score_concurrency_hazards("async fn main() {}", language="rust")
        as_dict = profile.to_dict()
        self.assertEqual(as_dict["tags"], profile.tags)
        self.assertEqual(as_dict["score"], profile.score)
        self.assertIsInstance(as_dict["language"], str)

        hostile = [None, "", "   ", "\x00\x01binary", "\ud800", "async fn main() {}"]
        for source in hostile:
            with self.subTest(source=repr(source)):
                result = score_concurrency_hazards(source, language="rust")
                self.assertIsInstance(result, ConcurrencyProfile)
                self.assertEqual(result.to_dict()["language"], "rust")


if __name__ == "__main__":
    unittest.main()