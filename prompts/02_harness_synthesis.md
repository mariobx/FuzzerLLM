Emit exactly one JSON object conforming to the AtherisHarnessSpec schema:

- target_id: stable identifier for the target
- is_fuzzable: boolean
- ineligibility_reason: string or null
- strategy: one of stateless_function, stateful_class, file_io_sandbox, async_coroutine, mock_isolated, custom_mutator
- target_import_module: import path for the module defining the target (e.g. "mypkg.mod")
- target_callable: callable name relative to target_import_module (e.g. "parse_record" or "MyParser.parse")
- class_name: class name if the target is a method, else null
- extra_imports: list of additional import statements required by the harness
- mock_targets: list of dependency symbols to mock (never the target callable itself)
- expected_exceptions: list of narrow exception types the target is allowed to raise; never include Exception, BaseException, AssertionError, MemoryError, RecursionError, SystemExit, or KeyboardInterrupt
- helper_code: helper functions/classes the harness needs, WITHOUT outer atheris.Setup/atheris.Fuzz boilerplate and WITHOUT def TestOneInput(data: bytes):
- test_one_input_body: the body of TestOneInput after the fdp signature line, WITHOUT outer atheris.Setup/atheris.Fuzz boilerplate and WITHOUT def TestOneInput(data: bytes):
- invariants: list of short human descriptions of asserted properties
- seed_inputs: list of objects with shape {"name": "...", "content_utf8": "..." or null, "content_hex": "..." or null}
- dict_tokens: list of optional libFuzzer dictionary token strings
- max_len: integer maximum input length

Allowed FuzzedDataProvider methods (exactly these 21): ConsumeBool, ConsumeBytes, ConsumeFloat, ConsumeFloatInRange, ConsumeFloatList, ConsumeFloatListInRange, ConsumeInt, ConsumeIntInRange, ConsumeIntList, ConsumeIntListInRange, ConsumeProbability, ConsumeProbabilityList, ConsumeRegularFloat, ConsumeRegularFloatList, ConsumeString, ConsumeUInt, ConsumeUnicode, ConsumeUnicodeNoSurrogates, PickValueInList, buffer, remaining_bytes.

Forbidden patterns: pip install, subprocess, os.system, eval, exec, time.sleep, sys.maxsize, mocking the target callable, bare except:, except Exception: pass.

Expected exceptions must be narrow (e.g. ValueError, OSError, TimeoutError, ConnectionError). Bound all loops, iterations, and generated sizes. Invariants must be real property assertions, e.g. round-trip, idempotence, or structural postconditions; never assert that a fuzz target never fails.
