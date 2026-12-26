"""M476 polyglot tests for Kotlin/Swift fake-def detection."""

from fuzzer_llm.verification.fake_def_guard import check_fake_definitions


class TestKotlinShadowedDef:
    def test_kotlin_shadowed_fun_is_flagged(self):
        harness = """
            fun parsePacket(data: ByteArray): Result {
                // stub
                return Result.ok()
            }
            fun main() { parsePacket(byteArrayOf(1, 2)) }
        """
        result = check_fake_definitions("kotlin", harness, "parsePacket")
        assert result.clean is False
        rules = [f.rule for f in result.findings]
        assert "shadowed_target_def" in rules


class TestSwiftShadowedDef:
    def test_swift_shadowed_func_is_flagged(self):
        harness = """
            public func decodeFrame(buffer: Data) -> Frame {
                return Frame.empty()
            }
            func run() { decodeFrame(buffer: Data()) }
        """
        result = check_fake_definitions("swift", harness, "decodeFrame")
        assert result.clean is False
        rules = [f.rule for f in result.findings]
        assert "shadowed_target_def" in rules


class TestKotlinMockedTarget:
    def test_mockk_mock_is_flagged(self):
        harness = """
            val mock = mockk<Parser>(parsePacket)
            fun main() { mock.parsePacket(byteArrayOf(1)) }
        """
        result = check_fake_definitions("kotlin", harness, "parsePacket")
        assert result.clean is False
        rules = [f.rule for f in result.findings]
        assert "mocked_target" in rules


class TestCleanHarnesses:
    def test_clean_kotlin_passes(self):
        harness = """
            fun main() {
                val result = realParsePacket(byteArrayOf(1, 2, 3))
                println(result)
            }
        """
        result = check_fake_definitions("kotlin", harness, "realParsePacket")
        assert result.clean is True

    def test_clean_swift_passes(self):
        harness = """
            func run() {
                let result = realDecodeFrame(buffer: Data())
                print(result)
            }
        """
        result = check_fake_definitions("swift", harness, "realDecodeFrame")
        assert result.clean is True
