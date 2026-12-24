class UrlParserTest {
    fun testParse() {
        val result = UrlParser.parseKeyValues("a=1&b=2")
        assert(result["a"] == "1")
        assert(result["b"] == "2")
    }
}