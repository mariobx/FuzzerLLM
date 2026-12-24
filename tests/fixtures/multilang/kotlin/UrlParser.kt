object UrlParser {
    fun parseKeyValues(input: String): Map<String, String> {
        return input.split("&")
            .map { it.split("=", limit = 2) }
            .filter { it.size == 2 && it[0].isNotBlank() }
            .associate { it[0] to it[1] }
    }
}