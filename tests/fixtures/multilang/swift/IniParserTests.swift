import Foundation
import XCTest

class IniParserTests: XCTestCase {
    func testParse() {
        let parser = IniParser()
        let data = Data("k=v".utf8)
        let result = parser.parseIni(data: data)
        XCTAssertEqual(result["k"], "v")
    }
}